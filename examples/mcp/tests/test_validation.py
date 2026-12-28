"""Exercise the independent trust boundary with disposable signing keys."""

from uuid import uuid4

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import OKPKey

from demo.authorization import Settings, principal, signed_claims, verify
from demo.callback import callback_code
from prepare import CALLBACK, ISSUER, RESOURCE_A, RESOURCE_B

NOW = 1_800_000_000
LOCAL = Settings(ISSUER, RESOURCE_A, "local")
ONLINE = Settings(ISSUER, RESOURCE_A, "online", ("test-inspector", "test-secret"))
CLAIMS = {
    "iss": ISSUER,
    "aud": RESOURCE_A,
    "sub": str(uuid4()),
    "organization": str(uuid4()),
    "client_id": str(uuid4()),
    "jti": "sample",
    "scope": "data:read",
    "exp": NOW + 60,
    "iat": NOW,
    "nbf": NOW,
}
HEADER = {"typ": "at+jwt", "alg": "Ed25519", "kid": "one"}


def sign(claims, header=HEADER):
    private = Ed25519PrivateKey.generate()
    key = OKPKey.import_key(private, parameters={"alg": "Ed25519"})
    token = jwt.encode(header, claims, key, algorithms=["Ed25519"])
    public = OKPKey.import_key(private.public_key()).as_dict()
    return token, public | {"kid": "one", "alg": "Ed25519", "use": "sig"}


@pytest.mark.parametrize(
    "changes",
    [
        {"iss": ISSUER + "/"},
        {"aud": RESOURCE_B},
        {"aud": [RESOURCE_A]},
        {"sub": "not-a-uuid"},
        {"organization": None},
        {"client_id": ""},
        {"principal_type": "client"},
        {"exp": NOW},
        {"exp": str(NOW + 1)},
        {"iat": NOW + 1},
        {"nbf": NOW + 1},
        {"scope": ["data:read"]},
    ],
)
def test_valid_signature_cannot_override_claim_checks(changes):
    token, public = sign(CLAIMS | changes)
    verified = signed_claims(token, [public])
    with pytest.raises(ValueError):
        principal(verified, LOCAL, NOW)


def test_only_the_trusted_key_and_access_profile_are_accepted():
    token, public = sign(CLAIMS)
    assert principal(signed_claims(token, [public]), LOCAL, NOW).scopes == {"data:read"}
    _, other = sign(CLAIMS)
    with pytest.raises(JoseError):
        signed_claims(token, [other])
    for keys in (
        [],
        [public, public],
        [public | {"use": "enc"}],
        [public | {"alg": "EdDSA"}],
    ):
        with pytest.raises(ValueError):
            signed_claims(token, keys)
    for header in ({"typ": "JWT"}, {"kid": "unknown"}):
        invalid, key = sign(CLAIMS, HEADER | header)
        with pytest.raises(ValueError):
            signed_claims(invalid, [key])


@pytest.mark.parametrize(
    "query",
    [
        "code=x&state=s",
        "code=x&state=s&iss=https://another.example",
        f"code=x&state=s&iss={ISSUER}&iss={ISSUER}",
        f"code=x&state=wrong&iss={ISSUER}",
        f"code=x&code=y&state=s&iss={ISSUER}",
        f"code=x&state=s&iss={ISSUER}&error=denied",
    ],
)
def test_reject_ambiguous_callback(query):
    with pytest.raises(ValueError):
        callback_code(f"{CALLBACK}?{query}", "s", issuer=ISSUER, callback=CALLBACK)


@pytest.mark.parametrize(
    "failure",
    [
        {"active": False},
        {"active": 1},
        {"resource": RESOURCE_B},
        {"aud": RESOURCE_B},
        {"iss": ISSUER + "/"},
        {"scope": None},
        {"sub": None},
        {"organization": ""},
        {"token_type": "refresh_token"},
        {"exp": 0},
        {"exp": "invalid"},
        "unavailable",
        "timeout",
        "malformed",
    ],
)
async def test_live_introspection_never_reuses_a_previous_success(
    monkeypatch, failure, caplog
):
    """Only the authorization server's HTTP boundary is simulated here."""
    from demo import authorization

    count = 0
    active = CLAIMS | {"active": True, "token_type": "bearer", "resource": RESOURCE_A}

    def reply(request):
        nonlocal count
        if request.method == "GET":
            return httpx2.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "introspection_endpoint": ISSUER + "/oauth2/introspect",
                },
            )
        assert str(request.url) == ISSUER + "/oauth2/introspect"
        assert request.headers["authorization"].startswith("Basic ")
        assert b"token=example-bearer" in request.content
        count += 1
        if count == 1:
            return httpx2.Response(200, json=active)
        if failure == "unavailable":
            return httpx2.Response(503)
        if failure == "timeout":
            raise httpx2.ReadTimeout("example-bearer")
        if failure == "malformed":
            return httpx2.Response(200, content=b"not JSON")
        return httpx2.Response(200, json=active | failure)

    client_type = httpx2.AsyncClient
    monkeypatch.setattr(
        authorization.httpx2,
        "AsyncClient",
        lambda **opts: client_type(transport=httpx2.MockTransport(reply), **opts),
    )
    monkeypatch.setattr(authorization, "time", type("Clock", (), {"time": lambda: NOW}))
    assert await verify("example-bearer", ONLINE) is not None
    assert await verify("example-bearer", ONLINE) is None
    assert count == 2
    assert "example-bearer" not in caplog.text
    assert "test-secret" not in caplog.text


@pytest.mark.parametrize(
    "invalid",
    [
        "http://example.org/mcp",
        "https://example.org/mcp?x=1",
        "https://example.org/mcp#fragment",
        "https://example.org/mcp/",
        "https://EXAMPLE.org/mcp",
        "https://example.org/../mcp",
    ],
)
def test_require_a_canonical_resource(invalid):
    with pytest.raises(ValueError):
        Settings(ISSUER, invalid, "local")


@pytest.mark.parametrize(
    "changes",
    [
        {"issuer": ISSUER + "/"},
        {"introspection_endpoint": "https://other.example/introspect"},
        {"introspection_endpoint": ISSUER + "/introspect?target=other"},
    ],
)
async def test_bad_discovery_never_receives_credentials(monkeypatch, changes):
    from demo import authorization

    def reply(request):
        assert request.method == "GET"
        assert "authorization" not in request.headers
        return httpx2.Response(
            200,
            json={
                "issuer": ISSUER,
                "introspection_endpoint": ISSUER + "/oauth2/introspect",
            }
            | changes,
        )

    client_type = httpx2.AsyncClient
    monkeypatch.setattr(
        authorization.httpx2,
        "AsyncClient",
        lambda **opts: client_type(transport=httpx2.MockTransport(reply), **opts),
    )
    assert await verify("example-bearer", ONLINE) is None


async def test_introspection_failure_is_denied_before_tool_dispatch(monkeypatch):
    from demo import authorization
    from demo.server import create_app

    def reply(request):
        if request.method == "GET":
            return httpx2.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "introspection_endpoint": ISSUER + "/oauth2/introspect",
                },
            )
        return httpx2.Response(503)

    client_type = httpx2.AsyncClient
    monkeypatch.setattr(
        authorization.httpx2,
        "AsyncClient",
        lambda **opts: client_type(transport=httpx2.MockTransport(reply), **opts),
    )
    server = create_app(ONLINE)
    async with (
        server.router.lifespan_context(server),
        client_type(transport=httpx2.ASGITransport(app=server)) as client,
    ):
        response = await client.post(
            RESOURCE_A,
            headers={"Authorization": "Bearer example-bearer"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "whoami"},
            },
        )
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["www-authenticate"]
        assert not response.content
