"""Black-box OAuth and MCP checks against the isolated HTTPS Compose stack."""

import base64
import hashlib
import json
import os
import secrets
import ssl
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp_types import CLIENT_CAPABILITIES_META_KEY, PROTOCOL_VERSION_META_KEY

from demo.authorization import Settings
from demo.callback import callback_code
from prepare import CALLBACK, ISSUER, RESOURCE_A, RESOURCE_B, STATE
from provision import CLIENTS, USERS, http, login, operator_login

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("MCP_INTEGRATION") != "1", reason="Start the isolated stack first"
    ),
]
REVISION = "2026-07-28"


@pytest.fixture(scope="module")
def registrations():
    return json.loads((STATE / "clients.json").read_text())


def discover(client, resource):
    """Follow the challenge and verify both discovery documents before login."""
    missing = client.get(resource)
    assert missing.status_code == 401
    challenge = missing.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert 'scope="data:read"' in challenge
    assert "data:write" not in challenge
    target = urlsplit(resource)
    metadata = (
        f"https://{target.netloc}/.well-known/oauth-protected-resource{target.path}"
    )
    assert f'resource_metadata="{metadata}"' in challenge
    document = client.get(metadata).raise_for_status().json()
    assert document["resource"] == resource
    assert document["authorization_servers"] == [ISSUER]
    assert document["bearer_methods_supported"] == ["header"]
    assert document["scopes_supported"] == ["data:read", "data:write"]
    auth = (
        client.get(ISSUER + "/.well-known/oauth-authorization-server")
        .raise_for_status()
        .json()
    )
    assert auth["issuer"] == ISSUER
    assert auth["authorization_response_iss_parameter_supported"] is True
    assert "S256" in auth["code_challenge_methods_supported"]
    assert "none" in auth["token_endpoint_auth_methods_supported"]
    for field in ("authorization_endpoint", "token_endpoint", "revocation_endpoint"):
        assert auth[field].startswith(ISSUER + "/")
    return auth


def issue(
    registrations,
    resource=RESOURCE_A,
    scope="data:read",
    user="alice",
    *,
    check_pkce=False,
):
    """Drive the actual browser login, consent and PKCE exchange over HTTPS."""
    identity = registrations["users"][user]
    client_id = registrations["client_id"]
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    with http() as browser:
        auth = discover(browser, resource)
        headers = login(browser, identity["email"], identity["password"])
        start = browser.get(
            auth["authorization_endpoint"],
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": CALLBACK,
                "scope": scope,
                "resource": resource,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert start.status_code == 303
        assert start.headers["location"].startswith("/consent?")
        consent = browser.get(start.headers["location"]).raise_for_status()
        assert resource in consent.text
        for permission in scope.split():
            assert permission in consent.text
        transaction = parse_qs(urlsplit(start.headers["location"]).query)[
            "transaction_id"
        ][0]
        decision = browser.post(
            "/oauth2/authorize/decision",
            headers=headers,
            data={"transaction_id": transaction, "decision": "approve"},
        )
        assert decision.status_code == 302
        code = callback_code(
            decision.headers["location"], state, issuer=ISSUER, callback=CALLBACK
        )
    with http() as client:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "code_verifier": verifier,
            "redirect_uri": CALLBACK,
            "resource": resource,
        }
        if check_pkce:
            wrong = client.post(
                auth["token_endpoint"],
                data=form | {"code_verifier": secrets.token_urlsafe(64)},
            )
            assert wrong.json()["error"] == "invalid_grant"
        response = client.post(auth["token_endpoint"], data=form)
        result = response.raise_for_status().json()
        assert result["scope"] == scope
        assert result["token_type"] == "bearer"
        assert result["refresh_token"]
        return result


@asynccontextmanager
async def mcp(resource, token):
    """Connect the official client over Streamable HTTP with a private trust root."""
    async with (
        httpx2.AsyncClient(
            verify=ssl.create_default_context(cafile=str(STATE / "tls.crt")),
            trust_env=False,
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        ) as transport,
        Client(streamable_http_client(resource, http_client=transport)) as client,
    ):
        assert client.protocol_version == REVISION
        yield client


def tool_request(name, arguments=None):
    """Build the modern wire envelope for an HTTP-level assertion."""
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments or {},
            "_meta": {
                PROTOCOL_VERSION_META_KEY: REVISION,
                CLIENT_CAPABILITIES_META_KEY: {},
            },
        },
    }


def call(resource, token, name="whoami", arguments=None):
    """Inspect the raw HTTP response for failures that precede JSON-RPC dispatch."""
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": REVISION,
        "Mcp-Method": "tools/call",
        "Mcp-Name": name,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    with http() as client:
        return client.post(
            resource, headers=headers, json=tool_request(name, arguments)
        )


@pytest.mark.parametrize("resource", [RESOURCE_A, RESOURCE_B])
async def test_public_pkce_and_read_only_tools(registrations, resource):
    pair = issue(registrations, resource, check_pkce=True)
    user = registrations["users"]["alice"]
    async with mcp(resource, pair["access_token"]) as client:
        tools = await client.list_tools()
        assert {tool.name for tool in tools.tools} == {
            "whoami",
            "read_data",
            "write_data",
        }
        identity = await client.call_tool("whoami")
        assert identity.structured_content == {
            "sub": user["sub"],
            "organization": user["organization"],
        }
        record = await client.call_tool("read_data")
        assert not record.is_error
        assert set(record.structured_content) == {"value"}
    denied = call(resource, pair["access_token"], "write_data", {"value": 44})
    assert denied.status_code == 403
    assert 'error="insufficient_scope"' in denied.headers["www-authenticate"]
    assert 'scope="data:write"' in denied.headers["www-authenticate"]
    assert "resource_metadata=" in denied.headers["www-authenticate"]


@pytest.mark.parametrize("resource", [RESOURCE_A, RESOURCE_B])
async def test_user_organization_and_write_permissions(registrations, resource):
    """Two users in the same team and one in another team each have their own record."""
    values = {"alice": 11, "bob": 22, "carol": 33}
    grants = {}
    for name, value in values.items():
        grants[name] = issue(registrations, resource, "data:read data:write", name)
        async with mcp(resource, grants[name]["access_token"]) as client:
            saved = await client.call_tool("write_data", {"value": value})
            assert saved.structured_content == {"saved": True}
    for name, value in values.items():
        async with mcp(resource, grants[name]["access_token"]) as client:
            read = await client.call_tool("read_data")
            assert read.structured_content == {"value": value}
            identity = await client.call_tool("whoami")
            user = registrations["users"][name]
            assert identity.structured_content == {
                "sub": user["sub"],
                "organization": user["organization"],
            }
    write_only = issue(registrations, resource, "data:write")["access_token"]
    denied = call(resource, write_only, "read_data")
    assert denied.status_code == 403
    assert 'scope="data:read"' in denied.headers["www-authenticate"]


@pytest.mark.parametrize(
    "resource,other", [(RESOURCE_A, RESOURCE_B), (RESOURCE_B, RESOURCE_A)]
)
def test_wrong_resource_signature_and_token_type(registrations, resource, other):
    pair = issue(registrations, resource, "openid data:read")
    access = pair["access_token"]
    header, body, signature = access.split(".")
    corrupted = ".".join(
        [header, body, ("A" if signature[0] != "A" else "B") + signature[1:]]
    )
    assert call(resource, access).status_code == 200
    assert call(other, access).status_code == 401
    for invalid in (corrupted, pair["id_token"], pair["refresh_token"], "invalid"):
        response = call(resource, invalid)
        assert response.status_code == 401
        assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_inspector_is_not_a_grant_client(registrations):
    pair = issue(registrations)
    inspector = json.loads((STATE / "inspector.json").read_text())
    credentials = (inspector["client_id"], inspector["client_secret"])
    with http() as client:
        for token in (
            pair["refresh_token"],
            issue(registrations, RESOURCE_B)["access_token"],
        ):
            result = client.post(
                "/oauth2/introspect", auth=credentials, data={"token": token}
            )
            assert result.json() == {"active": False}
        rejected = client.post(
            "/oauth2/introspect",
            data={
                "client_id": registrations["client_id"],
                "token": pair["access_token"],
            },
        )
        assert rejected.status_code == 401
        rejected = client.post(
            "/oauth2/introspect",
            auth=(credentials[0], "wrong"),
            data={"token": pair["access_token"]},
        )
        assert rejected.status_code == 401
        rejected = client.post(
            "/oauth2/token", auth=credentials, data={"grant_type": "client_credentials"}
        )
        assert rejected.json()["error"] == "invalid_target"
        client.post(
            "/oauth2/revoke", auth=credentials, data={"token": pair["access_token"]}
        ).raise_for_status()
    assert call(RESOURCE_A, pair["access_token"]).status_code == 200


def test_refresh_rotation_and_reuse(registrations):
    pair = issue(registrations)
    form = {
        "grant_type": "refresh_token",
        "client_id": registrations["client_id"],
        "refresh_token": pair["refresh_token"],
        "resource": RESOURCE_A,
    }
    with http() as client:
        wrong = client.post("/oauth2/token", data=form | {"resource": RESOURCE_B})
        assert wrong.json()["error"] == "invalid_target"
        rotated = client.post("/oauth2/token", data=form).raise_for_status().json()
        assert rotated["refresh_token"] != pair["refresh_token"]
        assert call(RESOURCE_A, pair["access_token"]).status_code == 401
        assert call(RESOURCE_A, rotated["access_token"]).status_code == 200
        reused = client.post("/oauth2/token", data=form)
        assert reused.json()["error"] == "invalid_grant"
        assert call(RESOURCE_A, rotated["access_token"]).status_code == 401
        again = client.post(
            "/oauth2/token", data=form | {"refresh_token": rotated["refresh_token"]}
        )
        assert again.json()["error"] == "invalid_grant"


def test_reducing_permission_invalidates_the_family(registrations):
    pair = issue(registrations, scope="data:read data:write")
    path = f"{CLIENTS}/{registrations['client_id']}/resources"
    with http() as client:
        headers = operator_login(client)
        original = client.get(path, headers=headers).raise_for_status().json()
        narrowed = json.loads(json.dumps(original))
        for assignment in narrowed["assignments"]:
            if assignment["resource_id"] == registrations["resources"][RESOURCE_A]:
                assignment["scopes"].remove("data:write")
        try:
            client.put(path, headers=headers, json=narrowed).raise_for_status()
            assert call(RESOURCE_A, pair["access_token"]).status_code == 401
        finally:
            client.put(path, headers=headers, json=original).raise_for_status()
        assert call(RESOURCE_A, pair["access_token"]).status_code == 401
        response = client.post(
            "/oauth2/token",
            data={
                "grant_type": "refresh_token",
                "client_id": registrations["client_id"],
                "resource": RESOURCE_A,
                "refresh_token": pair["refresh_token"],
            },
        )
        assert response.json()["error"] == "invalid_grant"


async def test_same_token_revocation_and_exact_expiry(registrations, monkeypatch):
    """Compare online and offline decisions for the same real token and resource."""
    from types import SimpleNamespace

    from demo import authorization
    from demo.server import create_app

    pair = issue(registrations)
    token = pair["access_token"]
    settings = Settings(ISSUER, RESOURCE_A, "local", ca_file=str(STATE / "tls.crt"))
    server = create_app(settings)
    async with (
        server.router.lifespan_context(server),
        httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=server),
            headers={"Authorization": f"Bearer {token}"},
        ) as local,
    ):

        async def offline():
            response = await local.post(
                RESOURCE_A,
                headers={
                    "Accept": "application/json, text/event-stream",
                    "MCP-Protocol-Version": REVISION,
                    "Mcp-Method": "tools/call",
                    "Mcp-Name": "whoami",
                },
                json=tool_request("whoami"),
            )
            return response.status_code

        assert await offline() == 200
        assert call(RESOURCE_A, token).status_code == 200
        with http() as client:
            keys = client.get("/oauth2/jwks.json").raise_for_status().json()["keys"]
            expiry = authorization.signed_claims(token, keys)["exp"]
            client.post(
                "/oauth2/revoke",
                data={"client_id": registrations["client_id"], "token": token},
            ).raise_for_status()
        assert call(RESOURCE_A, token).status_code == 401
        assert await offline() == 200
        monkeypatch.setattr(
            authorization, "time", SimpleNamespace(time=lambda: expiry - 1)
        )
        assert await offline() == 200
        monkeypatch.setattr(authorization, "time", SimpleNamespace(time=lambda: expiry))
        assert await offline() == 401


async def test_same_subject_changes_organization(registrations):
    """Moving an account changes the record key and invalidates live authority."""
    user = registrations["users"]["alice"]
    previous = user["organization"]
    other = registrations["users"]["carol"]["organization"]
    token = issue(registrations, scope="data:read data:write")["access_token"]
    async with mcp(RESOURCE_A, token) as client:
        await client.call_tool("write_data", {"value": 100})
    with http() as operator:
        headers = operator_login(operator)
        url = f"{USERS}/{user['sub']}"
        operator.patch(
            url, headers=headers, json={"organization_id": other}
        ).raise_for_status()
        try:
            assert call(RESOURCE_A, token).status_code == 401
            fresh = issue(registrations)["access_token"]
            async with mcp(RESOURCE_A, fresh) as client:
                identity = await client.call_tool("whoami")
                assert identity.structured_content == {
                    "sub": user["sub"],
                    "organization": other,
                }
                record = await client.call_tool("read_data")
                assert record.structured_content == {"value": None}
        finally:
            operator.patch(
                url, headers=headers, json={"organization_id": previous}
            ).raise_for_status()


@pytest.mark.parametrize("resource", [RESOURCE_A, RESOURCE_B])
def test_bearer_only_and_safe_challenge(registrations, resource):
    token = issue(registrations, resource)["access_token"]
    with http() as client:
        response = client.post(
            resource,
            headers=[
                ("Authorization", f"Bearer {token}"),
                ("Authorization", "Bearer invalid"),
            ],
            json=tool_request("whoami"),
        )
        assert response.status_code == 401
        assert token not in response.text
        assert token not in response.headers["www-authenticate"]
        response = client.get(resource, headers={"Authorization": "Basic invalid"})
        assert response.status_code == 401
        response = client.post(
            resource,
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "https://untrusted.example",
            },
            json=tool_request("whoami"),
        )
        assert response.status_code == 403


def test_removing_introspection_permission_takes_effect_on_next_request(registrations):
    """The issuing grant survives a change to the inspector's separate authority."""
    token = issue(registrations)["access_token"]
    inspector = json.loads((STATE / "inspector.json").read_text())
    path = f"{CLIENTS}/{inspector['client_id']}/resources"
    with http() as client:
        headers = operator_login(client)
        original = client.get(path, headers=headers).raise_for_status().json()
        assert call(RESOURCE_A, token).status_code == 200
        try:
            client.put(
                path, headers=headers, json=original | {"assignments": []}
            ).raise_for_status()
            assert call(RESOURCE_A, token).status_code == 401
        finally:
            client.put(path, headers=headers, json=original).raise_for_status()
        assert call(RESOURCE_A, token).status_code == 200
