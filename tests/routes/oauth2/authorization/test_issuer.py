"""RFC 9207 issuer identity across discovery, callbacks and token endpoints."""

from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from app.db.models.oauth2_client import OAuth2ClientDB
from app.oauth2.authorization.code import create_s256_code_challenge
from fastapi import FastAPI, status
from sqlalchemy import update

from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2 import (
    CODE_VERIFIER,
    create_public_authorization_code_client,
    decode_unverified_jwt_payload,
    login_browser_session,
)
from tests.fixtures.settings import app_settings
from tests.identifiers import PUBLIC_CLIENT_ID


pytestmark = pytest.mark.api
CALLBACK = "https://Client.Example:443/cb?next=a%26b&tag=one&tag=two&hint=%2B"
STATE = " +%2F&iss=other#/?☃ "


def _request(client_id: str, callback: str) -> dict[str, str]:
    """Construct a valid authorization request with opaque state."""
    return {
        "client_id": client_id,
        "redirect_uri": callback,
        "response_type": "code",
        "scope": "read",
        "state": STATE,
        "code_challenge_method": "S256",
        "code_challenge": create_s256_code_challenge(code_verifier=CODE_VERIFIER),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "settings_overrides",
    [
        {"oauth2": {"issuer": "https://Auth.Example:443"}},
        {"oauth2": {"issuer": "https://issuer.example/"}},
        {"oauth2": {"issuer": "https://Issuer.Example:8443/tenant/%7eA%20B/"}},
        {"oauth2": {"issuer": "https://Issuer.Example:443/tenant%2Fone/%25/"}},
        {"oauth2": {"issuer": "http://localhost:8000/dev/"}},
    ],
    indirect=True,
)
async def test_exact_issuer_across_protocol_surfaces(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Exercise a complete confidential OIDC flow with an independent request host."""
    issuer = app.state.settings.oauth2.issuer
    path = urlsplit(issuer).path.rstrip("/")
    headers = {
        "Host": "different.example",
        "X-Forwarded-Host": "untrusted.example",
        "X-Forwarded-Proto": "http",
    }
    supported = issuer.startswith("https:")
    for route in (
        f"/.well-known/oauth-authorization-server{path}",
        f"{path}/.well-known/openid-configuration",
    ):
        response = await client.get(route, headers=headers)
        assert response.status_code == status.HTTP_200_OK
        metadata = response.json()
        assert metadata["issuer"] == issuer
        flag = "authorization_response_iss_parameter_supported"
        assert metadata.get(flag, False) is supported
        assert (flag in metadata) is supported
        origin = f"{urlsplit(issuer).scheme}://{urlsplit(issuer).netloc}"
        assert metadata["token_endpoint"] == f"{origin}/oauth2/token"
        assert metadata["authorization_endpoint"] == f"{origin}/oauth2/authorize"

    login = await login_browser_session(client, verified_user_credentials)
    assert login.status_code == status.HTTP_204_NO_CONTENT
    csrf = app.state.settings.browser_session.csrf.header_name
    registration = await client.post(
        "/api/v1/server/oauth2/clients",
        headers={"Origin": str(client.base_url).rstrip("/"), csrf: login.headers[csrf]},
        json={
            "name": "OIDC client",
            "grant_types": ["authorization_code"],
            "redirect_uris": [CALLBACK],
            "scopes": ["openid"],
            "is_confidential": True,
            "requires_consent": False,
        },
    )
    assert registration.status_code == status.HTTP_201_CREATED
    registered = registration.json()
    assert registered["redirect_uris"] == [CALLBACK]
    auth = (registered["client_id"], registered["client_secret"])
    fields = _request(auth[0], CALLBACK) | {"scope": "openid", "nonce": "nonce-value"}
    mismatch = await client.get(
        "/oauth2/authorize", params=fields | {"redirect_uri": CALLBACK.lower()}
    )
    assert mismatch.status_code == status.HTTP_400_BAD_REQUEST
    assert "location" not in mismatch.headers
    response = await client.get("/oauth2/authorize", params=fields)
    assert response.status_code == status.HTTP_302_FOUND
    assert response.headers["location"].startswith(f"{CALLBACK}&")
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["state"] == [STATE]
    assert query.get("iss") == ([issuer] if supported else None)
    assert len(query["code"]) == 1
    issued = await client.post(
        "/oauth2/token",
        auth=auth,
        data={
            "grant_type": "authorization_code",
            "code": query["code"][0],
            "redirect_uri": CALLBACK,
            "code_verifier": CODE_VERIFIER,
        },
    )
    assert issued.status_code == status.HTTP_200_OK
    tokens = issued.json()
    for name in ("access_token", "id_token"):
        assert decode_unverified_jwt_payload(tokens[name])["iss"] == issuer
    view = await client.post(
        "/oauth2/introspect", auth=auth, data={"token": tokens["access_token"]}
    )
    assert view.json()["active"] is True
    assert view.json()["iss"] == issuer
    error = await client.get("/oauth2/authorize", params=fields | {"scope": "unknown"})
    error_query = parse_qs(urlsplit(error.headers["location"]).query)
    assert error_query["error"] == ["invalid_scope"]
    assert error_query["state"] == [STATE]
    assert error_query.get("iss") == ([issuer] if supported else None)


@pytest.mark.asyncio
async def test_client_without_code_grant_receives_identified_error(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    """A trusted callback can receive a denial even before browser login."""
    await create_public_authorization_code_client(app, redirect_uri=CALLBACK)
    async with app.state.core_session_factory.begin() as session:
        await session.execute(
            update(OAuth2ClientDB)
            .where(OAuth2ClientDB.client_id == PUBLIC_CLIENT_ID)
            .values(grant_types=["urn:ietf:params:oauth:grant-type:device_code"])
        )
    fields = _request(str(PUBLIC_CLIENT_ID), CALLBACK)
    del fields["state"]
    response = await client.get("/oauth2/authorize", params=fields)
    assert response.status_code == status.HTTP_302_FOUND
    query = parse_qs(urlsplit(response.headers["location"]).query)
    assert query["error"] == ["unauthorized_client"]
    assert query["iss"] == [app.state.settings.oauth2.issuer]
    assert "state" not in query


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["GET", "POST"])
@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"scope": "unregistered"}, "invalid_scope"),
        ({"resource": "https://unregistered.example/"}, "invalid_target"),
    ],
)
async def test_error_callback_preserves_existing_query_and_opaque_state(
    app: FastAPI,
    client: httpx.AsyncClient,
    method: str,
    changes: dict[str, str],
    error: str,
) -> None:
    """Preserve raw query spelling and append exactly one response issuer."""
    await create_public_authorization_code_client(app, redirect_uri=CALLBACK)
    fields = _request(str(PUBLIC_CLIENT_ID), CALLBACK) | changes
    response = await client.request(
        method,
        "/oauth2/authorize",
        params=fields if method == "GET" else None,
        data=fields if method == "POST" else None,
    )
    assert response.status_code == status.HTTP_302_FOUND
    location = response.headers["location"]
    assert location.startswith(f"{CALLBACK}&")
    assert parse_qs(urlsplit(location).query) == {
        "next": ["a&b"],
        "tag": ["one", "two"],
        "hint": ["+"],
        "error": [error],
        "state": [STATE],
        "iss": [app.state.settings.oauth2.issuer],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "callback",
    [
        "https://client.example/cb?iss=old",
        "https://client.example/cb?x=1&%69%73s=old&iss=again",
        "https://client.example/cb?state",
        "https://client.example/cb?code=",
        "https://client.example/cb?#",
        "https://client.example/cb?error%5Fdescription=denied",
    ],
)
async def test_legacy_conflicting_callback_fails_locally(
    app: FastAPI, client: httpx.AsyncClient, callback: str
) -> None:
    """A stored callback predating validation cannot receive a code or error."""
    await create_public_authorization_code_client(app, redirect_uri=callback)
    fields = _request(str(PUBLIC_CLIENT_ID), callback)
    for scope in ("read", "unregistered"):
        response = await client.get(
            "/oauth2/authorize", params=fields | {"scope": scope}
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json() == {"error": "invalid_request"}
        assert "location" not in response.headers


@pytest.mark.asyncio
@app_settings(
    ui={"oauth2_interaction": "disabled"}, oauth2={"device_code_enabled": False}
)
async def test_disabled_interaction_denial_identifies_issuer(
    app: FastAPI, client: httpx.AsyncClient, verified_user_credentials: UserCredentials
) -> None:
    """A local login or consent requirement can produce a trusted denial."""
    await create_public_authorization_code_client(app, redirect_uri=CALLBACK)
    fields = _request(str(PUBLIC_CLIENT_ID), CALLBACK)
    for logged_in in (False, True):
        if logged_in:
            await login_browser_session(client, verified_user_credentials)
        response = await client.get("/oauth2/authorize", params=fields)
        assert response.status_code == status.HTTP_302_FOUND
        query = parse_qs(urlsplit(response.headers["location"]).query)
        assert query["error"] == ["access_denied"]
        assert query["iss"] == [app.state.settings.oauth2.issuer]
