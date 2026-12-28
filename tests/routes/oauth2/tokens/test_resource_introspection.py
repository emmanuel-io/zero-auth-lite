"""Introspection authority is separate from the grant that issued a token."""

from datetime import datetime, timedelta, UTC

import httpx
import pytest
from app.db.models.oauth2_session import OAuth2SessionDB
from app.db.models.oauth2_token_state import OAuth2TokenStateDB
from app.oauth2.signing.keys import get_verify_keys
from app.oauth2.tokens.verification import verify_access_token
from fastapi import FastAPI, status
from sqlalchemy import select, update

from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2 import (
    authorization_code_from_redirect,
    CODE_VERIFIER,
    create_confidential_authorization_code_client,
    create_confidential_machine_client,
    request_authorization_code,
    request_user_token,
)
from tests.fixtures.oauth2_resources import (
    CLIENTS_PATH,
    RESOURCE_A,
    RESOURCE_B,
    setup_resource_client,
)
from tests.identifiers import CONFIDENTIAL_CLIENT_ID, MACHINE_CLIENT_ID


@pytest.mark.asyncio
async def test_resource_inspector_has_only_assigned_access(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """An inspector can read A's current access state but cannot issue or revoke it."""
    handle = await setup_resource_client(client, verified_user_credentials)
    secret = await create_confidential_machine_client(app)
    auth = (str(MACHINE_CLIENT_ID), secret)
    tokens = await handle.issue()
    other = await handle.issue(RESOURCE_B)
    legacy = await request_user_token(app, client, verified_user_credentials)

    inactive = {"active": False}
    assert await _inspect(client, auth, tokens["access_token"]) == inactive
    path = f"{CLIENTS_PATH}/{MACHINE_CLIENT_ID}/resources"
    assignment = {"resource_id": handle.ids[RESOURCE_A], "can_introspect": True}
    policy = {"resource_policy": "resource_bound", "assignments": [assignment]}
    response = await client.put(path, headers=handle.headers, json=policy)
    assert response.status_code == status.HTTP_200_OK
    active = await _inspect(client, auth, tokens["access_token"])
    assert active["active"] is True
    assert active["client_id"] == handle.client_id
    assert active["aud"] == active["resource"] == RESOURCE_A
    assert active["iss"] == app.state.settings.oauth2.issuer
    assert active["scope"] == "read"
    assert active["sub"]
    assert active["organization"]
    assert await _inspect(client, auth, other["access_token"]) == inactive
    assert await _inspect(client, auth, tokens["refresh_token"]) == inactive
    assert await _inspect(client, auth, legacy.json()["access_token"]) == inactive
    assert await _inspect(client, auth, "unknown") == inactive

    grant = await client.post(
        "/oauth2/token", data={"grant_type": "client_credentials"}, auth=auth
    )
    assert grant.json() == {"error": "invalid_target"}
    for token in (tokens["access_token"], tokens["refresh_token"]):
        result = await client.post("/oauth2/revoke", data={"token": token}, auth=auth)
        assert result.status_code == status.HTTP_200_OK
    assert await _inspect(client, auth, tokens["access_token"]) == active

    rotated = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "client_id": handle.client_id,
            "refresh_token": tokens["refresh_token"],
            "resource": RESOURCE_A,
        },
    )
    assert rotated.status_code == status.HTTP_200_OK
    new_access = rotated.json()["access_token"]
    assert await _inspect(client, auth, tokens["access_token"]) == inactive
    assert (await _inspect(client, auth, new_access))["active"] is True
    result = await client.put(
        path, headers=handle.headers, json=policy | {"assignments": []}
    )
    assert result.status_code == status.HTTP_200_OK
    assert await _inspect(client, auth, new_access) == inactive
    result = await client.put(path, headers=handle.headers, json=policy)
    assert result.status_code == status.HTTP_200_OK
    assert (await _inspect(client, auth, new_access))["active"] is True
    revoked = await client.post(
        "/oauth2/revoke", data={"client_id": handle.client_id, "token": new_access}
    )
    assert revoked.status_code == status.HTTP_200_OK
    assert await _inspect(client, auth, new_access) == inactive
    assert _local_subject(app, new_access) == active["sub"]


async def _inspect(
    client: httpx.AsyncClient, auth: tuple[str, str], token: str
) -> dict[str, object]:
    """Ask the server using only the resource server's own credentials."""
    result = await client.post("/oauth2/introspect", data={"token": token}, auth=auth)
    assert result.status_code == status.HTTP_200_OK
    assert result.headers["cache-control"] == "no-store"
    return result.json()


def _local_subject(app: FastAPI, new_access: str) -> str:
    """Check that local JWT verification cannot observe persisted revocation."""
    settings = app.state.settings.oauth2
    verified = verify_access_token(
        token=new_access,
        issuer=settings.issuer,
        key=get_verify_keys(settings),
        access_token_audience=RESOURCE_A,
        resource_bound=True,
    )
    return verified.subject


@pytest.mark.asyncio
async def test_resource_owner_introspection_remains_separate(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """An issuing confidential client retains access to its own token pair."""
    handle = await setup_resource_client(client, verified_user_credentials)
    secret = await create_confidential_authorization_code_client(app)
    auth = (str(CONFIDENTIAL_CLIENT_ID), secret)
    path = f"{CLIENTS_PATH}/{CONFIDENTIAL_CLIENT_ID}/resources"
    result = await client.put(
        path,
        headers=handle.headers,
        json={
            "resource_policy": "resource_bound",
            "assignments": [
                {"resource_id": handle.ids[RESOURCE_B], "scopes": ["read"]}
            ],
        },
    )
    assert result.status_code == status.HTTP_200_OK
    callback = "https://confidential.example/callback"
    consent = await request_authorization_code(
        client,
        login_response=handle.login,
        client_id=str(CONFIDENTIAL_CLIENT_ID),
        redirect_uri=callback,
        resource=RESOURCE_B,
    )
    result = await client.post(
        "/oauth2/token",
        auth=auth,
        data={
            "grant_type": "authorization_code",
            "code": authorization_code_from_redirect(consent),
            "redirect_uri": callback,
            "resource": RESOURCE_B,
            "code_verifier": CODE_VERIFIER,
        },
    )
    assert result.status_code == status.HTTP_200_OK
    for token in (result.json()["access_token"], result.json()["refresh_token"]):
        view = await _inspect(client, auth, token)
        assert view["active"] is True
        assert view["resource"] == RESOURCE_B
    other = await handle.issue(RESOURCE_B)
    assert await _inspect(client, auth, other["access_token"]) == {"active": False}


@pytest.mark.asyncio
async def test_external_introspection_checks_stored_expiry(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """An otherwise valid signature cannot override the stored expiry."""
    handle = await setup_resource_client(client, verified_user_credentials)
    secret = await create_confidential_machine_client(app)
    auth = (str(MACHINE_CLIENT_ID), secret)
    policy = {
        "resource_policy": "resource_bound",
        "assignments": [
            {"resource_id": handle.ids[RESOURCE_A], "can_introspect": True}
        ],
    }
    result = await client.put(
        f"{CLIENTS_PATH}/{MACHINE_CLIENT_ID}/resources",
        headers=handle.headers,
        json=policy,
    )
    assert result.status_code == status.HTTP_200_OK
    token = (await handle.issue())["access_token"]
    assert (await _inspect(client, auth, token))["active"] is True
    async with app.state.core_session_factory.begin() as session:
        await session.execute(
            update(OAuth2TokenStateDB)
            .where(
                OAuth2TokenStateDB.session_id.in_(
                    select(OAuth2SessionDB.id).where(
                        OAuth2SessionDB.resource_id.is_not(None)
                    )
                )
            )
            .values(access_expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert await _inspect(client, auth, token) == {"active": False}
