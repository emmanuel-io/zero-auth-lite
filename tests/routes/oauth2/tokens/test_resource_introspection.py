"""Introspection authority is separate from the grant that issued a token."""

from datetime import datetime, timedelta, UTC
from uuid import UUID

import httpx
import pytest
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_session import OAuth2SessionDB
from app.db.models.oauth2_token_state import OAuth2TokenStateDB
from app.db.models.user import UserDB
from app.oauth2.signing.keys import get_verify_keys
from app.oauth2.tokens.verification import verify_access_token
from fastapi import FastAPI, status
from sqlalchemy import select, update

from tests.fixtures.auth import current_user_id_for_email, UserCredentials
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
@pytest.mark.parametrize("change", ["none", "inactive_user", "grant_removed"])
async def test_resource_owner_introspection_remains_separate(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    change: str,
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
    pair = (result.json()["access_token"], result.json()["refresh_token"])
    for token in pair:
        view = await _inspect(client, auth, token)
        assert view["active"] is True
        assert view["resource"] == RESOURCE_B
    other = await handle.issue(RESOURCE_B)
    assert await _inspect(client, auth, other["access_token"]) == {"active": False}
    if change == "none":
        return

    # Exercise live eligibility independently of the management layer's
    # eager revocation. Keep both authentic tokens in the original family.
    async with app.state.core_session_factory.begin() as session:
        if change == "inactive_user":
            await session.execute(
                update(UserDB)
                .where(
                    UserDB.id
                    == current_user_id_for_email(verified_user_credentials.email)
                )
                .values(is_active=False)
            )
        else:
            await session.execute(
                update(OAuth2ClientDB)
                .where(OAuth2ClientDB.client_id == CONFIDENTIAL_CLIENT_ID)
                .values(grant_types=["client_credentials"])
            )
    for token in pair:
        assert await _inspect(client, auth, token) == {"active": False}


@pytest.mark.asyncio
async def test_default_token_cannot_survive_a_client_mode_change(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Check the live mode independently of token deletion, then verify revocation."""
    handle = await setup_resource_client(client, verified_user_credentials)
    auth = (str(MACHINE_CLIENT_ID), await create_confidential_machine_client(app))
    result = await client.post(
        "/oauth2/token", auth=auth, data={"grant_type": "client_credentials"}
    )
    assert result.status_code == status.HTTP_200_OK
    token = result.json()["access_token"]
    assert (await _inspect(client, auth, token))["active"] is True
    async with app.state.core_session_factory.begin() as session:
        await session.execute(
            update(OAuth2ClientDB)
            .where(OAuth2ClientDB.client_id == MACHINE_CLIENT_ID)
            .values(resource_policy="resource_bound")
        )
    assert await _inspect(client, auth, token) == {"active": False}
    result = await client.put(
        f"{CLIENTS_PATH}/{MACHINE_CLIENT_ID}/resources",
        headers=handle.headers,
        json={"resource_policy": "default", "assignments": []},
    )
    assert result.status_code == status.HTTP_200_OK
    assert await _inspect(client, auth, token) == {"active": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["mode", "grant", "assignment"])
async def test_client_policy_reduction_revokes_resource_authority(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    change: str,
) -> None:
    """Management revokes the family even when the previous policy is restored."""
    handle = await setup_resource_client(client, verified_user_credentials)
    auth = (str(MACHINE_CLIENT_ID), await create_confidential_machine_client(app))
    result = await client.put(
        f"{CLIENTS_PATH}/{MACHINE_CLIENT_ID}/resources",
        headers=handle.headers,
        json={
            "resource_policy": "resource_bound",
            "assignments": [
                {"resource_id": handle.ids[RESOURCE_A], "can_introspect": True}
            ],
        },
    )
    assert result.status_code == status.HTTP_200_OK
    pair = await handle.issue()
    token = pair["access_token"]
    assert (await _inspect(client, auth, token))["active"] is True
    if change == "grant":
        path = f"{CLIENTS_PATH}/{handle.client_id}"
        original = {
            "name": "Test application",
            "grant_types": ["authorization_code", "refresh_token"],
            "redirect_uris": ["https://client.example/callback"],
            "scopes": ["read", "write", "openid"],
            "is_confidential": False,
            "requires_consent": True,
            "is_active": True,
        }
        restricted = original | {
            "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
            "redirect_uris": [],
        }
    else:
        path = handle.policy_path
        original = (await client.get(path, headers=handle.headers)).json()
        restricted = {
            "resource_policy": "default" if change == "mode" else "resource_bound",
            "assignments": [],
        }
    for policy in (restricted, original):
        response = await client.put(path, headers=handle.headers, json=policy)
        assert response.status_code == status.HTTP_200_OK
        assert await _inspect(client, auth, token) == {"active": False}
    async with app.state.core_session_factory() as session:
        assert (
            await session.scalar(
                select(OAuth2TokenStateDB)
                .join(OAuth2SessionDB)
                .where(OAuth2SessionDB.client_id == UUID(handle.client_id))
            )
            is None
        )
    assert (await _inspect(client, auth, (await handle.issue())["access_token"]))[
        "active"
    ] is True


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
