"""Cross-surface checks for actor resolution and revocation."""

from typing import Literal

import httpx
import pytest
from app.settings.state import get_settings_snapshot
from fastapi import FastAPI, status
from sqlalchemy import event

from tests.fixtures.auth import issue_user_token, UserCredentials
from tests.identifiers import TEST_USER_CLIENT_ID
from tests.routes.api.helpers import login_headers


pytestmark = pytest.mark.api


@pytest.mark.asyncio
@pytest.mark.parametrize("transport", ["cookie", "bearer"])
@pytest.mark.parametrize(
    "endpoint",
    [
        ("/api/v1/me", "profile:read"),
        ("/api/v1/organization", "organization:read"),
        ("/api/v1/organization/users", "organization:read"),
        ("/api/v1/server/organizations", "organizations:read"),
        ("/api/v1/server/users", "users:read"),
    ],
)
async def test_protected_read_resolves_actor_once_and_observes_revocation(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    transport: Literal["cookie", "bearer"],
    endpoint: tuple[str, str],
) -> None:
    """Read one credential record per request and recheck it after revocation."""
    path, scope = endpoint
    if transport == "cookie":
        csrf = await login_headers(client, verified_user_credentials)
        cookie_name = get_settings_snapshot(app).browser_session.cookie_name
        headers = {"Cookie": f"{cookie_name}={client.cookies[cookie_name]}"}
        lookup = "WHERE browser_session.id = "
    else:
        issued = await issue_user_token(
            app, client, verified_user_credentials, scope=scope
        )
        assert issued.status_code == status.HTTP_200_OK
        token = issued.json()["access_token"]
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {token}"}
        lookup = "WHERE oauth2_token_state.access_token_hash = "

    credential_reads = 0

    def observe_statement(statement: str, **_context: object) -> None:
        """Count lookups against the persisted credential without examining values."""
        nonlocal credential_reads
        query = " ".join(statement.split())
        if query.startswith("SELECT ") and lookup in query:
            credential_reads += 1

    engine = app.state.core_engine.sync_engine
    event.listen(engine, "after_cursor_execute", observe_statement, named=True)
    try:
        protected = await client.get(path, headers=headers)
    finally:
        event.remove(engine, "after_cursor_execute", observe_statement)

    assert protected.status_code == status.HTTP_200_OK
    assert credential_reads == 1

    if transport == "cookie":
        revoked = await client.post("/api/v1/sessions/logout", headers=csrf)
        assert revoked.status_code == status.HTTP_204_NO_CONTENT
    else:
        revoked = await client.post(
            "/oauth2/revoke",
            data={
                "token": token,
                "token_type_hint": "access_token",
                "client_id": str(TEST_USER_CLIENT_ID),
            },
        )
        assert revoked.status_code == status.HTTP_200_OK

    assert (
        await client.get(path, headers=headers)
    ).status_code == status.HTTP_401_UNAUTHORIZED
