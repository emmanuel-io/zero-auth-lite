"""Refresh-token validation at collaborator failure boundaries."""

from dataclasses import replace
from datetime import datetime, timedelta, UTC
from unittest.mock import AsyncMock

import pytest
from app.oauth2.clients.auth import ClientAuth
from app.oauth2.errors import OAuth2InvalidGrantError
from app.oauth2.settings import OAuth2Settings
from app.oauth2.tokens.refresh import (
    _load_refresh_identity,
    _require_unexpired_refresh_family,
    _validate_refresh_client,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.oauth2.tokens import refresh
from tests.fixtures.oauth2_state import oauth2_client, token_family


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_refresh_expiry_cleanup_precedes_protocol_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persist expiry cleanup even though the caller returns invalid_grant."""
    family = token_family()
    family = replace(
        family,
        token_state=family.token_state.model_copy(
            update={"refresh_expires_at": datetime.now(UTC) - timedelta(days=1)}
        ),
    )
    cleanup = AsyncMock()
    monkeypatch.setattr(refresh, "expire_refresh_family", cleanup)
    with pytest.raises(OAuth2InvalidGrantError):
        await _require_unexpired_refresh_family(
            family=family, session_factory=AsyncMock(), refresh_hash="digest"
        )
    assert cleanup.await_args.kwargs["session_id"] == family.session.id
    assert cleanup.await_args.kwargs["refresh_hash"] == "digest"


@pytest.mark.asyncio
@pytest.mark.parametrize("policy", ["missing", "grant", "scope", "oidc", "ended"])
async def test_refresh_revalidates_current_client_policy(
    monkeypatch: pytest.MonkeyPatch, policy: str
) -> None:
    """Reject stale family authority when client policy or session state changes."""
    client = oauth2_client()
    family = token_family()
    if policy == "grant":
        client = client.model_copy(update={"grant_types": ["authorization_code"]})
    if policy == "scope":
        client = client.model_copy(update={"scopes": []})
    if policy == "oidc":
        family = replace(family, session=replace(family.session, scope="openid"))
    if policy == "ended":
        family = replace(
            family, session=replace(family.session, ended_at=datetime.now(UTC))
        )
    auth = ClientAuth(client=client, method="public")
    reload_client = AsyncMock(return_value=None if policy == "missing" else auth)
    monkeypatch.setattr(refresh, "lock_and_reload_token_client", reload_client)
    session = AsyncMock(spec=AsyncSession)
    with pytest.raises(OAuth2InvalidGrantError):
        await _validate_refresh_client(
            db_session=session,
            settings=OAuth2Settings().model_copy(update={"oidc_enabled": False}),
            client_auth=None if policy == "missing" else auth,
            family=family,
        )
    assert session.commit.await_count == int(policy != "missing")


@pytest.mark.asyncio
async def test_refresh_requires_a_live_user_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A family with a deleted or ineligible user cannot mint replacement tokens."""
    monkeypatch.setattr(
        refresh, "load_eligible_oauth2_user_identity", AsyncMock(return_value=None)
    )
    with pytest.raises(OAuth2InvalidGrantError):
        await _load_refresh_identity(
            db_session=AsyncMock(spec=AsyncSession),
            client=oauth2_client(),
            family=token_family(),
        )
