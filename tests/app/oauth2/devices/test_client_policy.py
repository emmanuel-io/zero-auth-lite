"""Client and identity eligibility during Device Code exchange."""

from datetime import datetime, timedelta, UTC
from unittest.mock import AsyncMock

import pytest
from app.oauth2.clients.auth import ClientAuth
from app.oauth2.devices.dtos import DeviceAuthorizationReadDTO
from app.oauth2.devices.polling import (
    _load_device_identity,
    _reload_and_validate_device_client,
    _validate_initial_device_client,
)
from app.oauth2.errors import OAuth2InvalidGrantError, OAuth2ProtocolError
from app.oauth2.settings import OAuth2Settings
from sqlalchemy.ext.asyncio import AsyncSession

from app.oauth2.devices import polling
from tests.fixtures.oauth2_state import oauth2_client


pytestmark = pytest.mark.unit


@pytest.mark.parametrize("reason", ["disabled", "missing", "inactive"])
def test_initial_device_exchange_rejects_ineligible_clients(reason: str) -> None:
    """Reject unsupported clients before changing polling state."""
    settings = OAuth2Settings(device_code_enabled=reason != "disabled")
    client = oauth2_client().model_copy(update={"is_active": reason != "inactive"})
    auth = None if reason == "missing" else ClientAuth(client=client, method="public")
    with pytest.raises(OAuth2ProtocolError):
        _validate_initial_device_client(settings=settings, client_auth=auth)


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["grant", "scope", "openid"])
async def test_device_exchange_revalidates_client_grants_and_scope(
    monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    """Policy changes after user approval must still prevent token issuance."""
    client = oauth2_client()
    if reason == "grant":
        client = client.model_copy(update={"grant_types": ["authorization_code"]})
    auth = ClientAuth(client=client, method="public")
    monkeypatch.setattr(
        polling, "lock_and_reload_token_client", AsyncMock(return_value=auth)
    )
    now = datetime.now(UTC)
    authorization = DeviceAuthorizationReadDTO(
        id=1,
        device_code_hash="digest",
        user_code_hash="digest",
        client_id=client.client_id,
        scope="openid"
        if reason == "openid"
        else "unregistered"
        if reason == "scope"
        else "read",
        expires_at=now + timedelta(minutes=5),
        interval_seconds=5,
        user_id=1,
        organization_id=2,
        approved_at=now,
        created_at=now,
        updated_at=now,
    )
    session = AsyncMock(spec=AsyncSession)
    with pytest.raises(OAuth2ProtocolError):
        await _reload_and_validate_device_client(
            db_session=session, client_auth=auth, authorization=authorization
        )
    session.commit.assert_awaited_once()


@pytest.mark.asyncio
async def test_device_exchange_requires_a_current_eligible_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Deleted or inactive users cannot exchange approvals retained by a device."""
    monkeypatch.setattr(
        polling, "load_eligible_oauth2_user_identity", AsyncMock(return_value=None)
    )
    now = datetime.now(UTC)
    authorization = DeviceAuthorizationReadDTO(
        id=1,
        device_code_hash="digest",
        user_code_hash="digest",
        client_id=oauth2_client().client_id,
        scope="read",
        expires_at=now + timedelta(minutes=5),
        interval_seconds=5,
        user_id=1,
        organization_id=2,
        approved_at=now,
        created_at=now,
        updated_at=now,
    )
    with pytest.raises(OAuth2InvalidGrantError):
        await _load_device_identity(
            db_session=AsyncMock(spec=AsyncSession),
            client=oauth2_client(),
            authorization=authorization,
        )
