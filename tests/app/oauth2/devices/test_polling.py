"""Device polling state transitions using the canonical SQLite transactions."""

from datetime import datetime, timedelta, UTC
from unittest.mock import Mock

import pytest
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_device_authorization import OAuth2DeviceAuthorizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.oauth2.devices.polling import DevicePollStatus, evaluate_device_poll
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from app.oauth2.devices import polling
from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2_state import oauth2_client
from tests.identifiers import deterministic_uuid


pytestmark = pytest.mark.integration


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("missing", DevicePollStatus.INVALID),
        ("wrong-client", DevicePollStatus.INVALID),
        ("expired", DevicePollStatus.EXPIRED),
        ("denied", DevicePollStatus.DENIED),
        ("used", DevicePollStatus.INVALID),
        ("pending", DevicePollStatus.PENDING),
        ("recent", DevicePollStatus.SLOW_DOWN),
        ("old", DevicePollStatus.APPROVED),
        ("approved", DevicePollStatus.APPROVED),
    ],
)
async def test_polling_persists_only_the_selected_state_transition(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    verified_user_credentials: UserCredentials,
    state: str,
    expected: DevicePollStatus,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Persist retry state and expose approved authority only for its owner."""
    del verified_user_credentials
    now = datetime.now(UTC)
    clock = Mock(wraps=datetime)
    clock.now.return_value = now
    monkeypatch.setattr(polling, "datetime", clock)
    client = oauth2_client()
    async with isolated_session_factory.begin() as session:
        session.add(OAuth2ClientDB(**client.model_dump()))
        await session.flush()
        user = await session.scalar(select(UserDB))
        assert user is not None
        membership = await session.get(OrganizationMembershipDB, user.id)
        assert membership is not None
        row = OAuth2DeviceAuthorizationDB(
            device_code_hash="device-digest",
            user_code_hash="user-digest",
            client_id=client.client_id,
            scope="read",
            expires_at=now + timedelta(minutes=5),
            interval_seconds=5,
            user_id=user.id,
            organization_id=membership.organization_id,
            approved_at=now,
        )
        if state == "expired":
            row.expires_at = now - timedelta(days=1)
        if state == "denied":
            row.approved_at = None
            row.denied_at = now
        if state == "used":
            row.used_at = now
        if state == "pending":
            row.approved_at = None
            row.user_id = None
            row.organization_id = None
        if state == "recent":
            row.last_polled_at = now
        if state == "old":
            row.last_polled_at = now - timedelta(minutes=1)
        if state != "missing":
            session.add(row)
    decision = await evaluate_device_poll(
        session_factory=isolated_session_factory,
        device_code_hash="device-digest",
        client_id=deterministic_uuid("other-client")
        if state == "wrong-client"
        else client.client_id,
    )
    assert decision.status is expected
    assert (decision.authorization is not None) is (
        expected is DevicePollStatus.APPROVED
    )
    if state in {"pending", "recent"}:
        async with isolated_session_factory() as session:
            stored = await session.scalar(select(OAuth2DeviceAuthorizationDB))
            assert stored is not None
            assert stored.last_polled_at is not None
            assert stored.interval_seconds == (10 if state == "recent" else 5)
            assert stored.used_at is None
