"""Unit tests for authentication notification request adapters."""

from unittest.mock import AsyncMock

import pytest
from app.api.v1.auth.email_verification import request_email_verification
from app.api.v1.auth.password_recovery import forgot_password
from app.api.v1.auth.schemas import EmailRequest
from app.notifications.protocols import NotificationPublisher
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.auth import email_verification, password_recovery


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_notification_request_adapters_delegate_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Delegate verification and password-reset intentions."""
    session = AsyncMock(spec=AsyncSession)
    publisher = AsyncMock(spec=NotificationPublisher)
    verify = AsyncMock()
    reset = AsyncMock()
    monkeypatch.setattr(email_verification, "request_account_verification", verify)
    monkeypatch.setattr(password_recovery, "request_password_reset", reset)

    await request_email_verification(
        payload=EmailRequest(email="user@example.com"),
        db_session=session,
        notification_publisher=publisher,
    )
    await forgot_password(
        payload=EmailRequest(email="user@example.com"),
        db_session=session,
        notification_publisher=publisher,
    )

    verify.assert_awaited_once_with(session, publisher, "user@example.com")
    reset.assert_awaited_once_with(session, publisher, "user@example.com")
