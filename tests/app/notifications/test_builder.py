"""Tests for notification event boundaries."""

from dataclasses import replace
from datetime import datetime, UTC
from unittest.mock import AsyncMock, Mock

import pytest
from app.db.models.user import UserEmailDB
from app.identity.users.enums import UserEmailStatus
from app.notifications.builder import (
    AuthNotificationBuilder,
    UnsupportedNotificationEventError,
)
from app.notifications.event import NotificationEvent
from app.notifications.events import (
    AccountVerificationRequested,
    EmailChangeRequested,
    InviteCreated,
    NOTIFICATION_EVENT_CLASSES,
    PasswordResetRequested,
)
from app.settings.ui import UIURLs
from app.workflow_tokens.service import WorkflowTokenService
from sqlalchemy.ext.asyncio import AsyncSession

from tests.fixtures.oauth2_state import user_identity


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_notification_builder_rejects_unhandled_event() -> None:
    """Do not mistake a missing registered-event handler for a stale target."""
    builder = AuthNotificationBuilder(
        db_session=Mock(spec=AsyncSession),
        workflow_token_service=Mock(spec=WorkflowTokenService),
        workflow_urls=UIURLs(),
    )

    with pytest.raises(
        UnsupportedNotificationEventError,
        match=r"Unsupported notification event type: unknown\.event",
    ):
        await builder.build(NotificationEvent(event_type="unknown.event"))


def test_notification_builder_requires_a_handler_for_every_registered_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject a notification registry that has no exhaustive dispatch table."""
    monkeypatch.setattr(
        "app.notifications.builder.NOTIFICATION_EVENT_CLASSES",
        (*NOTIFICATION_EVENT_CLASSES, NotificationEvent),
    )

    with pytest.raises(
        UnsupportedNotificationEventError,
        match="Notification builders must match the registered event classes",
    ):
        AuthNotificationBuilder(
            db_session=Mock(spec=AsyncSession),
            workflow_token_service=Mock(spec=WorkflowTokenService),
            workflow_urls=UIURLs(),
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event_class",
    [
        AccountVerificationRequested,
        EmailChangeRequested,
        InviteCreated,
        PasswordResetRequested,
    ],
)
@pytest.mark.parametrize("unavailable", [True, False])
async def test_notification_does_not_issue_tokens_for_unavailable_or_inactive_targets(
    monkeypatch: pytest.MonkeyPatch,
    event_class: type[NotificationEvent],
    *,
    unavailable: bool,
) -> None:
    """Stale notifications must not issue credentials or disclose removed targets."""
    identity = user_identity()
    identity = replace(identity, user=replace(identity.user, is_active=False))
    email = UserEmailDB(
        id=1,
        user_id=1,
        email="user@example.com",
        normalized_email="user@example.com",
        status=UserEmailStatus.PENDING
        if event_class is EmailChangeRequested
        else UserEmailStatus.CURRENT,
    )
    tokens = AsyncMock(spec=WorkflowTokenService)
    builder = AuthNotificationBuilder(
        db_session=Mock(spec=AsyncSession),
        workflow_token_service=tokens,
        workflow_urls=UIURLs(),
    )
    monkeypatch.setattr(
        builder,
        "_identity_and_email",
        AsyncMock(return_value=None if unavailable else (identity, email)),
    )
    event = event_class(user_public_id=identity.user.public_id, user_email_id=1)
    assert await builder.build(event) is None
    tokens.issue_token_for_event.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "event_class",
    [
        AccountVerificationRequested,
        EmailChangeRequested,
        InviteCreated,
        PasswordResetRequested,
    ],
)
async def test_consumed_notification_token_produces_no_message(
    monkeypatch: pytest.MonkeyPatch, event_class: type[NotificationEvent]
) -> None:
    """A retried event whose token has been used does not send another link."""
    identity = user_identity()
    identity = replace(identity, user=replace(identity.user, invitation_pending=True))
    email = UserEmailDB(
        id=1,
        user_id=1,
        email="user@example.com",
        normalized_email="user@example.com",
        status=UserEmailStatus.PENDING
        if event_class is EmailChangeRequested
        else UserEmailStatus.CURRENT,
        verified_at=None,
    )
    tokens = AsyncMock(spec=WorkflowTokenService)
    tokens.issue_token_for_event.return_value = None
    builder = AuthNotificationBuilder(
        db_session=Mock(spec=AsyncSession),
        workflow_token_service=tokens,
        workflow_urls=UIURLs(),
    )
    monkeypatch.setattr(
        builder, "_identity_and_email", AsyncMock(return_value=(identity, email))
    )
    event = event_class(
        user_public_id=identity.user.public_id,
        user_email_id=1,
        occurred_at=datetime.now(UTC),
    )
    assert await builder.build(event) is None
    tokens.issue_token_for_event.assert_awaited_once()
