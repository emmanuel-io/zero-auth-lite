"""Complete real identity workflows using links from locally captured mail."""

from datetime import datetime, UTC
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from app.db.models.notification_outbox import NotificationOutboxDB
from app.db.models.workflow_token import UserWorkflowTokenDB
from app.mail.capture.mailbox import CapturedEmail, CaptureMailbox
from app.mail.capture.provider import CaptureMailProvider
from app.notifications.dispatcher import dispatch_pending_once
from fastapi import FastAPI
from sqlalchemy import func, select, update
from sqlalchemy.exc import OperationalError

from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.routes import BrowserClientFactory
from tests.routes.api.helpers import login_headers


pytestmark = [
    pytest.mark.api,
    pytest.mark.asyncio,
    pytest.mark.parametrize(
        "settings_overrides",
        [
            {"mail": {"enabled": True, "provider": "capture"}},
        ],
        indirect=True,
    ),
]
PASSWORD = "S3cretPass1!"  # noqa: S105


async def _register(
    client: httpx.AsyncClient, email: str = "capture@example.com"
) -> None:
    """Publish the verification event through the canonical registration route."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "password": PASSWORD,
            "organization_name": "Capture Tests",
        },
    )
    assert response.status_code == 201  # noqa: PLR2004


async def _messages(app: FastAPI) -> list[CapturedEmail]:
    """Read accepted deliveries through a fresh mailbox transaction."""
    async with app.state.core_session_factory() as session:
        mailbox = CaptureMailbox(session)
        summaries = await mailbox.list_messages()
        messages = [await mailbox.get_message(row.id) for row in summaries]
        assert all(message is not None for message in messages)
        return [message for message in messages if message is not None]


def _token(message: CapturedEmail) -> str:
    """Extract the real bearer link rendered into the plain-text template."""
    assert message.text_body
    assert message.html_body
    urls = [word for word in message.text_body.split() if word.startswith("https://")]
    tokens = [parse_qs(urlsplit(url).query).get("token", []) for url in urls]
    token = next(values[0] for values in tokens if values)
    assert token in message.html_body
    return token


async def _dispatch(app: FastAPI) -> int:
    """Use actual provider selection, renderer, builder, token service and leases."""
    return await dispatch_pending_once(
        app.state.core_session_factory, app.state.settings
    )


async def test_capture_does_not_store_operator_password_setting_mail(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep operator reset and invitation credentials out of retained captures."""
    reset = await client.post(
        "/api/v1/auth/password/forgot",
        json={"email": verified_user_credentials.email},
    )
    assert reset.status_code == 204  # noqa: PLR2004

    headers = await login_headers(client, verified_user_credentials)
    operators = await client.get(
        "/api/v1/server/users", params={"q": verified_user_credentials.email}
    )
    assert operators.status_code == 200  # noqa: PLR2004
    invitation = await client.post(
        "/api/v1/server/users",
        json={
            "organization_id": operators.json()["items"][0]["organization_id"],
            "email": "new-operator@example.com",
            "is_operator": True,
        },
        headers=headers,
    )
    assert invitation.status_code == 201  # noqa: PLR2004
    assert await _dispatch(app) == 2  # noqa: PLR2004
    assert await _messages(app) == []
    async with app.state.core_session_factory() as session:
        assert await session.scalar(select(UserWorkflowTokenDB)) is None


async def test_operator_promotion_invalidates_existing_credential_mail(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Expire outstanding password-setting links at the operator role boundary."""
    headers = await login_headers(client, verified_user_credentials)
    invitation = await client.post(
        "/api/v1/organization/users",
        json={"email": "pending-member@example.com"},
        headers=headers,
    )
    assert invitation.status_code == 201  # noqa: PLR2004
    assert await _dispatch(app) == 1
    assert len(await _messages(app)) == 1
    async with app.state.core_session_factory() as session:
        token = await session.scalar(select(UserWorkflowTokenDB))
        assert token is not None
        assert token.used_at is None

    promotion = await client.patch(
        f"/api/v1/server/users/{invitation.json()['id']}",
        json={"is_operator": True},
        headers=headers,
    )
    assert promotion.status_code == 200  # noqa: PLR2004
    async with app.state.core_session_factory() as session:
        invalidated_token = await session.scalar(select(UserWorkflowTokenDB))
        assert invalidated_token is not None
        assert invalidated_token.used_at is not None


async def test_registration_password_recovery_and_email_change(
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Use captured links to verify, recover credentials, and change an address."""
    await _register(client)
    assert await _dispatch(app) == 1
    message = (await _messages(app))[0]
    assert message.recipients[0].email == "capture@example.com"
    token = _token(message)
    for expected in (204, 400):
        response = await client.post(
            "/api/v1/auth/email/verify/confirm", json={"token": token}
        )
        assert response.status_code == expected

    response = await client.post(
        "/api/v1/auth/password/forgot", json={"email": "capture@example.com"}
    )
    assert response.status_code == 204  # noqa: PLR2004
    assert await _dispatch(app) == 1
    token = _token((await _messages(app))[0])
    response = await client.post(
        "/api/v1/auth/password/reset",
        json={"token": token, "password": "NewS3cretPass2!"},
    )
    assert response.status_code == 204  # noqa: PLR2004
    credentials = UserCredentials(
        email="capture@example.com",
        password="NewS3cretPass2!",  # noqa: S106
    )
    headers = await login_headers(client, credentials)
    response = await client.patch(
        "/api/v1/me", json={"email": "changed@example.com"}, headers=headers
    )
    assert response.status_code == 200  # noqa: PLR2004
    assert await _dispatch(app) == 1
    message = (await _messages(app))[0]
    assert message.recipients[0].email == "changed@example.com"
    response = await client.post(
        "/api/v1/auth/email/change/confirm", json={"token": _token(message)}
    )
    assert response.status_code == 204  # noqa: PLR2004
    client.cookies.clear()
    response = await login_browser(
        client,
        UserCredentials(email="changed@example.com", password=credentials.password),
    )
    assert response.status_code == 204  # noqa: PLR2004


async def test_organization_invitation_from_capture(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    browser_client_factory: BrowserClientFactory,
) -> None:
    """Capture the administrator's invitation and complete its actual identity flow."""
    headers = await login_headers(client, verified_user_credentials)
    response = await client.post(
        "/api/v1/organization/users",
        json={"email": "invited@example.com"},
        headers=headers,
    )
    assert response.status_code == 201  # noqa: PLR2004
    assert await _dispatch(app) == 1
    message = (await _messages(app))[0]
    assert message.recipients[0].email == "invited@example.com"
    token = _token(message)
    for expected in (204, 400):
        response = await client.post(
            "/api/v1/auth/invite/accept", json={"token": token, "password": PASSWORD}
        )
        assert response.status_code == expected
    async with browser_client_factory() as invited:
        response = await login_browser(
            invited, UserCredentials(email="invited@example.com", password=PASSWORD)
        )
        assert response.status_code == 204  # noqa: PLR2004


@pytest.mark.parametrize("failure", ["capture", "finalize"])
async def test_retry_reuses_tokens_and_accepts_duplicate_captures(
    app: FastAPI,
    client: httpx.AsyncClient,
    failure: str,
) -> None:
    """Retry delivery and accept duplicates after interrupted finalization."""
    await _register(client)
    target = (
        patch.object(
            CaptureMailProvider,
            "send",
            side_effect=OperationalError("insert", {}, RuntimeError("busy")),
        )
        if failure == "capture"
        else patch(
            "app.notifications.dispatcher._finalize_claim",
            side_effect=RuntimeError("interrupted finalization"),
        )
    )
    with target:
        assert await _dispatch(app) == 0
    before = await _messages(app)
    assert len(before) == int(failure == "finalize")
    async with app.state.core_session_factory() as session:
        event = (await session.scalars(select(NotificationOutboxDB))).one()
        assert event.processed_at is None
        assert event.attempt_count == 1
        token_id = await session.scalar(select(UserWorkflowTokenDB.id))
        await session.execute(
            update(NotificationOutboxDB).values(available_at=datetime.now(UTC))
        )
        await session.commit()
    assert await _dispatch(app) == 1
    after = await _messages(app)
    assert len(after) == 1 + len(before)
    async with app.state.core_session_factory() as session:
        assert (
            await session.scalar(select(func.count()).select_from(UserWorkflowTokenDB))
            == 1
        )
        assert await session.scalar(select(UserWorkflowTokenDB.id)) == token_id
    if before:
        assert _token(after[0]) == _token(before[0])
        assert after[0].id != before[0].id
    token = _token(after[0])
    for expected in (204, 400):
        response = await client.post(
            "/api/v1/auth/email/verify/confirm", json={"token": token}
        )
        assert response.status_code == expected


async def test_oversize_capture_is_permanent_without_sensitive_error(
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Do not retry the same oversized rendered notification forever."""
    await _register(client)
    settings = app.state.settings.model_copy(
        update={
            "mail": app.state.settings.mail.model_copy(
                update={
                    "capture": app.state.settings.mail.capture.model_copy(
                        update={"max_message_bytes": 1}
                    ),
                }
            ),
        }
    )
    assert await dispatch_pending_once(app.state.core_session_factory, settings) == 1
    assert await _messages(app) == []
    async with app.state.core_session_factory() as session:
        row = (await session.scalars(select(NotificationOutboxDB))).one()
        assert row.processing_result == "failed_permanent"
        assert (
            row.last_error == "[CAPTURED_MESSAGE_TOO_LARGE] "
            "Rendered mail exceeds the capture message-size limit."
        )


async def test_disabled_capture_creates_neither_messages_nor_tokens(
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Keep disabled-mail discard behavior despite explicit capture selection."""
    await _register(client)
    settings = app.state.settings.model_copy(
        update={
            "mail": app.state.settings.mail.model_copy(update={"enabled": False}),
        }
    )
    assert await dispatch_pending_once(app.state.core_session_factory, settings) == 1
    assert await _messages(app) == []
    async with app.state.core_session_factory() as session:
        assert (
            await session.scalar(select(func.count()).select_from(UserWorkflowTokenDB))
            == 0
        )
        row = (await session.scalars(select(NotificationOutboxDB))).one()
        assert row.processing_result == "discarded_email_disabled"
