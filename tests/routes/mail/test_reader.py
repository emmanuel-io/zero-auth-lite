"""Private full-page and HTMX mailbox inspection through the canonical app."""

import logging
import re
from datetime import datetime, timedelta, UTC
from unittest.mock import patch

import httpx
import pytest
from app.db.models.captured_email import CapturedEmailDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.identity.users.enums import OrganizationMembershipRole
from app.mail.capture.mailbox import CaptureMailbox
from app.mail.capture.provider import CaptureMailProvider
from app.mail.schemas import EmailAddress, EmailMessage
from app.web.rendering import CONTENT_SECURITY_POLICY
from fastapi import FastAPI
from sqlalchemy import update

from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.settings import app_settings


pytestmark = [
    pytest.mark.api,
    pytest.mark.asyncio,
    app_settings(
        mail={"enabled": True, "provider": "capture"}, ui={"mail_reader_enabled": True}
    ),
]


def _security(response: httpx.Response) -> None:
    """Check every private-reader response, including redirects and errors."""
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Pragma"] == "no-cache"
    assert response.headers["X-Robots-Tag"] == "noindex, nofollow, noarchive"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Content-Security-Policy"] == CONTENT_SECURITY_POLICY


async def _capture(
    app: FastAPI,
    *,
    subject: str = "Test message",
    text: str = "Plain text",
    html: str = "<p>HTML</p>",
    display_name: str | None = None,
) -> int:
    """Commit a real capture without bypassing the provider's persistence path."""
    await CaptureMailProvider(
        app.state.settings.mail, app.state.core_session_factory
    ).send(
        EmailMessage(
            subject=subject,
            to=[
                EmailAddress(
                    email="recipient@example.com", name=display_name or "Recipient"
                )
            ],
            from_email=EmailAddress(
                email="sender@example.com", name=display_name or "Sender"
            ),
            reply_to=EmailAddress(email="reply@example.com"),
            text_body=text,
            html_body=html,
        )
    )
    async with app.state.core_session_factory() as session:
        return (await CaptureMailbox(session).list_messages())[0].id


@pytest.mark.parametrize("htmx", [False, True])
@pytest.mark.parametrize(
    "identity", ["anonymous", "member", "admin", "inactive", "operator"]
)
async def test_all_reader_views_require_current_operator_authority(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    identity: str,
    *,
    htmx: bool,
) -> None:
    """Authorize full/fragment list and detail before revealing mailbox contents."""
    message_id = await _capture(app, subject="Private subject")
    if identity in {"member", "admin"}:
        async with app.state.core_session_factory() as session:
            await session.execute(update(UserDB).values(is_operator=False))
            await session.execute(
                update(OrganizationMembershipDB).values(
                    role=OrganizationMembershipRole.MEMBER
                    if identity == "member"
                    else OrganizationMembershipRole.ADMIN
                )
            )
            await session.commit()
    if identity != "anonymous":
        await login_browser(client, verified_user_credentials)
    if identity == "inactive":
        async with app.state.core_session_factory() as session:
            await session.execute(update(UserDB).values(is_active=False))
            await session.commit()
    headers = {"HX-Request": "true"} if htmx else {}
    for path in ("/mail/", f"/mail/{message_id}", "/mail/999999", "/mail/unknown/path"):
        response = await client.get(path, headers=headers)
        _security(response)
        if identity in {"anonymous", "inactive"}:
            assert response.status_code == (204 if htmx else 303)
            target = response.headers["HX-Redirect" if htmx else "location"]
            assert target.startswith("/login?")
            assert "Private subject" not in response.text
        elif identity != "operator":
            assert response.status_code == 403  # noqa: PLR2004
            assert "Private subject" not in response.text
        else:
            assert response.status_code == (
                404 if "999999" in path or "unknown" in path else 200
            )


async def test_inbox_empty_state_navigation_assets_and_fragment(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Reuse the management shell and assets, returning only results to HTMX."""
    await login_browser(client, verified_user_credentials)
    full = await client.get("/mail/")
    fragment = await client.get("/mail/", headers={"HX-Request": "true"})
    for response in (full, fragment):
        assert response.status_code == 200  # noqa: PLR2004
        assert "No unexpired captured messages" in response.text
        assert response.headers["Vary"] == "HX-Request"
        _security(response)
    assert "not delivered externally" in full.text
    assert 'hx-target="#mail-results"' in full.text
    assert "<html" in full.text
    assert "<html" not in fragment.text
    assert 'href="/mail/"' in (await client.get("/management")).text
    assert (await client.get("/static/zero-auth-lite.css")).status_code == 200  # noqa: PLR2004
    assert (
        await client.get("/static/vendor/htmx-4.0.0-beta6.min.js")
    ).status_code == 200  # noqa: PLR2004
    assert "/mail/" not in (await client.get("/api/docs/openapi.json")).json()["paths"]


async def test_inbox_cursor_pagination_and_detail_metadata(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Bound the list to 25, order newest first and preserve inspection metadata."""
    ids = [await _capture(app, subject=f"Subject {index:02}") for index in range(27)]
    await login_browser(client, verified_user_credentials)
    first = await client.get("/mail/")
    assert len(re.findall(r'href="/mail/\d+"', first.text)) == 25  # noqa: PLR2004
    assert first.text.index("Subject 26") < first.text.index("Subject 25")
    assert "Subject 00" not in first.text
    next_page = await client.get(
        f"/mail/?before_id={ids[2]}", headers={"HX-Request": "true"}
    )
    assert "Subject 01" in next_page.text
    assert "Subject 00" in next_page.text
    assert "Older messages" not in next_page.text
    assert "Back to newest" in next_page.text
    detail = await client.get(f"/mail/{ids[-1]}")
    _security(detail)
    for value in (
        "Sender",
        "sender@example.com",
        "recipient@example.com",
        "reply@example.com",
        "Created (UTC)",
        "Expires (UTC)",
        "Plain text",
        "&lt;p&gt;HTML&lt;/p&gt;",
    ):
        assert value in detail.text


async def test_expired_and_missing_messages_share_the_same_not_found_behavior(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Hide expiration immediately without requiring physical cleanup."""
    message_id = await _capture(app)
    async with app.state.core_session_factory() as session:
        await session.execute(
            update(CapturedEmailDB).values(
                created_at=datetime.now(UTC) - timedelta(hours=2),
                expires_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await session.commit()
    await login_browser(client, verified_user_credentials)
    assert "Test message" not in (await client.get("/mail/")).text
    for path in (f"/mail/{message_id}", "/mail/999999"):
        response = await client.get(path)
        assert response.status_code == 404  # noqa: PLR2004
        _security(response)
        assert "Message not found or expired" in response.text


@pytest.mark.parametrize(
    "path",
    [
        "/mail/0",
        "/mail/no-id",
        "/mail/9223372036854775808",
        "/mail/?before_id=0",
        "/mail/?before_id=999999999999999999999999",
    ],
)
async def test_invalid_identifiers_are_bounded_and_do_not_echo_raw_values(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    path: str,
) -> None:
    """Reject invalid SQLite identifiers through typed browser validation."""
    await login_browser(client, verified_user_credentials)
    response = await client.get(path)
    assert response.status_code == 422  # noqa: PLR2004
    _security(response)


async def test_untrusted_content_is_escaped_without_external_resources(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep active markup out of subjects, text, HTML source and workflow navigation."""
    message_id = await _capture(
        app,
        subject="<img src=x onerror=alert(1)>",
        display_name="<svg onload=alert(2)>",
        text='<script>alert("text")</script>',
        html=(
            '<script src="https://evil.example/run.js"></script>'
            '<img src="https://evil.example/pixel">'
            '<a href="javascript:alert(1)">bad</a>'
        ),
    )
    await login_browser(client, verified_user_credentials)
    for path in ("/mail/", f"/mail/{message_id}"):
        response = await client.get(path)
        assert "<img src=x" not in response.text
        assert "&lt;img src=x" in response.text
        assert "&lt;svg onload" in response.text
        assert "<svg onload" not in response.text
        _security(response)
    assert '<script src="https://evil' not in response.text
    assert '<img src="https://evil' not in response.text
    assert 'href="javascript:' not in response.text
    assert "&lt;script" in response.text
    assert "data-workflow-link" not in response.text


async def test_unexpected_error_is_safe_and_does_not_log_message_or_token(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Prevent a mailbox query/render failure from exposing captured content in logs."""
    message_id = await _capture(app)
    await login_browser(client, verified_user_credentials)
    sensitive = "sensitive-body https://auth.example/verify-email?token=sensitive-token"
    with (
        patch.object(
            CaptureMailbox, "get_message", side_effect=RuntimeError(sensitive)
        ),
        caplog.at_level(logging.ERROR),
    ):
        response = await client.get(f"/mail/{message_id}")
    assert response.status_code == 500  # noqa: PLR2004
    _security(response)
    assert "sensitive-token" not in response.text
    assert "sensitive-token" not in caplog.text
    assert "RuntimeError" in caplog.text


@pytest.mark.parametrize("path", ["/mail", "/mail/extra/path", "/mail/1"])
async def test_routing_errors_and_slash_redirects_have_private_headers(
    client: httpx.AsyncClient, path: str
) -> None:
    """Keep security headers even when routing fails before a page handler runs."""
    response = await client.post(path)
    _security(response)
    assert response.status_code in {307, 405}


async def test_operator_authority_is_rechecked_after_login(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Deny a formerly privileged session after its operator authority is removed."""
    message_id = await _capture(app)
    await login_browser(client, verified_user_credentials)
    assert (await client.get("/mail/")).status_code == 200  # noqa: PLR2004
    async with app.state.core_session_factory() as session:
        await session.execute(update(UserDB).values(is_operator=False))
        await session.commit()
    for path in ("/mail/", f"/mail/{message_id}"):
        response = await client.get(path, headers={"HX-Request": "true"})
        assert response.status_code == 403  # noqa: PLR2004
        _security(response)
        assert "Plain text" not in response.text
