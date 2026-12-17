"""Real worker delivery, anonymous reader navigation and ordinary browser workflows."""

import asyncio
import re
from html import unescape
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from app.db.models.workflow_token import UserWorkflowTokenDB
from app.notifications.dispatcher import dispatch_pending_once
from app.notifications.worker import run_outbox_process
from fastapi import FastAPI
from sqlalchemy import select

from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.routes import BrowserClientFactory
from tests.fixtures.settings import app_settings
from tests.routes.api.helpers import login_headers


pytestmark = [
    pytest.mark.api,
    pytest.mark.asyncio,
    app_settings(
        mail={"enabled": True, "provider": "capture"},
        ui={
            "mail_reader_enabled": True,
            "urls": {
                "verification": "http://testserver/verify-email",
                "password_reset": "http://testserver/reset-password",
                "invitation": "http://testserver/accept-invite",
                "device_interaction": "http://testserver/oauth2/device/verify",
            },
        },
        notification_outbox={"poll_interval_seconds": 0.01},
        browser_session={"csrf": {"public_origin": "http://testserver"}},
    ),
]
PASSWORD = "Read3rWorkflow!"  # noqa: S105


def _hidden(page: httpx.Response, name: str) -> str:
    """Read an autoescaped hidden form value, without fabricating a token."""
    match = re.search(rf'name="{name}" value="([^"]+)"', page.text)
    assert match is not None
    return unescape(match.group(1))


@pytest.mark.parametrize("flow", ["verification", "password_reset"])
async def test_register_recover_and_login_without_an_existing_session(
    app: FastAPI,
    client: httpx.AsyncClient,
    browser_client_factory: BrowserClientFactory,
    flow: str,
) -> None:
    """Start with an empty database and complete workflows through shared captures."""
    email = f"reader-{flow}@example.com"
    register_page = await client.get("/register")
    response = await client.post(
        "/register",
        data={
            "email": email,
            "password": PASSWORD,
            "organization_name": "Reader Workflow",
            "csrf_token": _hidden(register_page, "csrf_token"),
        },
        headers={"Origin": "http://testserver"},
    )
    assert response.status_code == 303  # noqa: PLR2004
    if flow == "password_reset":
        page = await client.get("/forgot-password")
        response = await client.post(
            "/forgot-password",
            data={"email": email, "csrf_token": _hidden(page, "csrf_token")},
            headers={"Origin": "http://testserver"},
        )
        assert response.status_code == 303  # noqa: PLR2004
    await _read_and_confirm_workflow(app, client, browser_client_factory, flow)


async def test_invitation_can_be_read_and_accepted_without_a_session(
    app: FastAPI,
    client: httpx.AsyncClient,
    browser_client_factory: BrowserClientFactory,
    verified_user_credentials: UserCredentials,
) -> None:
    """An authorized inviter sends mail; the recipient needs no session to read it."""
    async with browser_client_factory() as inviter:
        headers = await login_headers(inviter, verified_user_credentials)
        response = await inviter.post(
            "/api/v1/organization/users",
            json={"email": "reader-invitation@example.com"},
            headers=headers,
        )
        assert response.status_code == 201  # noqa: PLR2004
    await _read_and_confirm_workflow(app, client, browser_client_factory, "invitation")


async def test_shared_reader_does_not_receive_operator_recovery_credentials(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep operator recovery tokens out of the anonymous mailbox."""
    response = await client.post(
        "/api/v1/auth/password/forgot",
        json={"email": verified_user_credentials.email},
    )
    assert response.status_code == 204  # noqa: PLR2004
    assert (
        await dispatch_pending_once(app.state.core_session_factory, app.state.settings)
        == 1
    )
    inbox = await client.get("/mail/")
    assert inbox.status_code == 200  # noqa: PLR2004
    assert "No unexpired captured messages" in inbox.text
    async with app.state.core_session_factory() as session:
        assert await session.scalar(select(UserWorkflowTokenDB)) is None


async def _read_and_confirm_workflow(
    app: FastAPI,
    client: httpx.AsyncClient,
    browser_client_factory: BrowserClientFactory,
    flow: str,
) -> None:
    """Read real worker delivery and submit the normal CSRF-protected confirmation."""
    email = f"reader-{flow}@example.com"
    stop = asyncio.Event()
    worker = asyncio.create_task(
        run_outbox_process(app.state.settings, stop_event=stop)
    )
    destination = {
        "verification": "/verify-email",
        "password_reset": "/reset-password",
        "invitation": "/accept-invite",
    }[flow]
    try:
        async with asyncio.timeout(20):
            url = None
            while url is None:
                inbox = await client.get("/mail/", headers={"HX-Request": "true"})
                assert inbox.status_code == 200  # noqa: PLR2004
                for message_id in re.findall(r'href="/mail/(\d+)"', inbox.text):
                    message_page = await client.get(f"/mail/{message_id}")
                    links = re.findall(
                        r'<a href="([^"]+)" rel="noreferrer" data-workflow-link',
                        message_page.text,
                    )
                    url = next(
                        (
                            unescape(link)
                            for link in links
                            if urlsplit(unescape(link)).path == destination
                        ),
                        None,
                    )
                    if url:
                        break
                if worker.done():
                    await worker
                    pytest.fail("Outbox worker stopped before capture delivery")
                if url is None:
                    await asyncio.sleep(0.02)
        assert app.state.settings.browser_session.cookie_name not in client.cookies
        # Reading the inbox and detail must leave every issued token unused.
        async with app.state.core_session_factory() as session:
            tokens = (await session.scalars(select(UserWorkflowTokenDB))).all()
            assert tokens
            assert all(token.used_at is None for token in tokens)
        assert url is not None
        async with browser_client_factory() as user_browser:
            page = await user_browser.get(url)
            assert page.status_code == 200  # noqa: PLR2004
            async with app.state.core_session_factory() as session:
                assert all(
                    token.used_at is None
                    for token in (
                        await session.scalars(select(UserWorkflowTokenDB))
                    ).all()
                )
            data = {"token": _hidden(page, "token")}
            assert parse_qs(urlsplit(url).query)["token"] == [data["token"]]
            if flow != "verification":
                data["password"] = PASSWORD
            rejected = await user_browser.post(
                destination, data=data, headers={"Origin": "http://testserver"}
            )
            assert rejected.status_code == 403  # noqa: PLR2004
            data["csrf_token"] = _hidden(page, "csrf_token")
            confirmed = await user_browser.post(
                destination, data=data, headers={"Origin": "http://testserver"}
            )
            assert confirmed.status_code == 303  # noqa: PLR2004
            assert "auth-link-unavailable" not in confirmed.headers["location"]
            authenticated = await login_browser(
                user_browser, UserCredentials(email=email, password=PASSWORD)
            )
            assert authenticated.status_code == 204  # noqa: PLR2004
    finally:
        stop.set()
        await asyncio.wait_for(worker, timeout=10)
