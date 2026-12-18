"""Explicit shared-reader composition and existing presentation compatibility."""

import httpx
import pytest
from fastapi import FastAPI

from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.settings import app_settings


pytestmark = [pytest.mark.api, pytest.mark.asyncio]


@pytest.mark.parametrize(
    "settings_overrides",
    [
        {},
        {"mail": {"enabled": True, "provider": "smtp"}},
        {"mail": {"enabled": False, "provider": "capture"}},
        {"mail": {"enabled": True, "provider": "capture"}},
    ],
    indirect=True,
)
async def test_capture_or_smtp_alone_never_exposes_reader(
    client: httpx.AsyncClient,
) -> None:
    """Keep URLs unmounted and navigation unchanged without explicit enablement."""
    for path in ("/mail/", "/mail/1"):
        for headers in ({}, {"HX-Request": "true"}):
            assert (await client.get(path, headers=headers)).status_code == 404  # noqa: PLR2004
    for path in (
        "/",
        "/login",
        "/register",
        "/forgot-password",
        "/resend-verification",
        "/verify-email?token=workflow-token-value",
        "/reset-password?token=workflow-token-value",
        "/accept-invite?token=workflow-token-value",
        "/login?notice=registered",
        "/login?notice=verification-sent",
        "/login?notice=reset-sent",
        "/login?notice=invite-accepted",
    ):
        page = await client.get(path)
        assert page.status_code == 200  # noqa: PLR2004
        assert 'href="/mail/"' not in page.text
        for wording in (
            "captured mail",
            "captured messages",
            "inbox is shared",
            "emails are delivered externally",
            "test identities",
            "test email address",
        ):
            assert wording not in page.text.lower()


@pytest.mark.parametrize(
    ("settings_overrides", "reader_available"),
    [
        ({"mail": {"enabled": True, "provider": "smtp"}}, False),
        ({"mail": {"enabled": True, "provider": "capture"}}, False),
        (
            {
                "mail": {"enabled": True, "provider": "capture"},
                "ui": {"mail_reader_enabled": True},
            },
            True,
        ),
    ],
    indirect=["settings_overrides"],
)
async def test_management_mailbox_entries_follow_reader_availability(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    *,
    reader_available: bool,
) -> None:
    """Keep the dashboard, account and invitation surfaces aligned with delivery."""
    await login_browser(client, verified_user_credentials)
    for path in (
        "/management",
        "/management/account?notice=profile-updated",
        "/management/organization/users/new",
        "/management/organization/users?notice=user-invited",
        "/management/organization/users?notice=invitation-processed",
    ):
        page = await client.get(path)
        assert page.status_code == 200  # noqa: PLR2004
        assert ('href="/mail/"' in page.text) is reader_available
        assert ("Open captured mail" in page.text) is (
            reader_available and not path.endswith("/new")
        )
        for label in ("Primary", "Mobile primary"):
            navigation = page.text.split(f'aria-label="{label}">', 1)[1].split(
                "</nav>", 1
            )[0]
            assert ("Captured mail" in navigation) is reader_available
        if not reader_available:
            assert "captured mail" not in page.text.lower()
            assert "shared test inbox" not in page.text.lower()


@app_settings(
    mail={"enabled": True, "provider": "capture"},
    ui={
        "mail_reader_enabled": True,
        "operator_enabled": False,
        "organization_admin_enabled": False,
        "identity_workflow_mode": "external",
        "management_authentication": "external",
        "oauth2_interaction": "disabled",
        "urls": {
            "login": "https://frontend.test/login",
            "logout": "https://frontend.test/logout",
        },
    },
    oauth2={
        "authorization_code_enabled": False,
        "device_code_enabled": False,
        "oidc_enabled": False,
        "refresh_token_enabled": False,
    },
)
async def test_shared_reader_reuses_assets_with_external_authentication(
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Keep mail independent of the operator console and built-in login presentation."""
    assert app.state.settings.ui.mail_reader_enabled is True
    page = await client.get("/mail/")
    assert page.status_code == 200  # noqa: PLR2004
    assert 'href="/mail/"' in page.text
    assert not client.cookies
    for path in ("/", "/login", "/management/operator"):
        assert (await client.get(path)).status_code == 404  # noqa: PLR2004
    assert (await client.get("/static/zero-auth-lite.css")).status_code == 200  # noqa: PLR2004


@app_settings(
    mail={"enabled": True, "provider": "capture"},
    ui={
        "mail_reader_enabled": True,
        "identity_workflow_mode": "disabled",
        "oauth2_interaction": "disabled",
    },
    browser_session={"enabled": False},
    identity_workflow={"registration_enabled": False},
    oauth2={
        "authorization_code_enabled": False,
        "device_code_enabled": False,
        "oidc_enabled": False,
        "refresh_token_enabled": False,
    },
)
async def test_shared_reader_works_without_browser_sessions(
    client: httpx.AsyncClient,
) -> None:
    """Keep the reader available alongside a machine-only authentication surface."""
    for headers in ({}, {"HX-Request": "true"}):
        response = await client.get("/mail/", headers=headers)
        assert response.status_code == 200  # noqa: PLR2004
        assert "No unexpired captured messages" in response.text
        assert ("<summary>Menu</summary>" in response.text) is (not headers)
        assert ('class="app-nav__link" href="/mail/"' in response.text) is (not headers)
    assert not client.cookies


@app_settings(
    mail={"enabled": True, "provider": "capture"}, ui={"mail_reader_enabled": True}
)
@pytest.mark.parametrize(
    "path",
    [
        "/",
        "/login",
        "/register",
        "/resend-verification",
        "/forgot-password",
        "/verify-email?token=workflow-token-value",
        "/reset-password?token=workflow-token-value",
        "/accept-invite?token=workflow-token-value",
        "/login?notice=registered",
        "/login?notice=verification-sent",
        "/login?notice=reset-sent",
        "/auth-link-unavailable",
    ],
)
async def test_authentication_pages_share_header_and_capture_link(
    client: httpx.AsyncClient, path: str
) -> None:
    """Offer enabled Captured mail in both primary navigation presentations."""
    page = await client.get(path)
    assert page.status_code == (400 if path == "/auth-link-unavailable" else 200)
    assert 'href="/mail/"' in page.text
    assert page.text.count('class="app-nav__link" href="/mail/"') == 2  # noqa: PLR2004
    assert page.text.index('class="app-nav__link" href="/mail/"') < page.text.index(
        '<main class="auth-shell"'
    )
    assert ("no emails are delivered externally" in page.text.lower()) is (
        path
        in {
            "/",
            "/register",
            "/resend-verification",
            "/forgot-password",
            "/login?notice=registered",
            "/login?notice=verification-sent",
            "/login?notice=reset-sent",
        }
    )
    assert "capture-banner" not in page.text
    assert 'class="app-header"' in page.text


@app_settings(
    mail={"enabled": True, "provider": "capture"}, ui={"mail_reader_enabled": True}
)
async def test_anonymous_reader_navigation_and_workflow_actions(
    client: httpx.AsyncClient,
) -> None:
    """Keep the shared reader connected to authentication on desktop and mobile."""
    page = await client.get("/mail/")
    assert 'class="brand-mark"' in page.text
    assert page.text.count('href="/login"') == 2  # noqa: PLR2004
    assert page.text.count('href="/register"') == 3  # noqa: PLR2004
    assert 'href="/forgot-password"' in page.text
    assert 'href="/management/account"' not in page.text
    assert "Sign out" not in page.text
    assert 'class="app-nav__link" href="/mail/" aria-current="page"' in page.text
    assert page.text.count('class="app-nav__link" href="/mail/"') == 2  # noqa: PLR2004
    fragment = await client.get("/mail/", headers={"HX-Request": "true"})
    assert 'href="/register"' in fragment.text
    assert 'href="/forgot-password"' in fragment.text
    assert "app-header" not in fragment.text
    assert 'class="app-nav__link" href="/mail/"' not in fragment.text
