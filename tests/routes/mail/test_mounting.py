"""Explicit shared-reader composition and existing presentation compatibility."""

import httpx
import pytest
from fastapi import FastAPI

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
    for path in ("/login", "/register", "/forgot-password"):
        page = await client.get(path)
        assert 'href="/mail/"' not in page.text
        assert 'aria-label="Development email capture"' not in page.text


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
        "/verify-email",
        "/reset-password",
        "/accept-invite",
        "/auth-link-unavailable",
    ],
)
async def test_authentication_pages_show_compact_capture_link_outside_the_form(
    client: httpx.AsyncClient, path: str
) -> None:
    """Identify the development mailbox outside authentication and error content."""
    page = await client.get(path)
    assert 'href="/mail/"' in page.text
    assert page.text.count('aria-label="Development email capture"') == 1
    assert page.text.index('aria-label="Development email capture"') < page.text.index(
        '<main class="auth-shell"'
    )
    assert ">DEV</span> Captured mail" in page.text
    assert "No emails are delivered externally" not in page.text
    assert "capture-banner" not in page.text
    assert 'href="/mail/"' not in page.text.split('<main class="auth-shell"')[1]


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
    assert 'aria-label="Development email capture" aria-current="page"' in page.text
    assert page.text.count('aria-label="Development email capture"') == 1
    fragment = await client.get("/mail/", headers={"HX-Request": "true"})
    assert 'href="/register"' in fragment.text
    assert 'href="/forgot-password"' in fragment.text
    assert "app-header" not in fragment.text
    assert 'aria-label="Development email capture"' not in fragment.text
