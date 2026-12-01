"""Explicit private-reader composition and existing presentation compatibility."""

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
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep URLs unmounted and navigation unchanged without explicit enablement."""
    await login_browser(client, verified_user_credentials)
    for path in ("/mail/", "/mail/1"):
        for headers in ({}, {"HX-Request": "true"}):
            assert (await client.get(path, headers=headers)).status_code == 404  # noqa: PLR2004
    assert 'href="/mail/"' not in (await client.get("/management")).text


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
async def test_private_reader_reuses_assets_with_external_authentication(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep mail independent of the operator console and built-in login presentation."""
    assert app.state.settings.ui.mail_reader_enabled is True
    anonymous = await client.get("/mail/")
    assert anonymous.headers["location"].startswith("https://frontend.test/login?")
    await login_browser(client, verified_user_credentials)
    page = await client.get("/mail/")
    assert page.status_code == 200  # noqa: PLR2004
    assert 'href="/mail/"' in page.text
    assert 'href="/management/operator"' not in page.text
    assert 'href="https://frontend.test/logout"' in page.text
    for path in ("/", "/login", "/management/operator"):
        assert (await client.get(path)).status_code == 404  # noqa: PLR2004
    assert (await client.get("/static/zero-auth-lite.css")).status_code == 200  # noqa: PLR2004
