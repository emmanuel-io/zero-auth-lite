"""Feature-aware navigation and useful authentication feedback."""

import re

import httpx
import pytest
from fastapi import FastAPI, status

from tests.fixtures.auth import UserCredentials
from tests.fixtures.settings import app_settings
from tests.routes.api.v1.server.oauth2_client_helpers import operator_auth_headers


pytestmark = [pytest.mark.api, pytest.mark.asyncio]


@app_settings(
    identity_workflow={"registration_enabled": False},
    ui={"identity_workflow_mode": "disabled"},
    oauth2={"device_code_enabled": False},
)
async def test_login_links_only_to_available_workflows(
    client: httpx.AsyncClient,
) -> None:
    """Keep disabled forms out of both the shell and contextual account help."""
    page = await client.get("/login")
    assert page.status_code == status.HTTP_200_OK
    for path in ("/register", "/forgot-password", "/resend-verification"):
        assert f'href="{path}"' not in page.text
    assert 'href="/management/account"' not in page.text


@pytest.mark.parametrize(
    "settings_overrides",
    [
        {},
        {"mail": {"enabled": True, "provider": "smtp"}},
        {
            "mail": {"enabled": True, "provider": "capture"},
            "ui": {"mail_reader_enabled": True},
        },
    ],
    indirect=True,
)
async def test_notice_explains_the_next_step_without_reflecting_input(
    app: FastAPI,
    client: httpx.AsyncClient,
) -> None:
    """Use known notice messages and a direct inbox action after email requests."""
    registered = await client.get("/login?notice=registered")
    assert "Account created" in registered.text
    reader_enabled = app.state.settings.ui.mail_reader_enabled
    if reader_enabled:
        assert (
            "follow the verification link for your test email address"
            in registered.text
        )
        assert "Then return here to sign in" in registered.text
    else:
        assert "verification link before signing in" in registered.text
    assert ("Open captured mail" in registered.text) is reader_enabled
    assert ("no emails are delivered externally" in registered.text) is reader_enabled
    registration = await client.get("/register")
    assert ("This inbox is shared" in registration.text) is reader_enabled
    homepage = await client.get("/")
    assert ("No emails are delivered externally" in homepage.text) is reader_enabled
    unknown = await client.get("/login", params={"notice": "Arbitrary success claim"})
    assert "Arbitrary success claim" not in unknown.text
    assert 'role="status"' not in unknown.text


async def test_registration_error_keeps_identity_fields_and_clears_password(
    client: httpx.AsyncClient,
) -> None:
    """Let a user fix a domain validation error without retyping their profile."""
    page = await client.get("/register")
    csrf = re.search(r'name="csrf_token" value="([^\"]+)"', page.text)
    assert csrf is not None
    response = await client.post(
        "/register",
        data={
            "csrf_token": csrf.group(1),
            "email": "preserved@example.com",
            "organization_name": "Preserved organization",
            "first_name": "Alex",
            "last_name": "Example",
            "password": "weakpassword",
        },
        headers={"Origin": "http://testserver"},
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    for value in ("preserved@example.com", "Preserved organization", "Alex", "Example"):
        assert f'value="{value}"' in response.text
    assert 'value="weakpassword"' not in response.text
    assert 'role="alert"' in response.text
    assert response.headers["cache-control"] == "no-store"


async def test_device_page_shows_client_and_scopes_without_deciding(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Present existing safe interaction details before approving device access."""
    headers = await operator_auth_headers(client, verified_user_credentials)
    created = await client.post(
        "/api/v1/server/oauth2/clients",
        headers=headers,
        json={
            "name": "Visible device client",
            "grant_types": ["urn:ietf:params:oauth:grant-type:device_code"],
            "scopes": ["read"],
            "redirect_uris": [],
            "is_confidential": False,
        },
    )
    assert created.status_code == status.HTTP_201_CREATED
    authorization = await client.post(
        "/oauth2/device_authorization",
        data={"client_id": created.json()["client_id"], "scope": "read"},
    )
    assert authorization.status_code == status.HTTP_200_OK
    code = authorization.json()["user_code"]
    page = await client.get("/oauth2/device/verify", params={"user_code": code})
    assert page.status_code == status.HTTP_200_OK
    assert "Visible device client" in page.text
    assert "<code>read</code>" in page.text
    assert authorization.json()["device_code"] not in page.text
    # Inspecting the page leaves the request available for a normal decision.
    approved = await client.post(
        "/oauth2/device/verify",
        data={"user_code": code, "decision": "approve"},
        headers=headers,
    )
    assert approved.status_code == status.HTTP_200_OK
    assert "Approved" in approved.text
