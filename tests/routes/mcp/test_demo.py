"""Public MCP demo lifecycle through the standalone server's real startup."""

import re
import shutil
from importlib.util import find_spec
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
from app.db.models.oauth2_client import OAuth2ClientDB
from app.main import create_app
from app.notifications.dispatcher import dispatch_pending_once
from app.settings.root import Settings
from asgi_lifespan import LifespanManager
from fastapi import FastAPI, status
from pydantic import ValidationError
from sqlalchemy import select, update

from tests.fixtures.app import open_test_client
from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.oauth2 import (
    authorization_code_from_redirect,
    CODE_VERIFIER,
    request_authorization_code,
)
from tests.fixtures.settings import app_settings


CLIENT = str(uuid4())
INSPECTOR = str(uuid4())
SECRET = "demo-inspector-secret-for-tests-only"  # noqa: S105
REDIRECT = "https://client.example/callback"
RESOURCE = "https://issuer.test/mcp"
DEMO = {
    "demo_enabled": True,
    "demo_client_id": CLIENT,
    "demo_redirect_uris": [REDIRECT],
    "inspector_client_id": INSPECTOR,
    "inspector_client_secret": SECRET,
}
AUTH = (INSPECTOR, SECRET)
DEMO_SETTINGS = app_settings(
    mcp_server_enabled=True,
    mcp_server=DEMO,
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
    browser_session={"csrf": {"public_origin": "http://testserver"}},
)
requires_mcp = pytest.mark.skipif(find_spec("mcp") is None, reason="Install MCP extra")


@pytest.mark.parametrize(
    "change",
    [
        {"demo_client_id": None},
        {"inspector_client_id": CLIENT},
        {"inspector_client_secret": ""},
        {"demo_redirect_uris": []},
        {"demo_redirect_uris": ["https://*.example/callback"]},
        {"demo_redirect_uris": [REDIRECT, REDIRECT]},
        {"demo_redirect_uris": [REDIRECT + "#fragment"]},
    ],
)
def test_invalid_demo_settings(change: dict[str, object]) -> None:
    """Reject ambiguous identities and callbacks without disclosing credentials."""
    with pytest.raises(ValidationError) as error:
        Settings(mcp_server=DEMO | change)
    assert SECRET not in str(error.value)


def test_demo_requires_activation(monkeypatch: pytest.MonkeyPatch) -> None:
    """The provisioning flag alone cannot activate the MCP Server."""
    monkeypatch.setenv("MCP_SERVER_ENABLED", "false")
    with pytest.raises(ValidationError, match="MCP demo requires the MCP Server"):
        Settings(mcp_server=DEMO)


def test_demo_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Load the image's environment contract without persisting the secret."""
    monkeypatch.setenv("MCP_SERVER_ENABLED", "true")
    monkeypatch.setenv("ZA_MCP_SERVER__DEMO_ENABLED", "true")
    monkeypatch.setenv("ZA_MCP_SERVER__DEMO_CLIENT_ID", CLIENT)
    monkeypatch.setenv("ZA_MCP_SERVER__DEMO_REDIRECT_URIS", f'["{REDIRECT}"]')
    monkeypatch.setenv("ZA_MCP_SERVER__INSPECTOR_CLIENT_ID", INSPECTOR)
    monkeypatch.setenv("ZA_MCP_SERVER__INSPECTOR_CLIENT_SECRET", SECRET)
    monkeypatch.setenv("ZA_MAIL__PROVIDER", "capture")
    monkeypatch.setenv("ZA_MAIL__ENABLED", "true")
    monkeypatch.setenv("ZA_UI__MAIL_READER_ENABLED", "true")
    settings = Settings()
    assert settings.mcp_server.demo_redirect_uris == (REDIRECT,)
    assert str(settings.mcp_server.demo_client_id) == CLIENT
    assert SECRET not in repr(settings)


def _hidden(page: httpx.Response, name: str) -> str:
    """Read a hidden input from the built-in form."""
    match = re.search(rf'name="{name}" value="([^"]+)"', page.text)
    assert match
    return match.group(1)


async def _register(app: FastAPI, client: httpx.AsyncClient) -> httpx.Response:
    """Register and verify a visitor through the shared capture reader."""
    visitor = UserCredentials("visitor@example.com", "DemoVisitor1!")
    headers = {"Origin": "http://testserver"}
    page = await client.get("/register")
    assert "Join the MCP demo" in page.text
    result = await client.post(
        "/register",
        headers=headers,
        data={
            "email": visitor.email,
            "password": visitor.password,
            "organization_name": "Visitor supplied name",
            "csrf_token": _hidden(page, "csrf_token"),
        },
    )
    assert result.status_code == status.HTTP_303_SEE_OTHER
    assert (
        await dispatch_pending_once(app.state.core_session_factory, app.state.settings)
        == 1
    )
    inbox = await client.get("/mail/")
    match = re.search(r'href="(/mail/\d+)"', inbox.text)
    assert match
    message = await client.get(match[1])
    link = re.search(
        r'href="([^"]+)" rel="noreferrer" data-workflow-link', message.text
    )
    assert link
    page = await client.get(link[1])
    result = await client.post(
        "/verify-email",
        data={name: _hidden(page, name) for name in ("token", "csrf_token")},
        headers=headers,
    )
    assert result.status_code == status.HTTP_303_SEE_OTHER
    login = await login_browser(client, visitor)
    assert login.status_code == status.HTTP_204_NO_CONTENT
    return login


@requires_mcp
@DEMO_SETTINGS
@pytest.mark.asyncio
async def test_public_demo(
    app: FastAPI,
    client: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    migrated_database_template: Path,
) -> None:
    """Exercise the actual OAuth endpoints and tools, then replace the database."""
    import httpx2  # noqa: PLC0415

    landing = await client.get("/")
    assert CLIENT in landing.text
    assert RESOURCE in landing.text
    assert SECRET not in landing.text
    metadata = await client.get(
        "/.well-known/oauth-protected-resource/mcp", headers={"Host": "issuer.test"}
    )
    assert metadata.json()["scopes_supported"] == ["profile:read", "profile:write"]
    login = await _register(app, client)
    second = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "second@example.com",
            "password": "OtherVisitor1!",
            "organization_name": "Another organization",
        },
    )
    assert second.status_code == status.HTTP_201_CREATED
    assert second.json()["role"] == "member"
    assert second.json()["organization_id"] == str(app.state.demo_organization_id)
    assert second.json()["email_verified"] is False
    assert (
        await client.get("/api/v1/server/organizations")
    ).status_code == status.HTTP_403_FORBIDDEN
    assert (
        await client.get("/api/v1/organization/users")
    ).status_code == status.HTTP_403_FORBIDDEN
    wrong_callback = await request_authorization_code(
        client,
        client_id=CLIENT,
        redirect_uri=REDIRECT + "/",
        resource=RESOURCE,
        scope="profile:read",
        consent=None,
    )
    assert wrong_callback.status_code == status.HTTP_400_BAD_REQUEST
    assert "location" not in wrong_callback.headers
    response = await request_authorization_code(
        client,
        login_response=login,
        client_id=CLIENT,
        resource=RESOURCE,
        scope="profile:read profile:write",
    )
    token = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "client_id": CLIENT,
            "redirect_uri": REDIRECT,
            "code": authorization_code_from_redirect(response),
            "code_verifier": CODE_VERIFIER,
            "resource": RESOURCE,
        },
    )
    assert token.status_code == status.HTTP_200_OK
    access = token.json()["access_token"]
    assert token.json()["refresh_token"] is None
    assert (
        await client.post(
            "/oauth2/token", auth=AUTH, data={"grant_type": "client_credentials"}
        )
    ).json() == {"error": "invalid_target"}

    async def issuer(request: httpx2.Request) -> httpx2.Response:
        """Route HTTPS discovery and Basic-auth introspection to the real ASGI app."""
        result = await client.request(
            request.method,
            str(request.url),
            headers=request.headers,
            content=request.content,
        )
        return httpx2.Response(result.status_code, content=result.content)

    original = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2,
        "AsyncClient",
        lambda **options: original(transport=httpx2.MockTransport(issuer), **options),
    )
    for name, arguments in [
        ("update_my_profile", {"first_name": "Demo"}),
        ("get_my_profile", {}),
    ]:
        result = await client.post(
            "/mcp",
            headers={
                "Host": "issuer.test",
                "Authorization": f"Bearer {access}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "Mcp-Method": "tools/call",
                "Mcp-Name": name,
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments,
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            },
        )
        assert result.status_code == status.HTTP_200_OK
        assert not result.json()["result"].get("isError")
    assert result.json()["result"]["structuredContent"]["first_name"] == "Demo"

    reset_path = tmp_path / "reset.db"
    shutil.copyfile(migrated_database_template, reset_path)
    fresh = create_app(app.state.settings.model_copy(update={"db_path": reset_path}))
    async with LifespanManager(fresh), open_test_client(fresh) as restarted:
        assert fresh.state.demo_organization_id != app.state.demo_organization_id
        assert (
            await restarted.post(
                "/oauth2/introspect", data={"token": access}, auth=AUTH
            )
        ).json() == {"active": False}
        assert (
            await request_authorization_code(
                restarted,
                client_id=CLIENT,
                resource=RESOURCE,
                scope="profile:read",
                consent=None,
            )
        ).is_redirect


@requires_mcp
@DEMO_SETTINGS
@pytest.mark.asyncio
async def test_restart_and_conflicts(app: FastAPI) -> None:
    """A restart reuses the registration and refuses secret or permission drift."""
    from app.mcp_server.demo import DemoConflictError  # noqa: PLC0415

    settings = app.state.settings
    async with LifespanManager(create_app(settings)):
        pass
    changed = Settings.model_validate(
        {
            **settings.model_dump(),
            "mcp_server": DEMO | {"inspector_client_secret": SECRET + "x"},
        }
    )
    with pytest.raises(DemoConflictError):
        async with LifespanManager(create_app(changed)):
            pass
    async with app.state.core_session_factory.begin() as db:
        await db.execute(
            update(OAuth2ClientDB)
            .where(OAuth2ClientDB.client_id == settings.mcp_server.demo_client_id)
            .values(scopes=["profile:read"])
        )
    with pytest.raises(DemoConflictError):
        async with LifespanManager(create_app(settings)):
            pass
    async with app.state.core_session_factory() as db:
        assert await db.scalar(
            select(OAuth2ClientDB.scopes).where(
                OAuth2ClientDB.client_id == settings.mcp_server.demo_client_id
            )
        ) == ["profile:read"]
