"""MCP activation, protected resource discovery and profile authorization."""

import time
from importlib.util import find_spec
from typing import TYPE_CHECKING
from uuid import uuid4

import httpx
import pytest
from app.db.models.oauth2_resource import OAuth2ResourceDB
from app.db.models.organization import OrganizationDB
from app.db.models.user import UserDB
from app.main import create_app
from app.settings.mcp_server import MCPServerSettings
from app.settings.root import Settings
from fastapi import FastAPI, status
from sqlalchemy import select, update
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import Receive, Scope, Send

from tests.fixtures.settings import app_settings


if TYPE_CHECKING:
    import httpx2


ISSUER = "https://issuer.test"
RESOURCE = ISSUER + "/mcp"
METADATA = "/.well-known/oauth-protected-resource/mcp"
INSPECTOR = uuid4()
INSPECTOR_SECRET = "test-inspector-credential"  # noqa: S105
SCOPES = ["profile:read", "profile:write"]
BEARER = {"Authorization": "Bearer test-access"}


@pytest.mark.asyncio
async def test_disabled_by_default(client: httpx.AsyncClient, app: FastAPI) -> None:
    """The canonical installation needs no SDK or inspector when disabled."""
    assert not hasattr(app.state, "mcp_server")
    assert (await client.get("/mcp")).status_code == status.HTTP_404_NOT_FOUND
    assert (await client.get(METADATA)).status_code == status.HTTP_404_NOT_FOUND


def test_runtime_toggle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Load the operator's literal environment variable as a typed boolean."""
    monkeypatch.setenv("MCP_SERVER_ENABLED", "true")
    assert Settings().mcp_server_enabled
    monkeypatch.setenv("MCP_SERVER_ENABLED", "false")
    assert not Settings().mcp_server_enabled


@pytest.mark.asyncio
async def test_missing_inspector_never_sends_a_token() -> None:
    """Without a confidential identity there is no authorized HTTP request."""
    authorization = pytest.importorskip("app.mcp_server.authorization")
    assert (
        await authorization.verify("token", ISSUER, RESOURCE, MCPServerSettings())
        is None
    )


@pytest.mark.asyncio
@pytest.mark.skipif(find_spec("mcp") is None, reason="Install the MCP extra")
@app_settings(mcp_server_enabled=True)
async def test_enabled_before_registration(
    client: httpx.AsyncClient, app: FastAPI
) -> None:
    """The operator can register the resource after startup without a restart."""
    host = {"Host": "issuer.test"}
    assert (await client.get("/health/ready")).status_code == status.HTTP_200_OK
    assert (await client.get(METADATA, headers=host)).json()["scopes_supported"] == []
    missing = await client.get("/mcp")
    assert missing.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    assert "Register" in missing.json()["detail"]
    async with app.state.core_session_factory.begin() as session:
        session.add(OAuth2ResourceDB(uri=RESOURCE, scopes=SCOPES))
    assert (await client.get(METADATA, headers=host)).json()[
        "scopes_supported"
    ] == SCOPES
    missing = await client.get("/mcp")
    assert missing.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    assert "introspection" in missing.json()["detail"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"db_echo": True},
        {"app": {"log_level": "DEBUG"}},
        {"oauth2": {"issuer": "http://localhost:8000"}},
        {"oauth2": {"authorization_code_enabled": False, "oidc_enabled": False}},
    ],
)
def test_unsafe_configuration_rejected(
    test_settings: Settings, overrides: dict[str, object]
) -> None:
    """Reject insecure transport or verbose SQL and request logging."""
    pytest.importorskip("mcp")
    values = test_settings.model_dump()
    for key, value in overrides.items():
        if isinstance(value, dict):
            values[key].update(value)
        else:
            values[key] = value
    settings = Settings.model_validate({**values, "mcp_server_enabled": True})
    with pytest.raises(ValueError, match="MCP Server requires"):
        create_app(settings)


async def prepare_transport(
    app: FastAPI, client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> tuple[UserDB, OrganizationDB, dict[str, object]]:
    """Seed a resource and simulate the issuer at the HTTPS boundary."""
    httpx2 = pytest.importorskip("httpx2")
    async with app.state.core_session_factory.begin() as session:
        user = await session.scalar(select(UserDB))
        organization = await session.scalar(select(OrganizationDB))
        assert user is not None
        assert organization is not None
        session.add(OAuth2ResourceDB(uri=RESOURCE, scopes=[*SCOPES, "openid"]))
    claims = {
        "active": True,
        "iss": ISSUER,
        "aud": RESOURCE,
        "resource": RESOURCE,
        "sub": str(user.public_id),
        "organization": str(organization.public_id),
        "client_id": str(uuid4()),
        "token_type": "bearer",
        "exp": int(time.time()) + 60,
        "scope": " ".join(SCOPES),
    }

    def respond(request: "httpx2.Request") -> object:
        if request.method == "GET":
            endpoint = ISSUER + "/oauth2/introspect"
            if request.headers.get("authorization"):
                pytest.fail("Discovery must not receive credentials")
            if claims.get("wrong_origin"):
                endpoint = "https://other.test/introspect"
            return httpx2.Response(
                200,
                json={
                    "issuer": ISSUER,
                    "introspection_endpoint": endpoint,
                },
            )
        assert request.headers["authorization"].startswith("Basic ")
        return httpx2.Response(200, json=claims)

    original = httpx2.AsyncClient
    monkeypatch.setattr(
        httpx2,
        "AsyncClient",
        lambda **options: original(transport=httpx2.MockTransport(respond), **options),
    )
    host = {"Host": "issuer.test"}
    assert (
        await client.get(METADATA)
    ).status_code == status.HTTP_421_MISDIRECTED_REQUEST
    assert (await client.get(METADATA, headers=host)).json()[
        "scopes_supported"
    ] == SCOPES
    assert (await client.get("/mcp")).status_code == status.HTTP_401_UNAUTHORIZED
    for value in ("Basic invalid", "Bearer " + "x" * 8192):
        response = await client.get("/mcp", headers={"Authorization": value})
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    response = await client.get("/mcp", headers=list(BEARER.items()) * 2)
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    return user, organization, claims


@pytest.mark.asyncio
@pytest.mark.skipif(find_spec("mcp") is None, reason="Install the MCP extra")
@pytest.mark.usefixtures("verified_user_credentials")
@app_settings(
    mcp_server_enabled=True,
    mcp_server={
        "inspector_client_id": INSPECTOR,
        "inspector_client_secret": INSPECTOR_SECRET,
    },
)
async def test_transport_boundaries(
    client: httpx.AsyncClient,
    app: FastAPI,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Drive the SDK and self-service through the canonical middleware."""
    user, organization, claims = await prepare_transport(app, client, monkeypatch)
    host = {"Host": "issuer.test"}
    headers = {
        **host,
        **BEARER,
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "Mcp-Method": "tools/call",
    }
    response = await client.post("/mcp", headers=headers, content=b" " * 65537)
    assert response.status_code == status.HTTP_413_CONTENT_TOO_LARGE
    response = await client.post("/mcp", headers=headers, content=b"invalid")
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    result = await client.get(
        "/mcp", headers={**host, **BEARER, "Accept": "text/event-stream"}
    )
    assert result.status_code == status.HTTP_405_METHOD_NOT_ALLOWED
    result = await client.post(
        "/mcp",
        headers={**headers, "Mcp-Method": "tools/list"},
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                }
            },
        },
    )
    tools = result.json()["result"]["tools"]
    assert {tool["name"] for tool in tools} == {"get_my_profile", "update_my_profile"}
    assert all(not tool["inputSchema"]["additionalProperties"] for tool in tools)

    async def call(name: str, arguments: dict[str, object]) -> httpx.Response:
        return await client.post(
            "/mcp",
            headers={**headers, "Mcp-Name": name},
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

    read = "get_my_profile"
    write = "update_my_profile"
    result = await call(write, {"first_name": "Updated"})
    assert result.json()["result"]["structuredContent"] == {"result": True}
    result = await call(read, {})
    assert result.json()["result"]["structuredContent"] == {
        "first_name": "Updated",
        "last_name": user.last_name,
    }
    for name in (read, write):
        result = await call(name, {"user_id": str(uuid4())})
        assert result.json()["result"]["isError"]
    claims["scope"] = "profile:read"
    assert (
        await call(write, {"first_name": "Denied"})
    ).status_code == status.HTTP_403_FORBIDDEN
    claims["organization"] = str(uuid4())
    assert (await call(read, {})).json()["result"]["isError"]
    claims["organization"] = str(organization.public_id)
    async with app.state.core_session_factory.begin() as session:
        await session.execute(
            update(UserDB).where(UserDB.id == user.id).values(is_active=False)
        )
    assert (await call(read, {})).json()["result"]["isError"]
    claims["active"] = False
    assert (await call(read, {})).status_code == status.HTTP_401_UNAUTHORIZED
    claims["active"] = True
    claims["sub"] = None
    assert (await call(read, {})).status_code == status.HTTP_401_UNAUTHORIZED
    claims["scope"] = "profile:read  profile:write"
    assert (await call(read, {})).status_code == status.HTTP_401_UNAUTHORIZED
    claims["wrong_origin"] = True
    assert (await call(read, {})).status_code == status.HTTP_401_UNAUTHORIZED

    # A transport that watches for disconnects must see the body only once.
    async def observe_disconnect(scope: Scope, receive: Receive, send: Send) -> None:
        body = await Request(scope, receive).body()
        assert body == b"{}"
        await Response(status_code=204)(scope, receive, send)
        assert (await receive())["type"] == "http.disconnect"

    claims.update(
        {"wrong_origin": False, "scope": "profile:read", "sub": str(user.public_id)}
    )
    monkeypatch.setattr(app.state.mcp_server, "middleware_stack", observe_disconnect)
    response = await client.post("/mcp", headers=headers, content=b"{}")
    assert response.status_code == status.HTTP_204_NO_CONTENT
