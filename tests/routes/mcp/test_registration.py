"""Exercise public MCP client registration at the OAuth protocol boundary."""

from importlib.util import find_spec
from uuid import UUID, uuid4

import httpx
import pytest
from app.db.models.oauth2_client import OAuth2ClientDB, OAuth2ClientUserOrganizationDB
from app.db.models.oauth2_resource import OAuth2ClientResourceDB, OAuth2ResourceDB
from app.db.models.organization import OrganizationDB
from app.settings.root import Settings
from fastapi import FastAPI, status
from pydantic import ValidationError
from sqlalchemy import select

from tests.fixtures.oauth2 import request_authorization_code
from tests.fixtures.settings import app_settings


PATH = "/oauth2/register"
ISSUER = "https://issuer.test"
RESOURCE = ISSUER + "/mcp"
DISCOVERY = "/.well-known/oauth-authorization-server"
CALLBACK = "https://client.example/callback"
ORGANIZATION = uuid4()
CONFIG = {
    "dcr_enabled": True,
    "dcr_organization_id": ORGANIZATION,
    "dcr_redirect_uris": [CALLBACK],
}
ENABLED = app_settings(mcp_server_enabled=True, mcp_server=CONFIG)
requires_mcp = pytest.mark.skipif(find_spec("mcp") is None, reason="Install MCP extra")


@pytest.mark.asyncio
async def test_default_has_no_registration(
    app: FastAPI, client: httpx.AsyncClient
) -> None:
    """Manual clients can operate without an anonymous registration endpoint."""
    assert "registration_endpoint" not in (await client.get(DISCOVERY)).json()
    assert PATH not in app.openapi()["paths"]
    assert (await client.post(PATH, json={})).status_code == status.HTTP_404_NOT_FOUND


@pytest.mark.parametrize(
    "change",
    [
        {"dcr_organization_id": None},
        {"dcr_redirect_uris": []},
        {"dcr_redirect_uris": ["http://localhost/cb"]},
        {"dcr_redirect_uris": [CALLBACK, CALLBACK]},
        {"dcr_redirect_uris": ["https://*.example/cb"]},
        {"dcr_redirect_uris": [CALLBACK + "?iss=bad"]},
        {"demo_enabled": True},
    ],
)
def test_invalid_configuration(change: dict[str, object]) -> None:
    """Require one organization and a trusted callback policy before activation."""
    with pytest.raises(ValidationError):
        Settings(mcp_server_enabled=True, mcp_server=CONFIG | change)


def test_dcr_requires_mcp() -> None:
    """The registration flag alone cannot open a protocol endpoint."""
    with pytest.raises(ValidationError, match="MCP DCR requires"):
        Settings(mcp_server_enabled=False, mcp_server=CONFIG)


@requires_mcp
@ENABLED
@pytest.mark.asyncio
async def test_discovery_and_contract(app: FastAPI, client: httpx.AsyncClient) -> None:
    """Expose typed JSON and protocol errors only on the enabled server."""
    metadata = (await client.get(DISCOVERY, headers={"Host": "proxy.test"})).json()
    assert metadata["registration_endpoint"] == ISSUER + PATH
    operation = app.openapi()["paths"][PATH]["post"]
    assert "application/json" in operation["requestBody"]["content"]
    assert {"201", "400", "503"} <= operation["responses"].keys()
    assert "422" not in operation["responses"]
    assert "security" not in operation
    for payload in (b"{", b"[]", b'{"redirect_uris":42}', b"{}"):
        result = await client.post(
            PATH, content=payload, headers={"Content-Type": "application/json"}
        )
        assert result.status_code == status.HTTP_400_BAD_REQUEST
        assert result.json() == {"error": "invalid_request"}
        assert result.headers["cache-control"] == "no-store"


@requires_mcp
@ENABLED
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "metadata",
    [
        {"redirect_uris": [CALLBACK + "/"]},
        {"redirect_uris": [CALLBACK, CALLBACK]},
        {"redirect_uris": [CALLBACK, "https://other.example/cb"]},
        {"redirect_uris": [CALLBACK + "#fragment"]},
        {"token_endpoint_auth_method": "client_secret_basic"},
        {"response_types": ["token"]},
        {"grant_types": ["client_credentials"]},
        {"grant_types": ["refresh_token"]},
        {"grant_types": ["authorization_code", "authorization_code"]},
        {"scope": "profile:read users:write"},
        {"scope": "openid"},
        {"scope": "profile:read profile:read"},
        {"scope": ""},
    ],
)
async def test_reject_unsafe_metadata(
    client: httpx.AsyncClient, metadata: dict[str, object]
) -> None:
    """Reject unsupported grants and unapproved callbacks before touching SQLite."""
    result = await client.post(PATH, json={"redirect_uris": [CALLBACK]} | metadata)
    assert result.status_code == status.HTTP_400_BAD_REQUEST
    error = (
        "invalid_redirect_uri"
        if "redirect_uris" in metadata
        else "invalid_client_metadata"
    )
    assert result.json() == {"error": error}


@requires_mcp
@ENABLED
@pytest.mark.asyncio
async def test_server_owned_policy(app: FastAPI, client: httpx.AsyncClient) -> None:
    """Only the configured organization and active profile resource receive grants."""
    request = {
        "redirect_uris": [CALLBACK],
        "client_name": "Operator",
        "scope": "profile:read",
        "requires_consent": False,
        "can_introspect": True,
        "resource": "https://unrelated.example/",
        "organization_id": str(uuid4()),
        "client_id": str(uuid4()),
        "client_secret": "ignored",
    }
    assert (
        await client.post(PATH, json=request)
    ).status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    async with app.state.core_session_factory.begin() as db:
        db.add(OAuth2ResourceDB(uri=RESOURCE, scopes=["profile:read", "users:write"]))
    assert (
        await client.post(PATH, json=request)
    ).status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    async with app.state.core_session_factory.begin() as db:
        assert await db.scalar(select(OAuth2ClientDB)) is None
        db.add(OrganizationDB(public_id=ORGANIZATION, name="Test organization"))
    result = await client.post(PATH, json=request)
    assert result.status_code == status.HTTP_201_CREATED
    assert result.headers["cache-control"] == "no-store"
    body = result.json()
    assert UUID(body["client_id"]).version == ORGANIZATION.version
    assert body["client_id"] != request["client_id"]
    assert body["client_name"] != request["client_name"]
    assert body["token_endpoint_auth_method"] == "none"  # noqa: S105
    assert body["grant_types"] == ["authorization_code"]
    assert body["response_types"] == ["code"]
    assert body["scope"] == "profile:read"
    assert "client_secret" not in body
    async with app.state.core_session_factory() as db:
        row = (await db.scalars(select(OAuth2ClientDB))).one()
        assert row.requires_consent
        assert not row.is_confidential
        assert row.client_secret is None
        assert row.machine_organization_access == "none"
        assert row.user_organization_access == "single"
        assert row.resource_policy == "resource_bound"
        assert (
            await db.scalars(
                select(OrganizationDB.public_id).join(OAuth2ClientUserOrganizationDB)
            )
        ).one() == ORGANIZATION
        assignment = (await db.scalars(select(OAuth2ClientResourceDB))).one()
        assert assignment.scopes == ["profile:read"]
        assert not assignment.can_introspect
    for target in (None, "https://other.example/mcp"):
        denied = await request_authorization_code(
            client,
            client_id=body["client_id"],
            resource=target,
            scope="profile:read",
            consent=None,
        )
        assert "error=invalid_target" in denied.headers["location"]
    denied = await request_authorization_code(
        client,
        client_id=body["client_id"],
        resource=RESOURCE,
        scope="profile:write",
        consent=None,
    )
    assert "error=invalid_scope" in denied.headers["location"]
    inspection = await client.post(
        "/oauth2/introspect", data={"token": "test"}, auth=(body["client_id"], "test")
    )
    assert inspection.json()["error"] == "invalid_client"


@requires_mcp
@ENABLED
@pytest.mark.asyncio
async def test_capacity_rolls_back(app: FastAPI, client: httpx.AsyncClient) -> None:
    """A full resource cannot leave a client with the default audience."""
    from app.mcp_server.registration import MAX_PROFILE_CLIENTS  # noqa: PLC0415

    async with app.state.core_session_factory.begin() as db:
        db.add(OrganizationDB(public_id=ORGANIZATION, name="Test organization"))
        db.add(OAuth2ResourceDB(uri=RESOURCE, scopes=["profile:read", "profile:write"]))
    for _ in range(MAX_PROFILE_CLIENTS):
        result = await client.post(PATH, json={"redirect_uris": [CALLBACK]})
        assert result.status_code == status.HTTP_201_CREATED
    result = await client.post(PATH, json={"redirect_uris": [CALLBACK]})
    assert result.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    async with app.state.core_session_factory() as db:
        clients = (await db.scalars(select(OAuth2ClientDB))).all()
        assert len(clients) == MAX_PROFILE_CLIENTS
        assert all(row.resource_policy == "resource_bound" for row in clients)


@requires_mcp
@ENABLED
@pytest.mark.asyncio
async def test_pkce_required(app: FastAPI, client: httpx.AsyncClient) -> None:
    """An automatically registered client must still send an S256 challenge."""
    async with app.state.core_session_factory.begin() as db:
        db.add(OrganizationDB(public_id=ORGANIZATION, name="Test organization"))
        db.add(OAuth2ResourceDB(uri=RESOURCE, scopes=["profile:read", "profile:write"]))
    result = await client.post(PATH, json={"redirect_uris": [CALLBACK]})
    params = {
        "client_id": result.json()["client_id"],
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "profile:read",
        "resource": RESOURCE,
    }
    for challenge in (
        {},
        {"code_challenge": "a" * 43, "code_challenge_method": "plain"},
    ):
        denied = await client.get("/oauth2/authorize", params=params | challenge)
        assert denied.status_code == status.HTTP_400_BAD_REQUEST or (
            denied.is_redirect and "error=invalid_request" in denied.headers["location"]
        )


@requires_mcp
@app_settings(
    mcp_server_enabled=True, mcp_server=CONFIG, oauth2={"refresh_token_enabled": False}
)
@pytest.mark.asyncio
async def test_disabled_refresh(client: httpx.AsyncClient) -> None:
    """An advertised code grant cannot enable disabled refresh tokens."""
    result = await client.post(
        PATH,
        json={
            "redirect_uris": [CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"],
        },
    )
    assert result.status_code == status.HTTP_400_BAD_REQUEST
    assert result.json() == {"error": "invalid_client_metadata"}
