"""Public OAuth client registration for the single embedded MCP resource."""

from uuid import UUID

from fastapi import Request, Response
from pydantic import BaseModel, ConfigDict, Field, UUID4
from sqlalchemy import select

from app.db.dependencies import DbSessionDep
from app.db.models.oauth2_resource import OAuth2ClientResourceDB, OAuth2ResourceDB
from app.oauth2.clients.access import (
    OAuth2ClientResourcePolicy,
    OAuth2ClientUserOrganizationAccess,
)
from app.oauth2.clients.credential_generation import generate_oauth2_client_id
from app.oauth2.clients.dtos import OAuth2ClientRegistrationDTO, RedirectUriString
from app.oauth2.clients.management.dependencies import (
    OAuth2ClientRegistrationServiceDep,
)
from app.oauth2.clients.management.errors import OAuth2ClientServiceError
from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import OAuth2ProtocolError
from app.oauth2.resources.dtos import ClientResourceAccess, ResourceAssignment
from app.oauth2.resources.management import ResourceManagement
from app.oauth2.specs import OAuth2Specs
from app.security.permissions import Permission
from app.settings.dependencies import SettingsDep
from app.settings.mcp_server import MCPServerSettings


PUBLIC_AUTH = "none"
PROFILE_SCOPES = (Permission.PROFILE_READ.value, Permission.PROFILE_WRITE.value)
# Count existing grants, including manual clients, before admitting another.
MAX_PROFILE_CLIENTS = 32


class RegistrationRequest(BaseModel):
    """The supported RFC 7591 subset. Ignore unrecognized metadata."""

    model_config = ConfigDict(strict=True, extra="ignore")
    redirect_uris: list[RedirectUriString] = Field(min_length=1, max_length=8)
    token_endpoint_auth_method: str = PUBLIC_AUTH
    response_types: list[str] = Field(default=["code"], max_length=1)
    grant_types: list[str] = Field(default=["authorization_code"], max_length=2)
    scope: str | None = Field(
        default=None, max_length=OAuth2Specs.SCOPE_LIST_LENGTH_MAX
    )
    client_name: str | None = Field(
        default=None, max_length=OAuth2Specs.CLIENT_NAME_LENGTH_MAX
    )


class RegistrationResponse(BaseModel):
    """Return the effective public metadata without credentials."""

    client_id: UUID4
    client_name: str
    redirect_uris: list[str]
    token_endpoint_auth_method: str = PUBLIC_AUTH
    response_types: list[str] = ["code"]
    grant_types: list[str]
    scope: str


def public_registration(
    data: RegistrationRequest, config: MCPServerSettings, organization_id: UUID
) -> OAuth2ClientRegistrationDTO:
    """Derive authority exclusively from the operator's MCP configuration."""
    callbacks = data.redirect_uris
    if len(set(callbacks)) != len(callbacks) or not set(callbacks).issubset(
        config.registration_callbacks
    ):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_REDIRECT_URI)
    grants = set(data.grant_types)
    scopes = data.scope.split() if data.scope is not None else list(PROFILE_SCOPES)
    if (
        data.token_endpoint_auth_method != PUBLIC_AUTH
        or data.response_types != ["code"]
        or "authorization_code" not in grants
        or not grants.issubset({"authorization_code", "refresh_token"})
        or len(grants) != len(data.grant_types)
        or not scopes
        or len(set(scopes)) != len(scopes)
        or not set(scopes).issubset(PROFILE_SCOPES)
    ):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_CLIENT_METADATA)
    # A caller-supplied name cannot impersonate a trusted client on consent.
    return OAuth2ClientRegistrationDTO(
        name="MCP public client",
        grant_types=data.grant_types,
        scopes=scopes,
        redirect_uris=callbacks,
        user_organization_access=OAuth2ClientUserOrganizationAccess.SINGLE,
        user_organization_ids=[organization_id],
    )


def profile_policy(resource_id: UUID, scopes: list[str]) -> ClientResourceAccess:
    """Grant only the requested profile scopes, without inspection rights."""
    return ClientResourceAccess(
        resource_policy=OAuth2ClientResourcePolicy.RESOURCE_BOUND,
        assignments=[ResourceAssignment(resource_id=resource_id, scopes=scopes)],
    )


def _unavailable() -> OAuth2ProtocolError:
    """Hide registry details from anonymous callers."""
    return OAuth2ProtocolError(
        error=OAuth2ErrorCode.TEMPORARILY_UNAVAILABLE, status_code=503
    )


async def register_mcp_client(  # noqa: PLR0913
    *,
    request: Request,
    response: Response,
    data: RegistrationRequest,
    settings: SettingsDep,
    db: DbSessionDep,
    registrations: OAuth2ClientRegistrationServiceDep,
) -> RegistrationResponse:
    """Commit a public client and its resource assignment as one operation."""
    config = settings.mcp_server
    organization_id = (
        request.app.state.demo_organization_id
        if config.demo_enabled
        else config.dcr_organization_id
    )
    # Settings validation requires an explicit organization outside demo mode.
    if organization_id is None:
        raise _unavailable()
    dto = public_registration(data, config, organization_id)
    if any(not settings.oauth2.is_grant_enabled(grant) for grant in dto.grant_types):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_CLIENT_METADATA)

    resource = await db.scalar(
        select(OAuth2ResourceDB).where(
            OAuth2ResourceDB.uri == request.app.state.mcp_resource,
            OAuth2ResourceDB.is_active.is_(True),
        )
    )
    if resource is None or not set(dto.scopes).issubset(resource.scopes):
        raise _unavailable()
    try:
        client = await registrations.register_client(
            dto, client_id=generate_oauth2_client_id(), hashed_secret=None
        )
    except OAuth2ClientServiceError as exc:
        raise _unavailable() from exc
    # The insert holds SQLite's writer lock. Check the bound before assigning
    # the grant so concurrent requests cannot both claim the last slot.
    existing = await db.scalars(
        select(OAuth2ClientResourceDB.client_id)
        .where(
            OAuth2ClientResourceDB.resource_id == resource.id,
            OAuth2ClientResourceDB.scopes.is_not(None),
        )
        .limit(MAX_PROFILE_CLIENTS)
    )
    if len(existing.all()) >= MAX_PROFILE_CLIENTS:
        raise _unavailable()
    await ResourceManagement(db, settings.oauth2).initialize_policy(
        client.client_id, profile_policy(resource.public_id, dto.scopes)
    )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return RegistrationResponse(
        client_id=client.client_id,
        client_name=client.name,
        redirect_uris=dto.redirect_uris,
        grant_types=dto.grant_types,
        scope=" ".join(dto.scopes),
    )
