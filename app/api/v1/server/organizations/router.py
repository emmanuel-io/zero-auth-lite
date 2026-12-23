"""Server-wide organization administration API routes."""

from typing import Annotated

from fastapi import Depends, Security

from app.api.dependencies.ids import OrganizationIdPath
from app.api.error_responses import app_error_responses
from app.api.schemas import PaginatedResponse
from app.api.v1.server.organizations.mapping import server_organization_response
from app.api.v1.server.organizations.schemas import (
    ServerOrganizationCreateRequest,
    ServerOrganizationListQueryDep,
    ServerOrganizationPatchRequest,
    ServerOrganizationResponse,
)
from app.browser_sessions.errors import (
    BrowserSessionInvalidError,
    CSRF_ERRORS,
)
from app.core.errors.common import (
    ForbiddenOperationError,
    ObjectNotFoundError,
    UnauthorizedError,
)
from app.db.dependencies import DbSessionDep
from app.db.errors import CheckViolationError
from app.identity.organizations.dtos import OrganizationCreateDTO, OrganizationUpdateDTO
from app.identity.services.server_organizations import ServerOrganizationsService
from app.security.authorization import require_operator_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


OrganizationListResponse = PaginatedResponse[ServerOrganizationResponse]
AUTH_ERROR_RESPONSES = app_error_responses(
    UnauthorizedError,
    BrowserSessionInvalidError,
    ForbiddenOperationError,
    descriptions={
        401: "Authentication is missing or invalid.",
        403: "Server-operator authority or the required scope is missing.",
    },
)
WRITE_AUTH_ERROR_RESPONSES = app_error_responses(
    UnauthorizedError,
    BrowserSessionInvalidError,
    ForbiddenOperationError,
    *CSRF_ERRORS,
    descriptions={
        401: "Authentication is missing or invalid.",
        403: (
            "Server-operator authority or the required scope is missing, or a "
            "browser-session request lacks valid CSRF proof."
        ),
    },
)
ORGANIZATION_NOT_FOUND_RESPONSE = app_error_responses(
    ObjectNotFoundError,
    descriptions={404: "Organization not found."},
)
ORGANIZATION_CONFLICT_RESPONSE = app_error_responses(
    CheckViolationError,
    descriptions={409: "Organization data violates a stored-data rule."},
)
ServerOrganizationsReadDep = Annotated[
    UserPrincipalContext,
    Security(
        require_operator_permission(Permission.ORGANIZATIONS_READ),
        scopes=[Permission.ORGANIZATIONS_READ.value],
    ),
]
ServerOrganizationsWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_operator_permission(Permission.ORGANIZATIONS_WRITE),
        scopes=[Permission.ORGANIZATIONS_WRITE.value],
    ),
]


def get_server_organizations_read_service(
    actor: ServerOrganizationsReadDep,
    db_session: DbSessionDep,
) -> ServerOrganizationsService:
    """Bind the service to the authorized read actor."""
    return ServerOrganizationsService(
        db_session=db_session,
        actor_ctx=actor,
    )


ServerOrganizationsReadServiceDep = Annotated[
    ServerOrganizationsService, Depends(get_server_organizations_read_service)
]


def get_server_organizations_write_service(
    actor: ServerOrganizationsWriteDep,
    db_session: DbSessionDep,
) -> ServerOrganizationsService:
    """Bind the service to the authorized write actor."""
    return ServerOrganizationsService(
        db_session=db_session,
        actor_ctx=actor,
    )


ServerOrganizationsWriteServiceDep = Annotated[
    ServerOrganizationsService, Depends(get_server_organizations_write_service)
]


async def list_organizations(
    organizations_service: ServerOrganizationsReadServiceDep,
    query: ServerOrganizationListQueryDep,
) -> OrganizationListResponse:
    """List organizations through the server control plane."""
    results = await organizations_service.list(offset=query.offset, limit=query.limit)
    total = await organizations_service.count()
    return OrganizationListResponse(
        items=[server_organization_response(result) for result in results],
        offset=query.offset,
        limit=query.limit,
        total=total,
    )


async def create_organization(
    payload: ServerOrganizationCreateRequest,
    organizations_service: ServerOrganizationsWriteServiceDep,
) -> ServerOrganizationResponse:
    """Create an organization through the server control plane."""
    dto = OrganizationCreateDTO(name=payload.name)
    result = await organizations_service.create(dto=dto)
    return server_organization_response(result)


async def get_organization(
    organization_id: OrganizationIdPath,
    organizations_service: ServerOrganizationsReadServiceDep,
) -> ServerOrganizationResponse:
    """Retrieve one organization through the server control plane."""
    result = await organizations_service.get(organization_id=organization_id)
    return server_organization_response(result)


async def patch_organization(
    organization_id: OrganizationIdPath,
    payload: ServerOrganizationPatchRequest,
    organizations_service: ServerOrganizationsWriteServiceDep,
) -> ServerOrganizationResponse:
    """Patch one organization through the server control plane."""
    dto = OrganizationUpdateDTO(name=payload.name)
    result = await organizations_service.update(
        organization_id=organization_id,
        dto=dto,
    )
    return server_organization_response(result)
