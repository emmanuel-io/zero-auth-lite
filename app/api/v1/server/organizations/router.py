"""Server-wide organization administration API routes."""

from typing import Annotated

from fastapi import Security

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
from app.identity.services.server_organizations import (
    count_organizations,
    create_organization as create_organization_operation,
    get_organization as get_organization_operation,
    list_organizations as list_organizations_operation,
    update_organization,
)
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


async def list_organizations(
    actor: ServerOrganizationsReadDep,
    db_session: DbSessionDep,
    query: ServerOrganizationListQueryDep,
) -> OrganizationListResponse:
    """List organizations through the server control plane."""
    results = await list_organizations_operation(
        db_session, actor, offset=query.offset, limit=query.limit
    )
    total = await count_organizations(db_session, actor)
    return OrganizationListResponse(
        items=[server_organization_response(result) for result in results],
        offset=query.offset,
        limit=query.limit,
        total=total,
    )


async def create_organization(
    payload: ServerOrganizationCreateRequest,
    actor: ServerOrganizationsWriteDep,
    db_session: DbSessionDep,
) -> ServerOrganizationResponse:
    """Create an organization through the server control plane."""
    dto = OrganizationCreateDTO(name=payload.name)
    result = await create_organization_operation(db_session, actor, dto=dto)
    return server_organization_response(result)


async def get_organization(
    organization_id: OrganizationIdPath,
    actor: ServerOrganizationsReadDep,
    db_session: DbSessionDep,
) -> ServerOrganizationResponse:
    """Retrieve one organization through the server control plane."""
    result = await get_organization_operation(
        db_session, actor, organization_id=organization_id
    )
    return server_organization_response(result)


async def patch_organization(
    organization_id: OrganizationIdPath,
    payload: ServerOrganizationPatchRequest,
    actor: ServerOrganizationsWriteDep,
    db_session: DbSessionDep,
) -> ServerOrganizationResponse:
    """Patch one organization through the server control plane."""
    dto = OrganizationUpdateDTO(name=payload.name)
    result = await update_organization(
        db_session,
        actor,
        organization_id=organization_id,
        dto=dto,
    )
    return server_organization_response(result)
