"""Current-organization metadata administration API routes."""

from typing import Annotated

from fastapi import APIRouter, Depends, Security, status

from app.api.error_responses import app_error_responses
from app.api.v1.organization.mapping import current_organization_response
from app.api.v1.organization.schemas import (
    CurrentOrganizationPatchRequest,
    CurrentOrganizationResponse,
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
from app.identity.organizations.dtos import OrganizationUpdateDTO
from app.identity.services.organization_metadata import OrganizationMetadataService
from app.openapi_tags import ORGANIZATION_ADMINISTRATION_V1_TAG
from app.security.authorization import require_organization_admin_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


router = APIRouter(tags=[ORGANIZATION_ADMINISTRATION_V1_TAG])


OrganizationMetadataReadDep = Annotated[
    UserPrincipalContext,
    Security(
        require_organization_admin_permission(Permission.ORGANIZATION_READ),
        scopes=[Permission.ORGANIZATION_READ.value],
    ),
]


def get_organization_metadata_read_service(
    actor: OrganizationMetadataReadDep,
    db_session: DbSessionDep,
) -> OrganizationMetadataService:
    """Bind the service to the authorized read actor."""
    return OrganizationMetadataService(
        db_session=db_session,
        actor_ctx=actor,
    )


OrganizationMetadataReadServiceDep = Annotated[
    OrganizationMetadataService, Depends(get_organization_metadata_read_service)
]


OrganizationMetadataWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_organization_admin_permission(Permission.ORGANIZATION_WRITE),
        scopes=[Permission.ORGANIZATION_WRITE.value],
    ),
]


def get_organization_metadata_write_service(
    actor: OrganizationMetadataWriteDep,
    db_session: DbSessionDep,
) -> OrganizationMetadataService:
    """Bind the service to the authorized write actor."""
    return OrganizationMetadataService(
        db_session=db_session,
        actor_ctx=actor,
    )


OrganizationMetadataWriteServiceDep = Annotated[
    OrganizationMetadataService, Depends(get_organization_metadata_write_service)
]


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    summary="Get current organization metadata",
    responses=app_error_responses(
        UnauthorizedError,
        BrowserSessionInvalidError,
        ForbiddenOperationError,
        ObjectNotFoundError,
        descriptions={
            401: "Missing or invalid authentication.",
            403: (
                "Organization-admin role and the organization:read permission are both "
                "required. Possessing the OAuth2 scope alone does not grant "
                "organization-admin access."
            ),
            404: "Organization not found.",
        },
    )
    | {200: {"description": "Organization retrieved successfully."}},
)
async def get_current_organization(
    organization_service: OrganizationMetadataReadServiceDep,
) -> CurrentOrganizationResponse:
    """Retrieve metadata for the authenticated user's organization."""
    dto = await organization_service.get()
    return current_organization_response(dto)


@router.patch(
    "",
    status_code=status.HTTP_200_OK,
    summary="Patch current organization metadata",
    responses=app_error_responses(
        UnauthorizedError,
        BrowserSessionInvalidError,
        ForbiddenOperationError,
        *CSRF_ERRORS,
        ObjectNotFoundError,
        CheckViolationError,
        descriptions={
            401: "Missing or invalid authentication.",
            403: (
                "Organization-admin role and the organization:write permission are "
                "both required. An OAuth2 scope or server-operator role alone does "
                "not grant organization-admin access; browser sessions must also "
                "pass CSRF validation."
            ),
            404: "Organization not found.",
            409: "Organization patch conflicts with existing data.",
        },
    )
    | {200: {"description": "Organization patched successfully."}},
)
async def patch_current_organization(
    payload: CurrentOrganizationPatchRequest,
    organization_service: OrganizationMetadataWriteServiceDep,
) -> CurrentOrganizationResponse:
    """Patch metadata for the authenticated administrator's organization."""
    dto = OrganizationUpdateDTO(name=payload.name)
    result = await organization_service.update(dto=dto)
    return current_organization_response(result)
