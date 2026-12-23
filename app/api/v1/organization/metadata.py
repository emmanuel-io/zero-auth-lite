"""Current-organization metadata administration API routes."""

from typing import Annotated

from fastapi import Depends, Security

from app.api.v1.organization.mapping import current_organization_response
from app.api.v1.organization.schemas import (
    CurrentOrganizationPatchRequest,
    CurrentOrganizationResponse,
)
from app.db.dependencies import DbSessionDep
from app.identity.organizations.dtos import OrganizationUpdateDTO
from app.identity.services.organization_metadata import OrganizationMetadataService
from app.security.authorization import require_organization_admin_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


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


async def get_current_organization(
    organization_service: OrganizationMetadataReadServiceDep,
) -> CurrentOrganizationResponse:
    """Retrieve metadata for the authenticated user's organization."""
    dto = await organization_service.get()
    return current_organization_response(dto)


async def patch_current_organization(
    payload: CurrentOrganizationPatchRequest,
    organization_service: OrganizationMetadataWriteServiceDep,
) -> CurrentOrganizationResponse:
    """Patch metadata for the authenticated administrator's organization."""
    dto = OrganizationUpdateDTO(name=payload.name)
    result = await organization_service.update(dto=dto)
    return current_organization_response(result)
