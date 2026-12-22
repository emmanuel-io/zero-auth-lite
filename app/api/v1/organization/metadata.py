"""Current-organization metadata administration API routes."""

from typing import Annotated

from fastapi import Security

from app.api.v1.organization.mapping import current_organization_response
from app.api.v1.organization.schemas import (
    CurrentOrganizationPatchRequest,
    CurrentOrganizationResponse,
)
from app.db.dependencies import DbSessionDep
from app.identity.organizations.dtos import OrganizationUpdateDTO
from app.identity.services.organization_metadata import (
    get_organization_metadata,
    update_organization_metadata,
)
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


OrganizationMetadataWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_organization_admin_permission(Permission.ORGANIZATION_WRITE),
        scopes=[Permission.ORGANIZATION_WRITE.value],
    ),
]


async def get_current_organization(
    actor: OrganizationMetadataReadDep,
    db_session: DbSessionDep,
) -> CurrentOrganizationResponse:
    """Retrieve metadata for the authenticated user's organization."""
    dto = await get_organization_metadata(db_session, actor)
    return current_organization_response(dto)


async def patch_current_organization(
    payload: CurrentOrganizationPatchRequest,
    actor: OrganizationMetadataWriteDep,
    db_session: DbSessionDep,
) -> CurrentOrganizationResponse:
    """Patch metadata for the authenticated administrator's organization."""
    dto = OrganizationUpdateDTO(name=payload.name)
    result = await update_organization_metadata(db_session, actor, dto=dto)
    return current_organization_response(result)
