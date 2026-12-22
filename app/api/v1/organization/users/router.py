"""Current-organization user administration API routes."""

from typing import Annotated

from fastapi import Response, Security, status

from app.api.dependencies.ids import UserIdPath
from app.api.schemas import PaginatedResponse
from app.api.v1.organization.users.mapping import organization_user_response
from app.api.v1.organization.users.schemas import (
    OrganizationUserCreateRequest,
    OrganizationUserPatchRequest,
    OrganizationUserReplaceRequest,
    OrganizationUserResponse,
    OrganizationUserSearchQueryDep,
)
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.organization_users import (
    create_organization_user as create_organization_user_operation,
    delete_organization_user,
    get_organization_user,
    patch_organization_user,
    replace_organization_user,
    resend_invitation_organization_user,
    search_organization_users,
)
from app.identity.users.criteria import (
    OrganizationUserSearchCriteriaDTO,
)
from app.identity.users.dtos import (
    OrganizationUserCreateDTO,
    OrganizationUserPatchDTO,
    OrganizationUserReplaceDTO,
)
from app.security.authorization import require_organization_admin_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


OrganizationUserListResponse = PaginatedResponse[OrganizationUserResponse]
OrganizationUsersReadDep = Annotated[
    UserPrincipalContext,
    Security(
        require_organization_admin_permission(Permission.ORGANIZATION_READ),
        scopes=[Permission.ORGANIZATION_READ.value],
    ),
]
OrganizationUsersWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_organization_admin_permission(Permission.ORGANIZATION_WRITE),
        scopes=[Permission.ORGANIZATION_WRITE.value],
    ),
]


async def create_organization_user(
    payload: OrganizationUserCreateRequest,
    actor: OrganizationUsersWriteDep,
    lifecycle: UserLifecycleServiceDep,
) -> OrganizationUserResponse:
    """Create a user in the authenticated administrator's organization."""
    dto = OrganizationUserCreateDTO(
        email=payload.email,
        password=payload.password,
        first_name=payload.first_name,
        last_name=payload.last_name,
        is_active=payload.is_active,
        role=payload.role,
    )
    result = await create_organization_user_operation(actor, lifecycle, dto=dto)
    return organization_user_response(result)


async def list_users(
    *,
    actor: OrganizationUsersReadDep,
    db_session: DbSessionDep,
    query: OrganizationUserSearchQueryDep,
) -> OrganizationUserListResponse:
    """List only users in the authenticated administrator's organization."""
    page = await search_organization_users(
        db_session,
        actor,
        criteria=OrganizationUserSearchCriteriaDTO(
            q=query.q,
            sort=query.sort,
            role=query.role,
            active=query.active,
            email_verified=query.email_verified,
            created_from=query.created_from,
            created_to=query.created_to,
            offset=query.offset,
            limit=query.limit,
        ),
    )
    return OrganizationUserListResponse(
        items=[organization_user_response(dto) for dto in page.items],
        limit=query.limit,
        offset=query.offset,
        total=page.total,
    )


async def get_user(
    user_id: UserIdPath,
    actor: OrganizationUsersReadDep,
    db_session: DbSessionDep,
) -> OrganizationUserResponse:
    """Retrieve a user using an organization-constrained query."""
    dto = await get_organization_user(db_session, actor, user_id=user_id)
    return organization_user_response(dto)


async def resend_user_invitation(
    user_id: UserIdPath,
    actor: OrganizationUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> None:
    """Resend an invitation without changing user lifecycle state."""
    await resend_invitation_organization_user(
        db_session, actor, lifecycle, user_id=user_id
    )


async def patch_user(
    user_id: UserIdPath,
    payload: OrganizationUserPatchRequest,
    actor: OrganizationUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> OrganizationUserResponse:
    """Patch supported lifecycle and administrative fields."""
    dto = OrganizationUserPatchDTO(**payload.model_dump(exclude_unset=True))
    result = await patch_organization_user(
        db_session,
        actor,
        lifecycle,
        user_id=user_id,
        dto=dto,
    )
    return organization_user_response(result)


async def replace_user(
    user_id: UserIdPath,
    payload: OrganizationUserReplaceRequest,
    actor: OrganizationUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> OrganizationUserResponse:
    """Replace the organization-admin-managed representation within the organization."""
    dto = OrganizationUserReplaceDTO(
        email=payload.email,
        first_name=payload.first_name,
        last_name=payload.last_name,
        is_active=payload.is_active,
        role=payload.role,
    )
    result = await replace_organization_user(
        db_session,
        actor,
        lifecycle,
        user_id=user_id,
        dto=dto,
    )
    return organization_user_response(result)


async def delete_user(
    user_id: UserIdPath,
    actor: OrganizationUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Delete a user using the existing organization-scoped behavior."""
    await delete_organization_user(db_session, actor, lifecycle, user_id=user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
