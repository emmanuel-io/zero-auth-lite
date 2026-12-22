"""Server-wide user administration API routes."""

from typing import Annotated

from fastapi import Response, Security, status

from app.api.dependencies.ids import (
    UserIdPath,
)
from app.api.schemas import PaginatedResponse
from app.api.v1.server.users.mapping import server_user_response
from app.api.v1.server.users.schemas import (
    ServerUserCreateRequest,
    ServerUserPatchRequest,
    ServerUserReplaceRequest,
    ServerUserResponse,
    ServerUserSearchQueryDep,
)
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.server_users import (
    create_server_user,
    delete_server_user,
    get_server_user,
    patch_server_user,
    replace_server_user,
    resend_invitation_server_user,
    search_server_users,
)
from app.identity.users.criteria import ServerUserSearchCriteriaDTO
from app.identity.users.dtos import (
    ServerUserCreateDTO,
    ServerUserPatchDTO,
    ServerUserReplaceDTO,
)
from app.security.authorization import require_operator_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


ServerUserListResponse = PaginatedResponse[ServerUserResponse]
OperatorUsersReadDep = Annotated[
    UserPrincipalContext,
    Security(
        require_operator_permission(Permission.USERS_READ),
        scopes=[Permission.USERS_READ.value],
    ),
]
OperatorUsersWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_operator_permission(Permission.USERS_WRITE),
        scopes=[Permission.USERS_WRITE.value],
    ),
]


async def list_users(
    *,
    actor: OperatorUsersReadDep,
    db_session: DbSessionDep,
    query: ServerUserSearchQueryDep,
) -> ServerUserListResponse:
    """List users through the server control plane."""
    page = await search_server_users(
        db_session,
        actor,
        criteria=ServerUserSearchCriteriaDTO(
            q=query.q,
            sort=query.sort,
            role=query.role,
            operator=query.operator,
            active=query.active,
            email_verified=query.email_verified,
            organization_id=(
                query.organization_id if query.organization_id is not None else None
            ),
            created_from=query.created_from,
            created_to=query.created_to,
            offset=query.offset,
            limit=query.limit,
        ),
    )
    return ServerUserListResponse(
        items=[server_user_response(dto) for dto in page.items],
        offset=query.offset,
        limit=query.limit,
        total=page.total,
    )


async def create_user(
    payload: ServerUserCreateRequest,
    actor: OperatorUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> ServerUserResponse:
    """Invite a user through the server control plane."""
    dto = ServerUserCreateDTO(
        email=payload.email,
        organization_id=payload.organization_id,
        first_name=payload.first_name,
        last_name=payload.last_name,
        role=payload.role,
        is_operator=payload.is_operator,
    )
    result = await create_server_user(db_session, actor, lifecycle, dto=dto)
    return server_user_response(result)


async def get_user(
    user_id: UserIdPath,
    actor: OperatorUsersReadDep,
    db_session: DbSessionDep,
) -> ServerUserResponse:
    """Retrieve a user through the server control plane."""
    dto = await get_server_user(db_session, actor, user_id=user_id)
    return server_user_response(dto)


async def resend_user_invitation(
    user_id: UserIdPath,
    actor: OperatorUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> None:
    """Resend an invitation through the server control plane."""
    await resend_invitation_server_user(db_session, actor, lifecycle, user_id=user_id)


async def patch_user(
    user_id: UserIdPath,
    payload: ServerUserPatchRequest,
    actor: OperatorUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> ServerUserResponse:
    """Patch a user through the server control plane."""
    values = payload.model_dump(exclude_unset=True, exclude={"organization_id"})
    if "organization_id" in payload.model_fields_set:
        values["organization_id"] = payload.organization_id
    dto = ServerUserPatchDTO(**values)
    result = await patch_server_user(
        db_session,
        actor,
        lifecycle,
        user_id=user_id,
        dto=dto,
    )
    return server_user_response(result)


async def replace_user(
    user_id: UserIdPath,
    payload: ServerUserReplaceRequest,
    actor: OperatorUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> ServerUserResponse:
    """Replace a user through the server control plane."""
    dto = ServerUserReplaceDTO(
        organization_id=payload.organization_id,
        email=payload.email,
        first_name=payload.first_name,
        last_name=payload.last_name,
        is_active=payload.is_active,
        role=payload.role,
        is_operator=payload.is_operator,
        email_verified=payload.email_verified,
    )
    result = await replace_server_user(
        db_session,
        actor,
        lifecycle,
        user_id=user_id,
        dto=dto,
    )
    return server_user_response(result)


async def delete_user(
    user_id: UserIdPath,
    actor: OperatorUsersWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Delete a user through the server control plane."""
    await delete_server_user(db_session, actor, lifecycle, user_id=user_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
