"""Server-operator user browser routes."""

from typing import Annotated

from fastapi import Form, Query, Request, Response
from pydantic import UUID4

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.server_users import (
    create_server_user,
    delete_server_user,
    get_server_user,
    replace_server_user,
    resend_invitation_server_user,
    search_server_users,
)
from app.identity.users.criteria import ServerUserSearchCriteriaDTO
from app.identity.users.dtos import ServerUserCreateDTO, ServerUserReplaceDTO
from app.web.management.dependencies import OperatorFormDep, OperatorUIDep
from app.web.management.forms import ConfirmedFormDep
from app.web.management.ids import UserIdPath
from app.web.management.notices import ManagementNotice
from app.web.management.operator.forms import (
    ServerUserCreateForm,
    ServerUserReplaceForm,
)
from app.web.management.operator.queries import ServerUserFilters
from app.web.management.operator.views import ServerUserView
from app.web.management.pagination import pagination_links
from app.web.management.queries import ManagementPagination
from app.web.management.responses import (
    mutation_success,
    render_management_page,
    render_user_delete_confirmation,
    UserDeleteConfirmation,
)


async def users(  # noqa: PLR0913, PLR0917
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OperatorUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    query: Annotated[ServerUserFilters, Query()],
    pagination: Annotated[ManagementPagination, Query()],
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the user list."""
    page = await search_server_users(
        db_session,
        user_ctx,
        criteria=ServerUserSearchCriteriaDTO(
            q=query.q,
            organization_id=query.organization_id,
            role=query.role.value if query.role is not None else None,
            operator=query.operator,
            active=query.active,
            email_verified=query.email_verified,
            offset=pagination.offset,
            limit=pagination.limit,
        ),
    )
    filters = {
        "q": query.q,
        "organization_id": query.organization_id,
        "role": query.role,
        "operator": query.operator,
        "active": query.active,
        "email_verified": query.email_verified,
    }
    links = pagination_links(
        "/management/operator/users",
        filters=filters,
        offset=pagination.offset,
        limit=pagination.limit,
        total=page.total,
    )
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/users.html",
        users=[ServerUserView.from_dto(item) for item in page.items],
        total=page.total,
        filters=filters,
        previous_url=links.previous_url,
        next_url=links.next_url,
        notice=notice,
    )


async def new_user(
    request: Request,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OperatorUIDep,
    organization_id: Annotated[UUID4 | None, Query()] = None,
) -> Response:
    """Render the new-user invitation form."""
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/user_form.html",
        user=None,
        action="/management/operator/users",
        heading="Invite a user",
        organization_id=organization_id,
    )


async def create_user(
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    lifecycle: UserLifecycleServiceDep,
    form: Annotated[ServerUserCreateForm, Form()],
) -> Response:
    """Invite a user from the submitted form."""
    dto = ServerUserCreateDTO(
        email=form.email,
        organization_id=form.organization_id,
        first_name=form.first_name,
        last_name=form.last_name,
        role=form.role,
        is_operator=form.is_operator,
    )
    result = await create_server_user(db_session, _user_ctx, lifecycle, dto=dto)
    return mutation_success(
        request,
        f"/management/operator/users/{result.public_id!s}",
        notice=ManagementNotice.USER_INVITED,
    )


async def user_detail(  # noqa: PLR0913, PLR0917
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OperatorUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render one user management page."""
    user = await get_server_user(db_session, user_ctx, user_id=user_id)
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/user_form.html",
        user=ServerUserView.from_dto(user),
        action=f"/management/operator/users/{user_id}",
        heading="Manage server user",
        notice=notice,
    )


async def update_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    lifecycle: UserLifecycleServiceDep,
    form: Annotated[ServerUserReplaceForm, Form()],
) -> Response:
    """Update the selected user."""
    dto = ServerUserReplaceDTO(
        email=form.email,
        organization_id=form.organization_id,
        first_name=form.first_name,
        last_name=form.last_name,
        role=form.role,
        is_active=form.is_active,
        is_operator=form.is_operator,
        email_verified=form.email_verified,
    )
    await replace_server_user(
        db_session, _user_ctx, lifecycle, user_id=user_id, dto=dto
    )
    return mutation_success(
        request,
        f"/management/operator/users/{user_id}",
        notice=ManagementNotice.USER_UPDATED,
    )


async def resend_user_invitation(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Request another invitation for the selected user."""
    await resend_invitation_server_user(
        db_session, _user_ctx, lifecycle, user_id=user_id
    )
    return mutation_success(
        request,
        f"/management/operator/users/{user_id}",
        notice=ManagementNotice.INVITATION_PROCESSED,
    )


async def confirm_delete_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OperatorUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> Response:
    """Render the user-deletion confirmation."""
    user = await get_server_user(db_session, user_ctx, user_id=user_id)
    return await render_user_delete_confirmation(
        request,
        lifecycle_service,
        user_ctx,
        UserDeleteConfirmation(
            title="Delete server user?",
            email=user.email,
            action=f"/management/operator/users/{user_id}/delete",
            cancel_url=f"/management/operator/users/{user_id}",
        ),
    )


async def delete_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    lifecycle: UserLifecycleServiceDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Delete the selected user."""
    await delete_server_user(db_session, _user_ctx, lifecycle, user_id=user_id)
    return mutation_success(
        request,
        "/management/operator/users",
        notice=ManagementNotice.USER_DELETED,
    )
