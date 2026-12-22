"""Current-organization user browser routes."""

from typing import Annotated

from fastapi import Form, Query, Request, Response

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.organization_users import (
    create_organization_user,
    delete_organization_user,
    get_organization_user,
    replace_organization_user,
    resend_invitation_organization_user,
    search_organization_users,
)
from app.identity.users.criteria import OrganizationUserSearchCriteriaDTO
from app.identity.users.dtos import (
    OrganizationUserCreateDTO,
    OrganizationUserReplaceDTO,
)
from app.web.management.dependencies import (
    OrganizationAdminFormDep,
    OrganizationAdminUIDep,
)
from app.web.management.forms import ConfirmedFormDep
from app.web.management.ids import UserIdPath
from app.web.management.notices import ManagementNotice
from app.web.management.organization.forms import (
    OrganizationUserCreateForm,
    OrganizationUserReplaceForm,
)
from app.web.management.organization.queries import OrganizationUserFilters
from app.web.management.organization.views import OrganizationUserView
from app.web.management.pagination import pagination_links
from app.web.management.queries import ManagementPagination
from app.web.management.responses import (
    mutation_success,
    render_management_page,
    render_user_delete_confirmation,
    UserDeleteConfirmation,
)
from app.web.validation import validated_model


async def users(  # noqa: PLR0913, PLR0917
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    query: Annotated[OrganizationUserFilters, Query()],
    pagination: Annotated[ManagementPagination, Query()],
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the user list."""
    page = await search_organization_users(
        db_session,
        user_ctx,
        criteria=OrganizationUserSearchCriteriaDTO(
            q=query.q,
            role=query.role.value if query.role is not None else None,
            active=query.active,
            email_verified=query.email_verified,
            created_from=query.created_from,
            created_to=query.created_to,
            offset=pagination.offset,
            limit=pagination.limit,
        ),
    )
    filters = {
        "q": query.q,
        "role": query.role,
        "active": query.active,
        "email_verified": query.email_verified,
        "created_from": query.created_from,
        "created_to": query.created_to,
    }
    links = pagination_links(
        "/management/organization/users",
        filters=filters,
        offset=pagination.offset,
        limit=pagination.limit,
        total=page.total,
    )
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/organization/users.html",
        users=[OrganizationUserView.from_dto(item) for item in page.items],
        total=page.total,
        offset=pagination.offset,
        limit=pagination.limit,
        filters=filters,
        previous_url=links.previous_url,
        next_url=links.next_url,
        notice=notice,
    )


async def new_user(
    request: Request,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OrganizationAdminUIDep,
) -> Response:
    """Render the new-user invitation form."""
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/organization/user_form.html",
        user=None,
        action="/management/organization/users",
        heading="Add or invite a user",
        submit_label="Create user",
    )


async def create_user(
    request: Request,
    _user_ctx: OrganizationAdminFormDep,
    lifecycle: UserLifecycleServiceDep,
    form: Annotated[OrganizationUserCreateForm, Form()],
) -> Response:
    """Invite a user from the submitted form."""
    dto = validated_model(
        OrganizationUserCreateDTO,
        email=form.email,
        password=form.password or None,
        first_name=form.first_name,
        last_name=form.last_name,
        role=form.role,
        is_active=form.is_active,
    )
    await create_organization_user(_user_ctx, lifecycle, dto=dto)
    return mutation_success(
        request,
        "/management/organization/users",
        notice=ManagementNotice.USER_CREATED,
    )


async def user_detail(  # noqa: PLR0913, PLR0917
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render one user management page."""
    user = await get_organization_user(db_session, user_ctx, user_id=user_id)
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/organization/user_form.html",
        user=OrganizationUserView.from_dto(user),
        action=f"/management/organization/users/{user_id}",
        heading="Manage organization user",
        submit_label="Save changes",
        notice=notice,
    )


async def update_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OrganizationAdminFormDep,
    lifecycle: UserLifecycleServiceDep,
    form: Annotated[OrganizationUserReplaceForm, Form()],
) -> Response:
    """Update the selected user."""
    dto = OrganizationUserReplaceDTO(
        email=form.email,
        first_name=form.first_name,
        last_name=form.last_name,
        role=form.role,
        is_active=form.is_active,
    )
    await replace_organization_user(
        db_session, _user_ctx, lifecycle, user_id=user_id, dto=dto
    )
    return mutation_success(
        request,
        f"/management/organization/users/{user_id}",
        notice=ManagementNotice.USER_UPDATED,
    )


async def resend_user_invitation(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OrganizationAdminFormDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Request another invitation for the selected user."""
    await resend_invitation_organization_user(
        db_session, _user_ctx, lifecycle, user_id=user_id
    )
    return mutation_success(
        request,
        f"/management/organization/users/{user_id}",
        notice=ManagementNotice.INVITATION_PROCESSED,
    )


async def confirm_delete_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> Response:
    """Render the user-deletion confirmation."""
    user = await get_organization_user(db_session, user_ctx, user_id=user_id)
    return await render_user_delete_confirmation(
        request,
        lifecycle_service,
        user_ctx,
        UserDeleteConfirmation(
            title="Delete organization user?",
            email=user.email,
            action=f"/management/organization/users/{user_id}/delete",
            cancel_url=f"/management/organization/users/{user_id}",
        ),
    )


async def delete_user(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OrganizationAdminFormDep,
    lifecycle: UserLifecycleServiceDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Delete the selected user."""
    await delete_organization_user(db_session, _user_ctx, lifecycle, user_id=user_id)
    return mutation_success(
        request,
        "/management/organization/users",
        notice=ManagementNotice.USER_DELETED,
    )
