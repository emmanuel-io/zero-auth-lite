"""Server-operator organization browser routes."""

from typing import Annotated

from fastapi import Form, Query, Request, Response

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.identity.organizations.dtos import OrganizationCreateDTO, OrganizationUpdateDTO
from app.identity.services.server_organizations import (
    count_organizations,
    create_organization as create_organization_operation,
    get_organization,
    list_organizations,
    update_organization as update_organization_operation,
)
from app.web.management.dependencies import OperatorFormDep, OperatorUIDep
from app.web.management.ids import OrganizationIdPath
from app.web.management.notices import ManagementNotice
from app.web.management.operator.forms import (
    OperatorOrganizationCreateForm,
    OperatorOrganizationUpdateForm,
)
from app.web.management.operator.views import OrganizationView
from app.web.management.pagination import page_url
from app.web.management.queries import ManagementPagination
from app.web.management.responses import mutation_success, render_management_page


async def organizations(  # noqa: PLR0913, PLR0917
    request: Request,
    db_session: DbSessionDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OperatorUIDep,
    pagination: Annotated[ManagementPagination, Query()],
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render the organization list."""
    items = await list_organizations(
        db_session, user_ctx, offset=pagination.offset, limit=pagination.limit
    )
    total = await count_organizations(db_session, user_ctx)
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/organizations.html",
        organizations=[OrganizationView.from_dto(item) for item in items],
        total=total,
        offset=pagination.offset,
        limit=pagination.limit,
        previous_url=(
            page_url(
                "/management/operator/organizations",
                offset=pagination.offset - pagination.limit,
                limit=pagination.limit,
            )
            if pagination.offset > 0
            else None
        ),
        next_url=(
            page_url(
                "/management/operator/organizations",
                offset=pagination.offset + pagination.limit,
                limit=pagination.limit,
            )
            if pagination.offset + pagination.limit < total
            else None
        ),
        notice=notice,
    )


async def create_organization(
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    form: Annotated[OperatorOrganizationCreateForm, Form()],
) -> Response:
    """Create an organization from the submitted form."""
    dto = OrganizationCreateDTO(name=form.name)
    result = await create_organization_operation(db_session, _user_ctx, dto=dto)
    return mutation_success(
        request,
        f"/management/operator/organizations/{result.public_id!s}",
        notice=ManagementNotice.ORGANIZATION_CREATED,
    )


async def new_organization(
    request: Request,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OperatorUIDep,
) -> Response:
    """Render the new-organization form."""
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/organization_form.html",
    )


async def organization_detail(  # noqa: PLR0913, PLR0917
    organization_id: OrganizationIdPath,
    request: Request,
    db_session: DbSessionDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OperatorUIDep,
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Render one organization management page."""
    organization = await get_organization(
        db_session, user_ctx, organization_id=organization_id
    )
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/organization.html",
        organization=OrganizationView.from_dto(organization),
        notice=notice,
    )


async def update_organization(
    organization_id: OrganizationIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OperatorFormDep,
    form: Annotated[OperatorOrganizationUpdateForm, Form()],
) -> Response:
    """Update the selected organization."""
    dto = OrganizationUpdateDTO(name=form.name)
    await update_organization_operation(
        db_session,
        _user_ctx,
        organization_id=organization_id,
        dto=dto,
    )
    return mutation_success(
        request,
        f"/management/operator/organizations/{organization_id}",
        notice=ManagementNotice.ORGANIZATION_UPDATED,
    )
