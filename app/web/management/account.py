"""Current-user self-service browser routes."""

from typing import Annotated

from fastapi import Form, Query, Request, Response

from app.browser_sessions.dependencies import (
    CurrentBrowserFormUserContextDep,
    CurrentBrowserUserContextDep,
)
from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.self import read_own_profile, update_own_profile
from app.identity.users.dtos import UserSelfPatchDTO
from app.identity.users.types import UserEmail, UserFirstName, UserLastName
from app.web.management.forms import ManagementForm
from app.web.management.notices import ManagementNotice
from app.web.management.responses import mutation_success, render_management_page
from app.web.validation import validated_model


class AccountProfileForm(ManagementForm):
    """Validated account-profile form fields."""

    email: UserEmail
    first_name: UserFirstName
    last_name: UserLastName


async def account_page(
    request: Request,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    notice: Annotated[str | None, Query()] = None,
) -> Response:
    """Show the current user's editable profile."""
    profile = await read_own_profile(db_session, user_ctx)
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/account.html",
        profile=profile,
        notice=notice,
    )


async def update_account(
    request: Request,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserFormUserContextDep,
    lifecycle: UserLifecycleServiceDep,
    form: Annotated[AccountProfileForm, Form()],
) -> Response:
    """Update fields owned by the current user."""
    dto = validated_model(
        UserSelfPatchDTO,
        email=form.email,
        first_name=form.first_name,
        last_name=form.last_name,
    )
    await update_own_profile(db_session, user_ctx, lifecycle, data=dto)
    return mutation_success(
        request, "/management/account", notice=ManagementNotice.PROFILE_UPDATED
    )
