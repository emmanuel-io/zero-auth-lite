"""Authentication and authorization dependencies for management pages."""

from typing import Annotated

from fastapi import Depends

from app.browser_sessions.dependencies import (
    CurrentBrowserFormUserContextDep,
    CurrentBrowserUserContextDep,
)
from app.core.errors.common import ForbiddenOperationError
from app.security.principals import BrowserUserPrincipalContext
from app.security.roles import Role


async def require_organization_admin_ui(
    user_ctx: CurrentBrowserUserContextDep,
) -> BrowserUserPrincipalContext:
    """Require a browser session carrying current organization-admin authority."""
    if Role.ORGANIZATION_ADMIN not in user_ctx.roles:
        raise ForbiddenOperationError
    return user_ctx


async def require_organization_admin_form(
    user_ctx: CurrentBrowserFormUserContextDep,
) -> BrowserUserPrincipalContext:
    """Require organization-admin authority and authenticated form CSRF."""
    if Role.ORGANIZATION_ADMIN not in user_ctx.roles:
        raise ForbiddenOperationError
    return user_ctx


async def require_operator_ui(
    user_ctx: CurrentBrowserUserContextDep,
) -> BrowserUserPrincipalContext:
    """Require a browser session carrying current server-operator authority."""
    if not user_ctx.is_operator:
        raise ForbiddenOperationError
    return user_ctx


async def require_operator_form(
    user_ctx: CurrentBrowserFormUserContextDep,
) -> BrowserUserPrincipalContext:
    """Require server-operator authority and authenticated form CSRF."""
    if not user_ctx.is_operator:
        raise ForbiddenOperationError
    return user_ctx


OrganizationAdminUIDep = Annotated[
    BrowserUserPrincipalContext, Depends(require_organization_admin_ui)
]
OrganizationAdminFormDep = Annotated[
    BrowserUserPrincipalContext, Depends(require_organization_admin_form)
]
OperatorUIDep = Annotated[BrowserUserPrincipalContext, Depends(require_operator_ui)]
OperatorFormDep = Annotated[BrowserUserPrincipalContext, Depends(require_operator_form)]
