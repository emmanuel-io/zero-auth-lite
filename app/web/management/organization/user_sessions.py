"""Organization-admin user security-session browser routes."""

from fastapi import Request, Response

from app.browser_sessions.enums import BrowserSessionRevocationReason
from app.browser_sessions.service_dependencies import (
    BrowserSessionLifecycleServiceDep,
    BrowserSessionRevocationServiceDep,
)
from app.db.dependencies import DbSessionDep
from app.identity.services.organization_users import (
    get_organization_user_session_target,
)
from app.security.session_revocation_dependencies import SecuritySessionRevocationDep
from app.web.management.dependencies import (
    OrganizationAdminFormDep,
    OrganizationAdminUIDep,
)
from app.web.management.forms import ConfirmedFormDep
from app.web.management.ids import UserIdPath
from app.web.management.user_session_actions import (
    delete_user_browser_sessions,
    delete_user_oauth2_sessions,
    render_user_session_confirmation,
    revoke_user_sessions,
    UserSessionOperation,
)


USER_PATH_PREFIX = "/management/organization/users"


def _organization_user_path(user_id: UserIdPath) -> str:
    """Return the management path for one organization-visible user."""
    return f"{USER_PATH_PREFIX}/{user_id}"


async def confirm_organization_user_browser_session_deletion(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> Response:
    """Confirm deletion of one organization-visible user's browser sessions."""
    return await render_user_session_confirmation(
        request=request,
        lifecycle_service=lifecycle_service,
        user_ctx=user_ctx,
        target=await get_organization_user_session_target(
            db_session, user_ctx, user_id=user_id
        ),
        user_path=_organization_user_path(user_id),
        operation=UserSessionOperation.DELETE_BROWSER,
    )


async def confirm_organization_user_oauth2_session_deletion(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> Response:
    """Confirm deletion of one organization-visible user's OAuth2 sessions."""
    return await render_user_session_confirmation(
        request=request,
        lifecycle_service=lifecycle_service,
        user_ctx=user_ctx,
        target=await get_organization_user_session_target(
            db_session, user_ctx, user_id=user_id
        ),
        user_path=_organization_user_path(user_id),
        operation=UserSessionOperation.DELETE_OAUTH2,
    )


async def confirm_organization_user_session_revocation(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminUIDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> Response:
    """Confirm revocation of all sessions for one organization-visible user."""
    return await render_user_session_confirmation(
        request=request,
        lifecycle_service=lifecycle_service,
        user_ctx=user_ctx,
        target=await get_organization_user_session_target(
            db_session, user_ctx, user_id=user_id
        ),
        user_path=_organization_user_path(user_id),
        operation=UserSessionOperation.REVOKE_ALL,
    )


async def delete_organization_user_browser_sessions(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminFormDep,
    revocation_service: BrowserSessionRevocationServiceDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Delete one organization-visible user's browser sessions."""
    return await delete_user_browser_sessions(
        request=request,
        target=await get_organization_user_session_target(
            db_session, user_ctx, user_id=user_id
        ),
        revocation_service=revocation_service,
        current_user_id=user_ctx.user_id,
        user_path=_organization_user_path(user_id),
    )


async def delete_organization_user_oauth2_sessions(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    _user_ctx: OrganizationAdminFormDep,
    revocation_service: SecuritySessionRevocationDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Delete one organization-visible user's OAuth2 sessions."""
    return await delete_user_oauth2_sessions(
        request=request,
        target=await get_organization_user_session_target(
            db_session, _user_ctx, user_id=user_id
        ),
        revocation_service=revocation_service,
        user_path=_organization_user_path(user_id),
    )


async def revoke_organization_user_sessions(
    user_id: UserIdPath,
    request: Request,
    db_session: DbSessionDep,
    user_ctx: OrganizationAdminFormDep,
    revocation_service: SecuritySessionRevocationDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Revoke all sessions belonging to one organization-visible user."""
    return await revoke_user_sessions(
        request=request,
        target=await get_organization_user_session_target(
            db_session, user_ctx, user_id=user_id
        ),
        revocation_service=revocation_service,
        current_user_id=user_ctx.user_id,
        user_path=_organization_user_path(user_id),
        browser_reason=(
            BrowserSessionRevocationReason.ORGANIZATION_ADMIN_REVOKED_USER_SESSIONS
        ),
    )
