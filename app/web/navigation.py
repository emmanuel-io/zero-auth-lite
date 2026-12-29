"""Feature-aware navigation for the built-in browser surfaces."""

from fastapi import Request

from app.browser_sessions.dependencies import get_public_optional_browser_user_context
from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.security.principals import BrowserUserPrincipalContext
from app.security.roles import Role
from app.settings.dependencies import SettingsDep
from app.settings.root import Settings
from app.web.composition import (
    builtin_identity_workflows_enabled,
    builtin_landing_enabled,
    mail_reader_enabled,
)
from app.web.redirects import (
    management_authentication_entry_url,
    management_logout_entry_url,
)


async def prepare_browser_navigation(
    request: Request,
    settings: SettingsDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> None:
    """Personalize public GET pages without requiring a session or form CSRF."""
    if request.method in {"GET", "HEAD"} and settings.browser_session.enabled:
        request.state.navigation_user = await get_public_optional_browser_user_context(
            request=request,
            lifecycle_service=lifecycle_service,
            csrf_settings=settings.browser_session.csrf,
            session_settings=settings.browser_session,
        )


def browser_navigation(
    settings: Settings, user: BrowserUserPrincipalContext | None
) -> dict[str, object]:
    """Expose only mounted pages and areas the current user can administer."""
    workflows = builtin_identity_workflows_enabled(settings)
    return {
        "show_mail_reader_ui": mail_reader_enabled(settings),
        "mcp_demo": settings.mcp_server.demo_enabled,
        "is_authenticated": user is not None,
        "management_home_url": "/management"
        if user is not None
        else "/"
        if builtin_landing_enabled(settings)
        else None,
        "current_user_name": user.display_name if user else None,
        "current_organization_name": user.organization_name if user else None,
        "show_organization_ui": user is not None
        and settings.ui.organization_admin_enabled
        and Role.ORGANIZATION_ADMIN in user.roles,
        "show_operator_ui": user is not None
        and settings.ui.operator_enabled
        and user.is_operator,
        "sign_in_url": management_authentication_entry_url(settings)
        if settings.browser_session.enabled
        else None,
        "logout_url": management_logout_entry_url(settings),
        "register_url": "/register"
        if workflows and settings.identity_workflow.registration_enabled
        else None,
        "verification_request_url": "/resend-verification"
        if workflows and settings.identity_workflow.registration_enabled
        else None,
        "recovery_url": "/forgot-password" if workflows else None,
        "device_url": settings.ui.urls.device_interaction
        if settings.ui.oauth2_interaction_is_builtin
        and settings.oauth2.device_code_enabled
        else None,
        "show_api_docs": settings.app.environment == "development",
    }
