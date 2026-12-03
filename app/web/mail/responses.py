"""Shared mail pages with optional session-aware navigation."""

from fastapi import Request
from starlette.responses import HTMLResponse

from app.security.roles import Role
from app.settings.state import get_settings_snapshot
from app.web.composition import (
    builtin_identity_workflows_enabled,
    builtin_landing_enabled,
)
from app.web.redirects import (
    management_authentication_entry_url,
    management_logout_entry_url,
)
from app.web.rendering import render_page


def render_mail_page(
    request: Request, template_name: str, *, status_code: int = 200, **context: object
) -> HTMLResponse:
    """Use the app shell for anonymous and signed-in readers alike."""
    settings = get_settings_snapshot(request.app)
    user = getattr(request.state, "mail_user", None)
    workflows_enabled = builtin_identity_workflows_enabled(settings)
    return render_page(
        request,
        template_name,
        status_code=status_code,
        is_authenticated=user is not None,
        management_home_url="/management"
        if user is not None
        else "/"
        if builtin_landing_enabled(settings)
        else None,
        current_user_name=user.display_name if user is not None else None,
        current_organization_name=user.organization_name if user is not None else None,
        show_organization_ui=user is not None
        and settings.ui.organization_admin_enabled
        and Role.ORGANIZATION_ADMIN in user.roles,
        show_operator_ui=user is not None
        and settings.ui.operator_enabled
        and user.is_operator,
        logout_url=management_logout_entry_url(settings),
        sign_in_url=management_authentication_entry_url(settings)
        if settings.browser_session.enabled
        else None,
        register_url="/register"
        if workflows_enabled and settings.identity_workflow.registration_enabled
        else None,
        recovery_url="/forgot-password" if workflows_enabled else None,
        **context,
    )
