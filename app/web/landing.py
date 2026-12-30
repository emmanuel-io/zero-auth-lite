"""Minimal landing page for standalone interactive authentication."""

from fastapi import Request, Response

from app.browser_sessions.dependencies import PublicOptionalBrowserUserContextDep
from app.settings.dependencies import SettingsDep
from app.web.redirects import management_authentication_entry_url
from app.web.rendering import no_store_redirect, render_page


async def landing_page(
    request: Request,
    user_ctx: PublicOptionalBrowserUserContextDep,
    settings: SettingsDep,
) -> Response:
    """Render the standalone entry point without application behavior."""
    if user_ctx is not None:
        return no_store_redirect("/management")
    return render_page(
        request,
        "landing.html",
        dcr_enabled=settings.mcp_server.dcr_enabled,
        demo_client_id=(
            settings.mcp_server.demo_client_id
            if settings.mcp_server.demo_enabled
            else None
        ),
        demo_resource=(
            request.app.state.mcp_resource if settings.mcp_server.demo_enabled else None
        ),
        sign_in_url=(
            management_authentication_entry_url(settings)
            if settings.browser_session.enabled
            else None
        ),
        application_url=(
            str(settings.default_redirect_url)
            if settings.default_redirect_url is not None
            else None
        ),
        show_api_docs=settings.app.environment == "development",
    )
