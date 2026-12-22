"""Server-rendered OAuth2 consent continuation page."""

from typing import Annotated
from urllib.parse import quote

from fastapi import Query, Request, Response, status
from pydantic import HttpUrl
from starlette.responses import HTMLResponse

from app.browser_sessions.dependencies import (
    PublicOptionalBrowserUserContextDep,
)
from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.oauth2.authorization.http import (
    authorization_interaction_entry_url,
    authorization_response,
)
from app.oauth2.authorization.interaction import continue_interaction
from app.oauth2.authorization.result import AuthorizationRedirect
from app.settings.dependencies import OAuth2SettingsDep, SettingsDep
from app.web.rendering import CONTENT_SECURITY_POLICY, no_store_redirect, render_page


def _invalid_interaction(request: Request) -> HTMLResponse:
    """Render one safe error for missing, expired, or foreign interactions."""
    return render_page(
        request,
        "error.html",
        status_code=status.HTTP_400_BAD_REQUEST,
        title="Authorization unavailable",
        message="This authorization request is invalid or has expired.",
        link_url=None,
        link_label=None,
    )


async def consent_page(  # noqa: PLR0913
    *,
    request: Request,
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: PublicOptionalBrowserUserContextDep,
    settings: SettingsDep,
    transaction_id: Annotated[str, Query(min_length=1)],
) -> Response:
    """Continue a browser interaction, consuming it when consent is unnecessary."""
    if user_ctx is None:
        return no_store_redirect(
            authorization_interaction_entry_url(
                settings, transaction_id=transaction_id
            ),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    request.state.navigation_user = user_ctx
    result = await continue_interaction(
        oauth2_settings,
        db_session,
        transaction_id=transaction_id,
        user_ctx=user_ctx,
    )
    if result is None:
        return _invalid_interaction(request)
    if isinstance(result, AuthorizationRedirect):
        return authorization_response(result)
    csrf_token = await lifecycle_service.get_session_csrf(
        session_id=user_ctx.raw_session_id
    )
    response = render_page(
        request,
        "auth/consent.html",
        client_name=result.client_name,
        scopes=result.requested_scope.split(),
        transaction_id=transaction_id,
        csrf_token=csrf_token,
    )
    # Chrome enforces form-action on the client redirect after a consent POST.
    # Use only the origin of the registered URI checked for this transaction.
    callback = HttpUrl(result.redirect_uri)
    host = quote(str(callback.host), safe="[]:")
    origin = f"{callback.scheme}://{host}:{callback.port}"
    response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY.replace(
        "form-action 'self';", f"form-action 'self' {origin};"
    )
    return response
