"""Built-in browser interaction for the OAuth2 device grant."""

from typing import Annotated
from urllib.parse import urlencode, urlsplit, urlunsplit

from fastapi import Form, Query, Request, Response, status
from starlette.responses import HTMLResponse

from app.browser_sessions.dependencies import (
    CurrentBrowserFormUserContextDep,
    PublicOptionalBrowserUserContextDep,
)
from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.oauth2.devices.authorization import (
    decide_device_authorization,
    read_device_interaction,
)
from app.oauth2.devices.forms import DeviceVerificationForm
from app.oauth2.specs import OAuth2Specs
from app.settings.dependencies import OAuth2SettingsDep, SettingsDep
from app.web.rendering import no_store_redirect, render_page


async def device_verify_page(  # noqa: PLR0913
    *,
    request: Request,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: PublicOptionalBrowserUserContextDep,
    settings: SettingsDep,
    user_code: Annotated[
        str | None, Query(max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ] = None,
) -> Response:
    """Authenticate the user when needed, then render device verification."""
    if user_ctx is None:
        query = urlencode({"user_code": user_code}) if user_code is not None else ""
        login_url = urlsplit(settings.ui.urls.authorization_interaction)
        return no_store_redirect(
            urlunsplit(
                (
                    login_url.scheme,
                    login_url.netloc,
                    login_url.path,
                    query,
                    "",
                )
            ),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    csrf_token = await lifecycle_service.get_session_csrf(
        session_id=user_ctx.raw_session_id
    )
    request.state.navigation_user = user_ctx
    interaction = (
        await read_device_interaction(
            oauth2_settings, db_session, user_ctx=user_ctx, user_code=user_code
        )
        if user_code
        else None
    )
    return render_page(
        request,
        "auth/device.html",
        user_code=user_code or "",
        csrf_token=csrf_token,
        client_name=interaction.client_name if interaction else None,
        scopes=interaction.scopes if interaction else (),
        error=(
            "This code is invalid, expired, or already completed. "
            "Check the code or request a new one on your device."
        )
        if user_code and interaction is None
        else None,
    )


async def device_verify_submit(  # noqa: PLR0913, PLR0917
    request: Request,
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserFormUserContextDep,
    settings: SettingsDep,
    form: Annotated[DeviceVerificationForm, Form()],
) -> HTMLResponse:
    """Apply an authenticated device authorization decision."""
    ok = await decide_device_authorization(
        oauth2_settings,
        db_session,
        user_ctx=user_ctx,
        user_code=form.user_code,
        approve=form.decision == "approve",
    )
    request.state.navigation_user = user_ctx
    if not ok:
        return render_page(
            request,
            "error.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            title="Invalid or expired code",
            message="This device request is invalid, expired, or already completed.",
            link_url=settings.ui.urls.device_interaction,
            link_label="Try another code",
        )
    approved = form.decision == "approve"
    return render_page(
        request,
        "auth/result.html",
        title="Approved" if approved else "Denied",
        message=(
            "You can return to your device."
            if approved
            else "The device was not granted access."
        ),
        link_url=None,
        link_label=None,
    )
