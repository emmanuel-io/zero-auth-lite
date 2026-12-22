"""Versioned API routes for browser-session transport."""

import secrets
from logging import getLogger
from typing import Annotated

from fastapi import Body, Header, Request, Response, status

from app.api.v1.browser_sessions.schemas import LoginRequest, LogoutRequest
from app.browser_sessions.authentication import authenticate_browser_login
from app.browser_sessions.cookies import get_session_cookie
from app.browser_sessions.csrf import (
    expose_csrf_header,
    require_logout_csrf_if_session_is_valid,
    validate_double_submit_csrf,
)
from app.browser_sessions.dependencies import (
    get_resolved_browser_session,
    PublicOptionalBrowserUserContextDep,
)
from app.browser_sessions.enums import (
    BrowserSessionRevocationReason,
    CSRFTokenExposure,
    LogoutScope,
)
from app.browser_sessions.errors import (
    BrowserSessionInvalidError,
)
from app.browser_sessions.response_transport import (
    request_pre_session_csrf_cookie,
    request_session_cookie_clear_always,
    request_session_cookie_clear_on_success,
)
from app.browser_sessions.service_dependencies import (
    BrowserSessionLifecycleServiceDep,
    BrowserSessionRevocationServiceDep,
)
from app.browser_sessions.specs import BrowserSessionSpecs
from app.browser_sessions.transport import apply_login_transport
from app.core.request_ip import get_source_ip
from app.db.dependencies import DbSessionDep, DbSessionFactoryDep
from app.password.dependencies import PasswordHasherDep
from app.settings.dependencies import BrowserSessionSettingsDep, CSRFSettingsDep


logger = getLogger(__name__)


async def login(  # noqa: PLR0913
    *,
    response: Response,
    request: Request,
    payload: LoginRequest,
    db_session: DbSessionDep,
    session_settings: BrowserSessionSettingsDep,
    password_hasher: PasswordHasherDep,
    session_factory: DbSessionFactoryDep,
    csrf_settings: CSRFSettingsDep,
    _origin: Annotated[
        str | None,
        Header(
            alias="Origin",
            description=(
                "Browser request origin. Origin or Referer is required when "
                "CSRF origin checking is enabled."
            ),
        ),
    ] = None,
    _referer: Annotated[
        str | None,
        Header(
            alias="Referer",
            description=(
                "Browser referrer used when Origin is absent and CSRF origin "
                "checking is enabled."
            ),
        ),
    ] = None,
) -> Response:
    """Authenticate a user and update browser-session transport state."""
    validate_double_submit_csrf(request=request, csrf_settings=csrf_settings)
    data = await authenticate_browser_login(
        db_session,
        session_settings,
        password_hasher,
        session_factory,
        email=payload.email,
        password=payload.password,
        source_ip=get_source_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    apply_login_transport(
        response,
        data,
        csrf_settings=csrf_settings,
        session_settings=session_settings,
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def logout(  # noqa: PLR0913
    *,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    revocation_service: BrowserSessionRevocationServiceDep,
    request: Request,
    response: Response,
    csrf_settings: CSRFSettingsDep,
    session_settings: BrowserSessionSettingsDep,
    payload: Annotated[LogoutRequest, Body(default_factory=LogoutRequest)],
) -> Response:
    """Revoke the current, other, or all browser sessions for the user."""
    scope = payload.scope
    session_id = get_session_cookie(request, session_settings)
    if session_id is None:
        if scope != LogoutScope.CURRENT:
            raise BrowserSessionInvalidError
        request_session_cookie_clear_always(request)
        response.status_code = status.HTTP_204_NO_CONTENT
        return response

    session_is_valid = await require_logout_csrf_if_session_is_valid(
        request=request,
        lifecycle_service=lifecycle_service,
        csrf_settings=csrf_settings,
        session_id=session_id,
    )
    session = (
        await lifecycle_service.get_session_csrf_state(session_id=session_id)
        if session_is_valid
        else None
    )

    if scope == LogoutScope.CURRENT:
        revoked_count = int(await revocation_service.logout(session_id=session_id))
    else:
        if session is None:
            raise BrowserSessionInvalidError
        revoked_count = await revocation_service.revoke_user_sessions(
            user_id=session.user_id,
            excluded_session_id=(session_id if scope == LogoutScope.OTHERS else None),
            reason=(
                BrowserSessionRevocationReason.LOGOUT_OTHERS
                if scope == LogoutScope.OTHERS
                else BrowserSessionRevocationReason.LOGOUT_ALL
            ),
        )
    if session is not None:
        user = await lifecycle_service.get_user_by_id(user_id=session.user_id)
        logger.info(
            (
                "event=browser_session_revocation outcome=attempted subject_id=%s "
                "reason=%s revoked_sessions=%s"
            ),
            str(user.public_id) if user is not None else "unknown",
            scope.value,
            revoked_count,
        )

    if scope != LogoutScope.OTHERS:
        if session_is_valid:
            request_session_cookie_clear_on_success(request)
        else:
            request_session_cookie_clear_always(request)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def get_csrf_token(
    request: Request,
    user_ctx: PublicOptionalBrowserUserContextDep,
    csrf_settings: CSRFSettingsDep,
) -> Response:
    """Issue pre-session CSRF state or expose live session CSRF state."""
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.headers["Cache-Control"] = "no-store"
    if user_ctx is not None:
        session_data = get_resolved_browser_session(request)
        if session_data is None:
            msg = "Resolved browser context requires matching session state."
            raise RuntimeError(msg)
        if csrf_settings.expose_token == CSRFTokenExposure.HEADER:
            expose_csrf_header(response, session_data.csrf, csrf_settings)
        return response

    csrf_token = secrets.token_urlsafe(BrowserSessionSpecs.TOKEN_BYTES)
    request_pre_session_csrf_cookie(request, csrf_token=csrf_token)
    if csrf_settings.expose_token == CSRFTokenExposure.HEADER:
        expose_csrf_header(response, csrf_token, csrf_settings)
    return response
