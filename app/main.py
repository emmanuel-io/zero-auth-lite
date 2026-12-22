"""Canonical FastAPI application for Zero Auth Lite."""

from __future__ import annotations

import logging
from typing import cast, TYPE_CHECKING

from asgi_correlation_id import CorrelationIdMiddleware
from fastapi import FastAPI
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.browser_sessions.response_transport import (
    BrowserSessionResponseTransportMiddleware,
)
from app.core.logs.config import configure_logging as configure_root_logging
from app.core.logs.correlation import (
    generate_correlation_id,
    normalize_correlation_id,
)
from app.core.logs.middleware import RequestLoggingMiddleware
from app.http_composition import add_exception_handlers, effective_cors_headers
from app.lifespan import lifespan
from app.oauth2.error_handler import oauth2_protocol_error_handler
from app.oauth2.errors import OAuth2ProtocolError
from app.openapi import configure_openapi
from app.openapi_static import (
    add_static_openapi_routes,
    OPENAPI_URL,
    REDOC_URL,
    SWAGGER_URL,
)
from app.openapi_tags import create_openapi_tags
from app.password.pwdlib_hasher import PwdlibPasswordHasher
from app.route_registration import register_routes
from app.settings.root import load_settings, Settings
from app.settings.state import set_settings_snapshot
from app.version import get_application_version
from app.web.composition import mail_reader_enabled
from app.web.mail.security import MailReaderSecurityMiddleware


if TYPE_CHECKING:
    from starlette.types import ExceptionHandler


description = """
## ZeroAuthLite

ZeroAuthLite is a self-hosted identity provider in early development.

Authentication without the enterprise complexity.

A lightweight, open-source identity server for managing users, browser sessions,
OAuth2 and OpenID Connect.
"""

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None, *, configure_app_logging: bool = True
) -> FastAPI:
    """Create the canonical server from one immutable settings snapshot.

    Set ``configure_app_logging`` to false when embedding Zero Auth Lite in a
    process whose root logging handlers are owned by the host application.
    """
    if settings is None:
        settings = load_settings()
    if configure_app_logging:
        configure_root_logging(settings.app.log_level)

    artifact_dir = settings.app.openapi_artifact_dir

    app = FastAPI(
        title="ZeroAuthLite",
        summary="Self-hosted identity provider.",
        description=description,
        openapi_url=None if artifact_dir is not None else OPENAPI_URL,
        docs_url=SWAGGER_URL,
        redoc_url=REDOC_URL,
        version=get_application_version(),
        lifespan=lifespan,
        openapi_tags=create_openapi_tags(settings),
    )
    set_settings_snapshot(app, settings)
    app.state.password_hasher = PwdlibPasswordHasher()

    if settings.browser_session.enabled:
        app.add_middleware(
            BrowserSessionResponseTransportMiddleware,
            csrf_settings=settings.browser_session.csrf,
            session_settings=settings.browser_session,
        )

    if settings.cors.allowed_origins:
        allow_headers, expose_headers = effective_cors_headers(settings)
        logger.info("Enabling CORS for origins: %s", settings.cors.allowed_origins)
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors.allowed_origins,
            allow_credentials=settings.cors.allow_credentials,
            allow_methods=settings.cors.allow_methods,
            allow_headers=allow_headers,
            expose_headers=expose_headers,
        )
    if settings.app.trusted_hosts:
        logger.info("Enabling trusted host checks: %s", settings.app.trusted_hosts)
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=settings.app.trusted_hosts,
        )
    logger.info("Adding request logging middleware")
    app.add_middleware(RequestLoggingMiddleware)
    logger.info("Adding correlation ID middleware")
    app.add_middleware(
        CorrelationIdMiddleware,
        generator=generate_correlation_id,
        transformer=normalize_correlation_id,
    )

    add_exception_handlers(app)

    if settings.oauth2.protocol_enabled:
        app.add_exception_handler(
            OAuth2ProtocolError,
            cast("ExceptionHandler", oauth2_protocol_error_handler),
        )

    if mail_reader_enabled(settings):
        app.add_middleware(MailReaderSecurityMiddleware)

    if artifact_dir is not None:
        add_static_openapi_routes(app, settings, artifact_dir)
    register_routes(app.router, settings)
    configure_openapi(app)

    return app
