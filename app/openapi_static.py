"""Serve deployment-generated documentation using the canonical URLs."""

import json
from functools import cache
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING

from fastapi import FastAPI, Request, Response
from fastapi.openapi.docs import (
    get_redoc_html,
    get_swagger_ui_html,
    get_swagger_ui_oauth2_redirect_html,
)
from fastapi.responses import PlainTextResponse
from starlette.concurrency import run_in_threadpool
from starlette.routing import Route
from starlette.status import HTTP_503_SERVICE_UNAVAILABLE

from app.oauth2.grants.types import OAuth2GrantType


if TYPE_CHECKING:
    from app.settings.root import Settings

OPENAPI_URL = "/api/docs/openapi.json"
SWAGGER_URL = "/api/docs"
REDOC_URL = "/api/redocs"
SWAGGER_REDIRECT_URL = "/docs/oauth2-redirect"


def artifact_path(app: FastAPI, settings: "Settings", directory: Path) -> Path:
    """Select the artifact for the mounted surface and its schema settings."""
    browser = settings.browser_session
    routes = [
        (route.path, sorted(route.methods or ()), route.name)
        for route in app.routes
        if isinstance(route, Route) and route.include_in_schema
    ]
    schema_inputs = (
        app.version,
        settings.app.openapi_root_path.rstrip("/"),
        routes,
        [grant for grant in OAuth2GrantType if settings.oauth2.is_grant_enabled(grant)],
        settings.oauth2.protocol_enabled,
        browser.enabled,
        browser.cookie_name,
        browser.csrf.pattern,
        browser.csrf.header_name,
        browser.csrf.cookie_name,
    )
    fingerprint = sha256(json.dumps(schema_inputs).encode()).hexdigest()
    return directory / f"openapi-{fingerprint}.json"


def add_static_openapi_routes(
    app: FastAPI, settings: "Settings", directory: Path
) -> None:
    """Register schema and UI endpoints before ordinary application routes."""
    root_path = settings.app.openapi_root_path.rstrip("/")

    @cache
    def document_path() -> Path:
        """Resolve the path after application routes have been registered."""
        return artifact_path(app, settings, directory)

    async def openapi(request: Request) -> Response:
        """Return the matching document without constructing a schema object."""
        if request.scope.get("root_path", "").rstrip("/") != root_path:
            return PlainTextResponse(
                "OpenAPI artifact does not match this root path.",
                status_code=HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            content = await run_in_threadpool(document_path().read_bytes)
        except OSError:
            return PlainTextResponse(
                "OpenAPI artifact is unavailable.",
                status_code=HTTP_503_SERVICE_UNAVAILABLE,
            )
        return Response(content, media_type="application/json")

    async def swagger_ui_html(request: Request) -> Response:
        """Render Swagger UI with proxy-aware schema and redirect URLs."""
        prefix = request.scope.get("root_path", "").rstrip("/")
        return get_swagger_ui_html(
            openapi_url=prefix + OPENAPI_URL,
            title=f"{app.title} - Swagger UI",
            oauth2_redirect_url=prefix + SWAGGER_REDIRECT_URL,
            init_oauth=app.swagger_ui_init_oauth,
            swagger_ui_parameters=app.swagger_ui_parameters,
        )

    async def swagger_ui_redirect(_request: Request) -> Response:
        """Return the Swagger UI OAuth2 callback page."""
        return get_swagger_ui_oauth2_redirect_html()

    async def redoc_html(request: Request) -> Response:
        """Render ReDoc with its proxy-aware schema URL."""
        prefix = request.scope.get("root_path", "").rstrip("/")
        return get_redoc_html(
            openapi_url=prefix + OPENAPI_URL, title=f"{app.title} - ReDoc"
        )

    app.add_route(OPENAPI_URL, openapi, include_in_schema=False)
    app.add_route(SWAGGER_URL, swagger_ui_html, include_in_schema=False)
    app.add_route(SWAGGER_REDIRECT_URL, swagger_ui_redirect, include_in_schema=False)
    app.add_route(REDOC_URL, redoc_html, include_in_schema=False)
