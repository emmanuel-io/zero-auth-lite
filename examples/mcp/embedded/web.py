"""Compose the canonical FastAPI app and the stateless MCP transport."""

from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from app.main import create_app
from app.settings.root import Settings
from app.standalone.web import serve
from fastapi import FastAPI
from starlette.routing import Route

from demo.authorization import Settings as MCPSettings
from demo.server import transport
from embedded.profile import PERMISSIONS, READ, profile_server


def create_demo(settings: Settings) -> FastAPI:
    """Keep the canonical middleware, route table and startup sequence."""
    mcp = MCPSettings.from_env()
    origin = urlsplit(settings.oauth2.issuer)
    if (
        not settings.oauth2.authorization_code_enabled
        or mcp.mode != "online"
        or mcp.issuer != settings.oauth2.issuer
        or mcp.resource != f"https://{origin.netloc}/mcp"
        or settings.db_echo
        or settings.app.log_level.upper() == "DEBUG"
    ):
        raise ValueError("Expected online MCP on the issuer origin with safe logging")

    app = create_app(settings)
    sdk = transport(profile_server(app), mcp, PERMISSIONS, read_scope=READ.value)
    # Exact ASGI routes preserve the original paths and avoid a mount redirect.
    for path in ("/mcp", urlsplit(mcp.metadata_url).path):
        app.router.routes.append(Route(path, endpoint=sdk))

    canonical = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        """Start the SDK after bootstrap and stop it before engine disposal."""
        async with canonical(application), sdk.router.lifespan_context(sdk):
            yield

    app.router.lifespan_context = lifespan
    return app


if __name__ == "__main__":
    serve(create_demo)
