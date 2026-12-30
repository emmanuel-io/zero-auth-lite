"""Stateless MCP routes and live protected-resource discovery."""

import json
import logging
import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from mcp.server.transport_security import TransportSecuritySettings
from sqlalchemy import select
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import Message, Receive, Scope, Send

from app.db.models.oauth2_resource import OAuth2ResourceDB
from app.mcp_server.authorization import current, Principal, verify
from app.mcp_server.profile import PERMISSIONS, profile_server, READ
from app.oauth2.resources.uris import canonical_resource_uri
from app.settings.root import Settings


if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession


PATH = "/mcp"
METADATA = "/.well-known/oauth-protected-resource/mcp"
MAX_BODY = 64 * 1024
MAX_AUTHORIZATION_LENGTH = 8192
BEARER = re.compile(r"Bearer +([A-Za-z0-9._~+/-]+=*)", re.IGNORECASE | re.ASCII)


def _required_scope(body: bytes) -> str | None:
    """Provide an HTTP scope challenge before the SDK validates the message."""
    try:
        message = json.loads(body)
        if message["method"] == "tools/call":
            return PERMISSIONS.get(message["params"]["name"])
    except (ValueError, KeyError, TypeError, RecursionError):
        # Malformed JSON-RPC is handled by the SDK.
        return None
    return None


class MCPTransport:
    """Bind the SDK and registry checks to one application configuration."""

    def __init__(self, app: FastAPI, settings: Settings) -> None:
        """Register the optional transport on the canonical origin and lifespan."""
        self.app = app
        self.settings = settings
        issuer = settings.oauth2.issuer
        origin = urlsplit(issuer)
        if (
            origin.scheme != "https"
            or not settings.oauth2.authorization_code_enabled
            or settings.db_echo
            or settings.app.log_level == "DEBUG"
        ):
            msg = "MCP Server requires HTTPS, authorization code and safe logging"
            raise ValueError(msg)
        self.resource = canonical_resource_uri(f"https://{origin.netloc}{PATH}")
        self.host = origin.netloc
        self.metadata_url = f"https://{origin.netloc}{METADATA}"
        self.sdk = profile_server(app).streamable_http_app(
            streamable_http_path=PATH,
            stateless_http=True,
            json_response=True,
            max_request_body_size=MAX_BODY,
            transport_security=TransportSecuritySettings(allowed_hosts=[origin.netloc]),
        )
        logging.getLogger("mcp").setLevel(logging.CRITICAL)

    def challenge(self, required: str, error: str | None = None) -> Response:
        """Advertise the exact metadata URI and the missing permission."""
        header = f'Bearer resource_metadata="{self.metadata_url}", scope="{required}"'
        if error:
            header += f', error="{error}"'
        return Response(
            status_code=403 if error == "insufficient_scope" else 401,
            headers={"WWW-Authenticate": header, "Cache-Control": "no-store"},
        )

    async def registration(self) -> OAuth2ResourceDB | None:
        """Read the current registry without holding a transaction over HTTP."""
        factory: async_sessionmaker[AsyncSession] = self.app.state.core_session_factory
        async with factory() as session:
            return await session.scalar(
                select(OAuth2ResourceDB).where(OAuth2ResourceDB.uri == self.resource)
            )

    async def metadata(self, request: Request) -> Response:
        """Publish the registered subset of the two supported tool scopes."""
        if request.headers.get("host") != self.host:
            return Response(status_code=421)
        registered = await self.registration()
        scopes = registered.scopes if registered and registered.is_active else []
        return JSONResponse(
            {
                "resource": self.resource,
                "authorization_servers": [self.settings.oauth2.issuer],
                "scopes_supported": [s for s in PERMISSIONS.values() if s in scopes],
                "bearer_methods_supported": ["header"],
            },
            headers={"Cache-Control": "no-store"},
        )

    async def authenticate(self, request: Request) -> Response | Principal:
        """Fail closed while allowing the operator to finish configuration."""
        registered = await self.registration()
        if registered is None or not registered.is_active:
            return JSONResponse(
                {"detail": "Register and activate the MCP protected resource."},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        inspector = self.settings.mcp_server
        if (
            inspector.inspector_client_id is None
            or not inspector.inspector_client_secret
        ):
            return JSONResponse(
                {"detail": "Configure the MCP Server introspection client."},
                status_code=503,
                headers={"Cache-Control": "no-store"},
            )
        headers = request.headers.getlist("authorization")
        if not headers:
            return self.challenge(READ.value)
        match = BEARER.fullmatch(headers[0])
        if len(headers) != 1 or not match or len(headers[0]) > MAX_AUTHORIZATION_LENGTH:
            return self.challenge(READ.value, "invalid_token")
        user = await verify(
            match[1], self.settings.oauth2.issuer, self.resource, inspector
        )
        if user is None or (
            inspector.demo_enabled
            and (
                user.organization != self.app.state.demo_organization_id
                or (
                    not inspector.dcr_enabled
                    and user.client_id != inspector.demo_client_id
                )
            )
        ):
            return self.challenge(READ.value, "invalid_token")
        return user

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Authenticate every request and replay bounded POST bodies to the SDK."""
        request = Request(scope, receive)
        user = await self.authenticate(request)
        if isinstance(user, Response):
            await user(scope, receive, send)
            return
        replay: Receive = receive
        if request.method == "POST":
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    await Response(status_code=413)(scope, receive, send)
                    return
                body.extend(chunk)
            required = _required_scope(bytes(body))
            if required and required not in user.scopes:
                await self.challenge(required, "insufficient_scope")(
                    scope, receive, send
                )
                return
            first = True

            async def replay_body() -> Message:
                nonlocal first
                if first:
                    first = False
                    return {"type": "http.request", "body": bytes(body)}
                return await receive()

            replay = replay_body
        marker = current.set(user)
        try:
            await self.sdk(scope, replay, send)
        finally:
            current.reset(marker)


def register_mcp_server(app: FastAPI, settings: Settings) -> None:
    """Expose the exact ASGI paths and share the SDK lifespan with FastAPI."""
    transport = MCPTransport(app, settings)
    app.state.mcp_resource = transport.resource
    app.state.mcp_server = transport.sdk
    app.router.routes.append(Route(PATH, endpoint=transport))
    app.router.routes.append(Route(METADATA, endpoint=transport.metadata))
