"""Streamable HTTP with request-local OAuth authority and disposable records."""

import json
import logging
import re
from contextvars import ContextVar
from urllib.parse import urlsplit

from mcp.server import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from demo.authorization import SCOPES, Principal, Settings, verify

current = ContextVar[Principal]("current")
PERMISSIONS = {"read_data": SCOPES[0], "write_data": SCOPES[1]}
MAX_BODY = 64 * 1024


def challenge(settings: Settings, required: str, error: str | None = None):
    """Request the minimum permission for the operation."""
    header = f'Bearer resource_metadata="{settings.metadata_url}", scope="{required}"'
    if error:
        header += f', error="{error}"'
    return Response(
        status_code=403 if error == "insufficient_scope" else 401,
        headers={"WWW-Authenticate": header, "Cache-Control": "no-store"},
    )


def required_scope(body: bytes, permissions: dict[str, str]) -> str | None:
    """Identify a tool before dispatch so scope failures can use HTTP 403."""
    try:
        message = json.loads(body)
        if message["method"] == "tools/call":
            return permissions.get(message["params"]["name"])
    except (ValueError, KeyError, TypeError, RecursionError):
        pass  # The SDK owns JSON-RPC validation and malformed request errors.
    return None


class Bearer:
    """Authenticate each transport request, including discovery of tools."""

    def __init__(
        self,
        app: ASGIApp,
        settings: Settings,
        permissions: dict[str, str],
        read_scope: str,
    ):
        self.app = app
        self.settings = settings
        self.path = urlsplit(settings.resource).path
        self.permissions = permissions
        self.read_scope = read_scope

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http" or scope["path"] != self.path:
            return await self.app(scope, receive, send)
        request = Request(scope, receive)
        headers = request.headers.getlist("authorization")
        if not headers:
            return await challenge(self.settings, required=self.read_scope)(
                scope, receive, send
            )
        match = re.fullmatch(
            r"Bearer +([A-Za-z0-9._~+/-]+=*)", headers[0], re.IGNORECASE | re.ASCII
        )
        if len(headers) != 1 or not match or len(headers[0]) > 8192:
            return await challenge(self.settings, self.read_scope, "invalid_token")(
                scope, receive, send
            )
        user = await verify(match[1], self.settings)
        if user is None:
            return await challenge(self.settings, self.read_scope, "invalid_token")(
                scope, receive, send
            )
        if request.method == "POST":
            # Bound and replay the body so the SDK still validates the original
            # message. Older clients do not send Mcp-Name or Mcp-Method headers.
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > MAX_BODY:
                    return await Response(status_code=413)(scope, receive, send)
                body.extend(chunk)
            required = required_scope(bytes(body), self.permissions)
            if required and required not in user.scopes:
                return await challenge(self.settings, required, "insufficient_scope")(
                    scope, receive, send
                )
            first = True

            async def replay():
                nonlocal first
                if first:
                    first = False
                    return {"type": "http.request", "body": bytes(body)}
                return await receive()
        else:
            replay = receive
        marker = current.set(user)
        try:
            await self.app(scope, replay, send)
        finally:
            current.reset(marker)


def owner(tool: str) -> tuple[str, str]:
    """Enforce authorization again at the actual data access boundary."""
    user = current.get()
    if PERMISSIONS[tool] not in user.scopes:
        raise PermissionError("Insufficient scope")
    return user.organization, user.subject


def security(*scopes: str) -> dict:
    return {"securitySchemes": [{"type": "oauth2", "scopes": list(scopes)}]}


def create_app(settings: Settings | None = None):
    """Build a stateless SDK transport with a single in-memory store."""
    settings = settings or Settings.from_env()
    server = MCPServer(
        "Zero Auth Lite example",
        version="0.1.0",
        log_level="WARNING",
        subscriptions=False,
    )
    records: dict[tuple[str, str], int] = {}
    read_only = ToolAnnotations(readOnlyHint=True, openWorldHint=False)

    @server.tool(annotations=read_only, meta=security())
    async def whoami() -> dict[str, str]:
        """Return the caller's public user and organization identifiers."""
        user = current.get()
        return {"sub": user.subject, "organization": user.organization}

    @server.tool(annotations=read_only, meta=security("data:read"))
    async def read_data() -> dict[str, int | None]:
        """Read the caller's saved integer."""
        return {"value": records.get(owner("read_data"))}

    @server.tool(
        annotations=ToolAnnotations(
            readOnlyHint=False, destructiveHint=True, openWorldHint=False
        ),
        meta=security("data:write"),
    )
    async def write_data(value: int) -> dict[str, bool]:
        """Replace the caller's saved integer."""
        records[owner("write_data")] = value
        return {"saved": True}

    return transport(server, settings, PERMISSIONS, read_scope=SCOPES[0])


def transport(
    server: MCPServer,
    settings: Settings,
    permissions: dict[str, str],
    *,
    read_scope: str,
):
    """Share the stateless SDK transport and protected resource discovery."""

    async def metadata(request: Request):
        if request.headers.get("host") != urlsplit(settings.resource).netloc:
            return Response(status_code=421)
        return JSONResponse(
            {
                "resource": settings.resource,
                "authorization_servers": [settings.issuer],
                "scopes_supported": list(permissions.values()),
                "bearer_methods_supported": ["header"],
            }
        )

    target = urlsplit(settings.resource)
    app = server.streamable_http_app(
        streamable_http_path=target.path,
        stateless_http=True,
        json_response=True,
        max_request_body_size=MAX_BODY,
        transport_security=TransportSecuritySettings(allowed_hosts=[target.netloc]),
    )
    app.router.routes.append(Route(urlsplit(settings.metadata_url).path, metadata))
    app.router.redirect_slashes = False
    app.add_middleware(
        Bearer, settings=settings, permissions=permissions, read_scope=read_scope
    )
    # Never enable SDK request tracing or HTTP body logging for this example.
    logging.getLogger("mcp").setLevel(logging.CRITICAL)
    return app
