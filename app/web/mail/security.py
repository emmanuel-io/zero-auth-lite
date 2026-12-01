"""Private mail response headers, including redirects and routing errors."""

from typing import TYPE_CHECKING

from starlette.datastructures import MutableHeaders
from starlette.types import Message

from app.web.rendering import CONTENT_SECURITY_POLICY


if TYPE_CHECKING:
    from starlette.types import ASGIApp, Receive, Scope, Send


class MailReaderSecurityMiddleware:
    """Apply the browser security policy to every response under the mail surface."""

    def __init__(self, app: "ASGIApp") -> None:
        """Wrap the application only when the private reader is enabled."""
        self.app = app

    async def __call__(self, scope: "Scope", receive: "Receive", send: "Send") -> None:
        """Protect full pages, fragments, redirects and errors without caching."""
        if scope["type"] != "http" or not (
            scope["path"] == "/mail" or scope["path"].startswith("/mail/")
        ):
            await self.app(scope, receive, send)
            return

        async def secure_response(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.update(
                    {
                        "Cache-Control": "no-store",
                        "Pragma": "no-cache",
                        "X-Robots-Tag": "noindex, nofollow, noarchive",
                        "X-Content-Type-Options": "nosniff",
                        "Referrer-Policy": "same-origin",
                        "Content-Security-Policy": CONTENT_SECURITY_POLICY,
                    }
                )
            await send(message)

        await self.app(scope, receive, secure_response)
