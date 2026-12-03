"""Mail page boundary that keeps captured content out of unexpected-error logs."""

from collections.abc import Callable, Coroutine
from logging import getLogger
from typing import Any

from fastapi import Request, Response, status
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from app.core.errors.base import AppError
from app.web.mail.responses import render_mail_page
from app.web.management.responses import is_htmx
from app.web.routes import BrowserPageRoute


logger = getLogger(__name__)


class MailPageRoute(BrowserPageRoute):
    """Render full/fragment browser errors with content-safe logging."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """Keep unexpected exceptions from logging rendered bodies or bearer URLs."""
        handler = super().get_route_handler()

        async def mail_page(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError as exc:
                return render_mail_page(
                    request,
                    "mail/error.html",
                    status_code=422,
                    title="Check the submitted values",
                    message=" ".join(
                        str(error.get("msg", "Invalid value")) for error in exc.errors()
                    ),
                    fragment=is_htmx(request),
                )
            except (AppError, HTTPException) as exc:
                status_code = (
                    exc.status if isinstance(exc, AppError) else exc.status_code
                )
                message = exc.message if isinstance(exc, AppError) else exc.detail
                response = render_mail_page(
                    request,
                    "mail/error.html",
                    status_code=status_code,
                    title="Request unavailable",
                    message="Internal server error."
                    if status_code >= status.HTTP_500_INTERNAL_SERVER_ERROR
                    else message,
                    fragment=is_htmx(request),
                )
                response.headers.update(exc.headers or {})
                return response
            except Exception as exc:  # noqa: BLE001
                # Exception text/tracebacks may contain captured bodies or tokens.
                logger.error(  # noqa: TRY400
                    "mail_reader_error exception_type=%s", type(exc).__name__
                )
                return render_mail_page(
                    request,
                    "mail/error.html",
                    status_code=500,
                    title="Request unavailable",
                    message="Internal server error.",
                    fragment=is_htmx(request),
                )

        return mail_page
