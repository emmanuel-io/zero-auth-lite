"""Mail page boundary that keeps captured content out of unexpected-error logs."""

from collections.abc import Callable, Coroutine
from logging import getLogger
from typing import Any

from fastapi import HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError

from app.core.errors.base import AppError
from app.web.management.responses import is_htmx, management_shell_navigation
from app.web.rendering import render_page
from app.web.routes import ManagementPageRoute


logger = getLogger(__name__)


class MailPageRoute(ManagementPageRoute):
    """Reuse browser errors and authentication navigation with content-safe logging."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """Keep unexpected exceptions from logging rendered bodies or bearer URLs."""
        handler = super().get_route_handler()

        async def mail_page(request: Request) -> Response:
            try:
                return await handler(request)
            except (AppError, HTTPException, RequestValidationError):
                raise
            except Exception as exc:  # noqa: BLE001
                # Exception text/tracebacks may contain captured bodies or tokens.
                logger.error(  # noqa: TRY400
                    "mail_reader_error exception_type=%s", type(exc).__name__
                )
                return render_page(
                    request,
                    "management/error.html",
                    status_code=500,
                    title="Request unavailable",
                    message="Internal server error.",
                    fragment=is_htmx(request),
                    **management_shell_navigation(request),
                )

        return mail_page
