"""Server-operator dashboard route."""

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Query, Request, Response

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.settings.root import Settings
from app.web.management.dependencies import OperatorUIDep
from app.web.management.responses import render_management_page


def create_dashboard(settings: Settings) -> Callable[..., Awaitable[Response]]:
    """Bind the operator dashboard to its startup settings."""

    async def dashboard(
        request: Request,
        lifecycle_service: BrowserSessionLifecycleServiceDep,
        user_ctx: OperatorUIDep,
        notice: Annotated[str | None, Query()] = None,
    ) -> Response:
        """Render the management dashboard."""
        return await render_management_page(
            request,
            lifecycle_service,
            user_ctx,
            "management/operator/dashboard.html",
            oauth2_enabled=settings.oauth2.has_enabled_grants,
            notice=notice,
        )

    return dashboard
