"""Settings-driven composition for management browser routes."""

from fastapi import APIRouter, HTTPException, status

from app.settings.root import Settings
from app.web.management.account import router as account_router
from app.web.management.operator import include_operator_ui_routes
from app.web.management.organization import include_organization_ui_routes


async def management_page_not_found(unmatched_path: str) -> None:
    """Raise an HTML-classified 404 for an unmatched management URL."""
    del unmatched_path
    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")


def create_management_ui_router(settings: Settings) -> APIRouter:
    """Compose account pages and independently toggled administration pages."""
    router = APIRouter(prefix="/management")
    router.include_router(account_router, prefix="/account")
    if settings.ui.organization_admin_enabled:
        include_organization_ui_routes(router, settings)
    if settings.ui.operator_enabled:
        include_operator_ui_routes(router, settings)
    return router
