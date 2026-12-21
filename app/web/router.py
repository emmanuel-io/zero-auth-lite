"""Settings-driven composition for built-in browser presentation."""

from fastapi import APIRouter

from app.route_registration import (
    register_management_dashboard,
    register_management_fallback,
)
from app.settings.root import Settings
from app.web.auth.router import create_authentication_ui_router
from app.web.composition import (
    authentication_ui_enabled,
    mail_reader_enabled,
    management_ui_enabled,
)
from app.web.mail.router import router as mail_router
from app.web.management.router import create_management_ui_router


def include_web_routes(router: APIRouter, settings: Settings) -> None:
    """Include enabled browser routers in presentation order."""
    if authentication_ui_enabled(settings):
        router.include_router(create_authentication_ui_router(settings))
    if management_ui_enabled(settings):
        register_management_dashboard(router)
        router.include_router(create_management_ui_router(settings))
        register_management_fallback(router)
    if mail_reader_enabled(settings):
        router.include_router(mail_router)
