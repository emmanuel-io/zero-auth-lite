"""Composition for organization-administrator browser routes."""

from fastapi import APIRouter

from app.openapi_tags import ORGANIZATION_ADMINISTRATION_UI_TAG
from app.settings.root import Settings
from app.web.management.organization.metadata import create_metadata_router
from app.web.management.organization.oauth2_sessions import (
    router as oauth2_sessions_router,
)
from app.web.management.organization.security_sessions import (
    router as security_sessions_router,
)
from app.web.management.organization.user_sessions import (
    router as user_sessions_router,
)
from app.web.management.organization.users import router as users_router


def include_organization_ui_routes(router: APIRouter, settings: Settings) -> None:
    """Include organization routes in the enclosing management router."""
    feature_routers = [
        create_metadata_router(settings),
        users_router,
        user_sessions_router,
        security_sessions_router,
    ]
    if settings.oauth2.has_enabled_grants:
        feature_routers.append(oauth2_sessions_router)
    for feature_router in feature_routers:
        router.include_router(
            feature_router,
            prefix="/organization",
            tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        )
