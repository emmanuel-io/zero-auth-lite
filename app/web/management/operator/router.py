"""Composition for server-operator browser routes."""

from fastapi import APIRouter

from app.openapi_tags import OPERATOR_UI_TAG
from app.settings.root import Settings
from app.web.management.operator.dashboard import create_dashboard_router
from app.web.management.operator.oauth2_clients import router as oauth2_clients_router
from app.web.management.operator.organization_sessions import (
    router as organization_sessions_router,
)
from app.web.management.operator.organizations import router as organizations_router
from app.web.management.operator.sessions import router as sessions_router
from app.web.management.operator.user_sessions import router as user_sessions_router
from app.web.management.operator.users import router as users_router


def include_operator_ui_routes(router: APIRouter, settings: Settings) -> None:
    """Include operator routes in the enclosing management router."""
    feature_routers = [
        create_dashboard_router(settings),
        organizations_router,
        organization_sessions_router,
        users_router,
        user_sessions_router,
        sessions_router,
    ]
    if settings.oauth2.has_enabled_grants:
        feature_routers.append(oauth2_clients_router)
    for feature_router in feature_routers:
        router.include_router(
            feature_router, prefix="/operator", tags=[OPERATOR_UI_TAG]
        )
