"""Settings-driven composition for the canonical OAuth2/OIDC route surface."""

from fastapi import APIRouter

from app.http_paths import OAUTH2_PREFIX
from app.oauth2.authorization.router import router as oauth2_authorize_router
from app.oauth2.devices.router import router as oauth2_device_router
from app.oauth2.metadata import create_oauth_metadata_router
from app.oauth2.oidc.router import (
    create_oidc_discovery_router,
    router as oidc_router,
)
from app.oauth2.signing.router import router as oauth2_jwks_router
from app.route_registration import register_oauth2_tokens
from app.settings.root import Settings


def create_oauth2_router(settings: Settings) -> APIRouter:
    """Create the canonical OAuth2 and OIDC route surface for enabled features."""
    router = APIRouter()
    include_oauth2_routes(router, settings)
    return router


def include_oauth2_routes(router: APIRouter, settings: Settings) -> None:
    """Register enabled protocol routes in their public order."""
    if not settings.oauth2.protocol_enabled:
        return

    router.include_router(create_oauth_metadata_router(settings.oauth2))
    if settings.oauth2.oidc_enabled:
        router.include_router(create_oidc_discovery_router(settings))
    if settings.oauth2.authorization_code_enabled:
        router.include_router(oauth2_authorize_router, prefix=OAUTH2_PREFIX)
    if settings.oauth2.has_enabled_grants:
        register_oauth2_tokens(router)
    if settings.oauth2.device_code_enabled:
        router.include_router(oauth2_device_router, prefix=OAUTH2_PREFIX)
    if settings.oauth2.jwks_enabled:
        router.include_router(oauth2_jwks_router, prefix=OAUTH2_PREFIX)
    if settings.oauth2.oidc_enabled:
        router.include_router(oidc_router, prefix=OAUTH2_PREFIX)
