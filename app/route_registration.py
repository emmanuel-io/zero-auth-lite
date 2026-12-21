"""Explicit declarations for the route registration pilot."""

from fastapi import APIRouter, Depends, status

from app.api.dependencies.cache_control import prevent_authenticated_response_storage
from app.api.error_responses import app_error_responses
from app.api.v1.me import profile
from app.api.v1.me.openapi_responses import (
    PROFILE_AUTH_ERROR_RESPONSES,
    PROFILE_WRITE_ERROR_RESPONSES,
)
from app.db.errors import DatabaseBusyError
from app.http_paths import (
    OAUTH2_INTROSPECTION_PATH,
    OAUTH2_PREFIX,
    OAUTH2_REVOCATION_PATH,
    OAUTH2_TOKEN_PATH,
)
from app.oauth2.protocol_parameters import reject_repeated_protocol_parameters
from app.oauth2.protocol_route import OAuth2ProtocolRoute
from app.oauth2.schemas import OAuth2ErrorResponse
from app.oauth2.tokens import router as token_handlers
from app.openapi_tags import (
    IDENTITY_PROFILE_V1_TAG,
    MANAGEMENT_UI_TAG,
    OAUTH2_TOKEN_PROTOCOL_TAG,
)
from app.web.management.dashboard import management_dashboard
from app.web.management.router import management_page_not_found
from app.web.routes import ManagementPageRoute


def register_oauth2_tokens(router: APIRouter) -> None:
    """Register the existing typed token, revocation and introspection operations."""
    protocol_checks = [Depends(reject_repeated_protocol_parameters)]
    router.add_api_route(
        OAUTH2_PREFIX + OAUTH2_TOKEN_PATH,
        token_handlers.issue_token,
        methods=["POST"],
        tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
        dependencies=protocol_checks,
        route_class_override=OAuth2ProtocolRoute,
        openapi_extra={"security": [{"OAuth2ClientBasic": []}, {}]},
        responses={
            200: {
                "description": (
                    "Access token issued, with refresh and ID tokens when applicable."
                )
            },
            400: {
                "description": "Unsupported grant type or malformed request.",
                "model": OAuth2ErrorResponse,
            },
            401: {
                "description": "Invalid OAuth2 client authentication.",
                "model": OAuth2ErrorResponse,
            },
        },
    )
    router.add_api_route(
        OAUTH2_PREFIX + OAUTH2_REVOCATION_PATH,
        token_handlers.revoke_token,
        methods=["POST"],
        tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
        dependencies=protocol_checks,
        route_class_override=OAuth2ProtocolRoute,
        openapi_extra={"security": [{"OAuth2ClientBasic": []}, {}]},
        responses={
            200: {"description": "Token revoked or already invalid."},
            400: {
                "description": "Missing token or malformed request.",
                "model": OAuth2ErrorResponse,
            },
            401: {
                "description": "Invalid OAuth2 client authentication.",
                "model": OAuth2ErrorResponse,
            },
        },
    )
    router.add_api_route(
        OAUTH2_PREFIX + OAUTH2_INTROSPECTION_PATH,
        token_handlers.introspect_token,
        methods=["POST"],
        tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
        dependencies=protocol_checks,
        route_class_override=OAuth2ProtocolRoute,
        response_model_exclude_none=True,
        responses={
            400: {"description": "Malformed request.", "model": OAuth2ErrorResponse},
            401: {
                "description": "Invalid OAuth2 client authentication.",
                "model": OAuth2ErrorResponse,
            },
        },
    )


def register_management_dashboard(router: APIRouter) -> None:
    """Declare the authenticated dashboard before the management children."""
    router.add_api_route(
        "/management",
        management_dashboard,
        methods=["GET"],
        tags=[MANAGEMENT_UI_TAG],
        route_class_override=ManagementPageRoute,
    )


def register_management_fallback(router: APIRouter) -> None:
    """Declare the management fallback after the management children."""
    router.add_api_route(
        "/management/{unmatched_path:path}",
        management_page_not_found,
        methods=["GET", "POST"],
        include_in_schema=False,
        route_class_override=ManagementPageRoute,
    )


def register_profile(router: APIRouter) -> None:
    """Register versioned profile reads and writes with their inherited policy."""
    no_store = [Depends(prevent_authenticated_response_storage)]
    busy = app_error_responses(
        DatabaseBusyError,
        descriptions={503: "SQLite is temporarily busy; retry the request."},
    )
    router.add_api_route(
        "/api/v1/me",
        profile.get_me,
        methods=["GET"],
        tags=[IDENTITY_PROFILE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Get current identity profile",
        operation_id="getMe",
        responses=busy | PROFILE_AUTH_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/me",
        profile.patch_me,
        methods=["PATCH"],
        tags=[IDENTITY_PROFILE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Partially update current identity profile",
        operation_id="patchMe",
        responses=busy | PROFILE_WRITE_ERROR_RESPONSES,
    )
