"""Canonical HTTP declarations in matching order.

Handlers and their typed dependencies live in the features that own them.
The registration target is the application router or a single included router.
"""

import logging
from typing import Any

from fastapi import APIRouter, Depends, Security, status
from starlette.staticfiles import StaticFiles

from app.api.dependencies.cache_control import prevent_authenticated_response_storage
from app.api.error_responses import app_error_responses
from app.api.v1.auth import (
    email_change,
    email_verification,
    invitations,
    password_recovery,
    registration,
)
from app.api.v1.auth.openapi_responses import (
    REGISTRATION_ERROR_RESPONSES,
    WORKFLOW_TOKEN_CONFIRMATION_ERROR_RESPONSES,
)
from app.api.v1.browser_sessions import router as browser_session_api
from app.api.v1.me import (
    oauth2_sessions as profile_oauth2_sessions,
    profile,
    sessions as profile_browser_sessions,
)
from app.api.v1.me.errors import (
    BrowserSessionNotFoundError,
    CurrentSessionRequiresLogoutError,
    OAuth2SessionNotFoundError,
)
from app.api.v1.me.openapi_responses import (
    ACCOUNT_DELETE_ERROR_RESPONSES,
    BROWSER_SESSION_AUTH_ERROR_RESPONSES,
    BROWSER_SESSION_WRITE_AUTH_ERROR_RESPONSES,
    PASSWORD_CHANGE_ERROR_RESPONSES,
    PROFILE_AUTH_ERROR_RESPONSES,
    PROFILE_WRITE_ERROR_RESPONSES,
)
from app.api.v1.oauth2_interactions import router as oauth2_interactions
from app.api.v1.organization import metadata as organization_metadata_api
from app.api.v1.organization.oauth2_sessions import router as organization_oauth2_api
from app.api.v1.organization.users import router as organization_users_api
from app.api.v1.organization.users.openapi_responses import (
    ORGANIZATION_USER_CREATE_CONFLICT_RESPONSES,
    ORGANIZATION_USER_DELETE_CONFLICT_RESPONSES,
    ORGANIZATION_USER_INVITATION_CONFLICT_RESPONSES,
    ORGANIZATION_USER_LIST_RESPONSES,
    ORGANIZATION_USER_NOT_FOUND_RESPONSE,
    ORGANIZATION_USER_READ_AUTH_RESPONSES,
    ORGANIZATION_USER_UPDATE_CONFLICT_RESPONSES,
    ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
)
from app.api.v1.server import browser_sessions as server_browser_sessions
from app.api.v1.server.oauth2_clients import (
    credentials as client_credentials_api,
    machine_organizations as client_machine_organizations_api,
    registry as client_registry_api,
    resources as resource_api,
    user_organizations as client_user_organizations_api,
)
from app.api.v1.server.oauth2_clients.openapi_responses import (
    AUTH_ERROR_RESPONSES as CLIENT_AUTH_ERROR_RESPONSES,
    CLIENT_CONFLICT_RESPONSE,
    CLIENT_NOT_FOUND_RESPONSE,
    CREATE_CLIENT_RESPONSES,
    INVALID_CLIENT_RESPONSE,
    INVALID_RESOURCE_RESPONSE,
    RESOURCE_CONFLICT_RESPONSE,
    RESOURCE_NOT_FOUND_RESPONSE,
    ROTATE_SECRET_RESPONSES,
    WRITE_AUTH_ERROR_RESPONSES as CLIENT_WRITE_AUTH_ERROR_RESPONSES,
)
from app.api.v1.server.organizations import (
    router as server_organizations,
    security_sessions as server_organization_sessions,
)
from app.api.v1.server.users import router as server_users
from app.api.v1.server.users.openapi_responses import (
    AUTH_ERROR_RESPONSES as SERVER_USER_AUTH_ERROR_RESPONSES,
    USER_CREATE_CONFLICT_RESPONSES,
    USER_DELETE_CONFLICT_RESPONSES,
    USER_INVITATION_CONFLICT_RESPONSES,
    USER_LIST_ERROR_RESPONSES,
    USER_NOT_FOUND_RESPONSE,
    USER_UPDATE_CONFLICT_RESPONSES,
    WRITE_AUTH_ERROR_RESPONSES as SERVER_USER_WRITE_AUTH_ERROR_RESPONSES,
)
from app.browser_sessions.errors import (
    BrowserSessionInvalidError,
    CSRF_ERRORS,
    InvalidLoginCredentialsError,
)
from app.core.errors.common import (
    ForbiddenOperationError,
    ObjectNotFoundError,
    UnauthorizedError,
)
from app.db.errors import CheckViolationError, DatabaseBusyError
from app.health import router as health
from app.http_paths import (
    API_V1_BROWSER_SESSION_CSRF_PATH,
    API_V1_BROWSER_SESSION_LOGIN_PATH,
    API_V1_BROWSER_SESSION_LOGOUT_PATH,
    OAUTH2_AUTHORIZE_DECISION_ENDPOINT,
    OAUTH2_AUTHORIZE_ENDPOINT,
    OAUTH2_DEVICE_AUTHORIZATION_ENDPOINT,
    OAUTH2_INTROSPECTION_ENDPOINT,
    OAUTH2_REVOCATION_ENDPOINT,
    OAUTH2_TOKEN_ENDPOINT,
    OAUTH2_USERINFO_ENDPOINT,
)
from app.mcp_server.registration import register_mcp_client, RegistrationResponse
from app.oauth2 import metadata as oauth_metadata
from app.oauth2.authorization import router as authorization
from app.oauth2.devices import router as device_authorization
from app.oauth2.oidc import router as oidc
from app.oauth2.oidc.schemas import OpenIDProviderMetadata
from app.oauth2.protocol_parameters import reject_repeated_protocol_parameters
from app.oauth2.protocol_route import OAuth2ProtocolRoute
from app.oauth2.schemas import OAuth2AuthorizationServerMetadata, OAuth2ErrorResponse
from app.oauth2.signing import router as jwks
from app.oauth2.tokens import router as tokens
from app.oauth2.urls import (
    authorization_server_metadata_path,
    openid_configuration_path,
)
from app.openapi_tags import (
    ACCOUNT_UI_TAG,
    AUTHENTICATION_V1_TAG,
    BUILTIN_AUTH_UI_TAG,
    HEALTH_TAG,
    IDENTITY_PROFILE_V1_TAG,
    MANAGEMENT_UI_TAG,
    OAUTH2_AUTHORIZATION_CODE_FLOW_TAG,
    OAUTH2_DEVICE_FLOW_TAG,
    OAUTH2_DISCOVERY_TAG,
    OAUTH2_INTERACTION_V1_TAG,
    OAUTH2_JWKS_TAG,
    OAUTH2_TOKEN_PROTOCOL_TAG,
    OIDC_TAG,
    OPERATOR_UI_TAG,
    ORGANIZATION_ADMINISTRATION_UI_TAG,
    ORGANIZATION_ADMINISTRATION_V1_TAG,
    SERVER_CONTROL_PLANE_V1_TAG,
    SESSION_TAG,
)
from app.security.openapi import cookie_sid
from app.security.organization_security_session_authorization import (
    MachineClientOrganizationAccessDeniedError,
)
from app.settings.root import Settings
from app.web import landing
from app.web.auth import (
    consent,
    device as device_pages,
    email as email_pages,
    login as login_pages,
    workflows as workflow_pages,
)
from app.web.composition import (
    authentication_ui_enabled,
    builtin_identity_workflows_enabled,
    builtin_landing_enabled,
    builtin_login_enabled,
    builtin_management_authentication_enabled,
    mail_reader_enabled,
    management_ui_enabled,
)
from app.web.mail import router as mail_pages
from app.web.mail.route import MailPageRoute
from app.web.management import (
    account,
    dashboard as management_home,
    router as management_fallback,
)
from app.web.management.operator import (
    dashboard as operator_dashboard,
    organization_sessions as operator_organization_sessions,
    organizations as operator_organizations,
    sessions as operator_sessions,
    user_sessions as operator_user_sessions,
    users as operator_users,
)
from app.web.management.operator.oauth2_clients import (
    access as client_access_pages,
    credentials as client_credentials_pages,
    deletion as client_deletion_pages,
    registry as client_registry_pages,
    resources as resource_pages,
)
from app.web.management.organization import (
    metadata as organization_metadata_pages,
    oauth2_sessions as organization_oauth2_pages,
    security_sessions as organization_security_sessions,
    user_sessions as organization_user_sessions,
    users as organization_users_pages,
)
from app.web.navigation import prepare_browser_navigation
from app.web.rendering import STATIC_DIR
from app.web.routes import BrowserPageRoute, ManagementPageRoute


logger = logging.getLogger(__name__)


type ErrorResponses = dict[int | str, dict[str, Any]]


def register_routes(router: APIRouter, settings: Settings) -> None:
    """Register the canonical HTTP surface in matching order."""
    if settings.oauth2.protocol_enabled:
        logger.info("Including OAuth2/OIDC routes")
    register_oauth2_routes(router, settings)
    _register_health(router)
    has_authentication_ui = authentication_ui_enabled(settings)
    has_management_ui = management_ui_enabled(settings)
    has_mail_reader = mail_reader_enabled(settings)
    if has_authentication_ui or has_management_ui or has_mail_reader:
        router.mount("/static", StaticFiles(directory=STATIC_DIR), name="web-static")
        if has_authentication_ui:
            logger.info("Including Authentication UI routes")
            _register_authentication_pages(router, settings)
        if has_management_ui:
            logger.info("Including Management UI routes")
            _register_management_pages(router, settings)
        if has_mail_reader:
            _register_mail_pages(router)
    logger.info("Including versioned canonical server API routes")
    _register_versioned_api(router, settings)


def register_oauth2_routes(router: APIRouter, settings: Settings) -> None:
    """Register issuer discovery and enabled OAuth2 and OIDC operations."""
    if not settings.oauth2.protocol_enabled:
        return
    protocol_checks = [Depends(reject_repeated_protocol_parameters)]
    router.add_api_route(
        authorization_server_metadata_path(settings.oauth2.issuer),
        oauth_metadata.oauth_authorization_server_metadata,
        methods=["GET"],
        tags=[OAUTH2_DISCOVERY_TAG],
        response_model=OAuth2AuthorizationServerMetadata,
        response_model_exclude_none=True,
        name="oauth_authorization_server_metadata",
    )
    if settings.mcp_server.dcr_enabled:
        router.add_api_route(
            "/oauth2/register",
            register_mcp_client,
            methods=["POST"],
            tags=[OAUTH2_AUTHORIZATION_CODE_FLOW_TAG],
            route_class_override=OAuth2ProtocolRoute,
            status_code=status.HTTP_201_CREATED,
            response_model=RegistrationResponse,
            responses={
                400: {
                    "description": "Invalid registration.",
                    "model": OAuth2ErrorResponse,
                },
                503: {
                    "description": "Registration unavailable.",
                    "model": OAuth2ErrorResponse,
                },
            },
            name="register_mcp_client",
        )
    if settings.oauth2.oidc_enabled:
        router.add_api_route(
            openid_configuration_path(settings.oauth2.issuer),
            oidc.openid_configuration,
            methods=["GET"],
            tags=[OIDC_TAG],
            route_class_override=OAuth2ProtocolRoute,
            response_model=OpenIDProviderMetadata,
            response_model_exclude_none=True,
            name="openid_configuration",
        )
    if settings.oauth2.authorization_code_enabled:
        router.add_api_route(
            OAUTH2_AUTHORIZE_ENDPOINT,
            authorization.authorize,
            methods=["GET"],
            tags=[OAUTH2_AUTHORIZATION_CODE_FLOW_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
            status_code=status.HTTP_302_FOUND,
            responses={
                302: {
                    "description": (
                        "Redirect to the validated client with code or error, "
                        "the original state when supplied, and iss for HTTPS issuers."
                    )
                },
                303: {
                    "description": (
                        "Redirect to the browser login or consent interaction."
                    )
                },
                400: {"description": "Invalid request.", "model": OAuth2ErrorResponse},
                401: {"description": "Browser authentication required."},
            },
        )
        router.add_api_route(
            OAUTH2_AUTHORIZE_ENDPOINT,
            authorization.authorize_form_post,
            methods=["POST"],
            tags=[OAUTH2_AUTHORIZATION_CODE_FLOW_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
            status_code=status.HTTP_302_FOUND,
            responses={
                302: {
                    "description": (
                        "Redirect to the validated client with code or error, "
                        "the original state when supplied, and iss for HTTPS issuers."
                    )
                },
                303: {
                    "description": (
                        "Redirect to the browser login or consent interaction."
                    )
                },
                400: {
                    "description": "Untrusted or malformed request.",
                    "model": OAuth2ErrorResponse,
                },
                401: {"description": "Browser authentication required."},
            },
        )
        router.add_api_route(
            OAUTH2_AUTHORIZE_DECISION_ENDPOINT,
            authorization.authorize_decision,
            methods=["POST"],
            tags=[OAUTH2_AUTHORIZATION_CODE_FLOW_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=[*protocol_checks, Security(cookie_sid)],
            status_code=status.HTTP_302_FOUND,
            responses={
                302: {
                    "description": (
                        "Redirect to the validated client with code or error, "
                        "the original state when supplied, and iss for HTTPS issuers."
                    )
                },
                400: {"description": "Invalid request.", "model": OAuth2ErrorResponse},
                401: {"description": "Browser authentication required."},
                403: {
                    "description": (
                        "CSRF validation failed. Send the browser session's CSRF "
                        "value in the optional csrf_token form field or the "
                        "configured X-CSRF-Token header."
                    )
                },
            },
        )
    if settings.oauth2.has_enabled_grants:
        router.add_api_route(
            OAUTH2_TOKEN_ENDPOINT,
            tokens.issue_token,
            methods=["POST"],
            tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
            openapi_extra={"security": [{"OAuth2ClientBasic": []}, {}]},
            responses={
                200: {
                    "description": (
                        "Access token issued, with refresh and ID tokens when "
                        "applicable."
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
            OAUTH2_REVOCATION_ENDPOINT,
            tokens.revoke_token,
            methods=["POST"],
            tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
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
            OAUTH2_INTROSPECTION_ENDPOINT,
            tokens.introspect_token,
            methods=["POST"],
            tags=[OAUTH2_TOKEN_PROTOCOL_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
            response_model_exclude_none=True,
            responses={
                400: {
                    "description": "Malformed request.",
                    "model": OAuth2ErrorResponse,
                },
                401: {
                    "description": "Invalid OAuth2 client authentication.",
                    "model": OAuth2ErrorResponse,
                },
            },
        )
    if settings.oauth2.device_code_enabled:
        router.add_api_route(
            OAUTH2_DEVICE_AUTHORIZATION_ENDPOINT,
            device_authorization.device_authorization,
            methods=["POST"],
            tags=[OAUTH2_DEVICE_FLOW_TAG],
            route_class_override=OAuth2ProtocolRoute,
            dependencies=protocol_checks,
            openapi_extra={"security": [{"OAuth2ClientBasic": []}, {}]},
            responses={
                400: {
                    "description": "Malformed request.",
                    "model": OAuth2ErrorResponse,
                },
                401: {"description": "Invalid client.", "model": OAuth2ErrorResponse},
            },
        )
    if settings.oauth2.jwks_enabled:
        router.add_api_route(
            "/oauth2/jwks.json",
            jwks.jwks,
            methods=["GET"],
            tags=[OAUTH2_JWKS_TAG],
            name="jwks",
        )
    if settings.oauth2.oidc_enabled:
        router.add_api_route(
            OAUTH2_USERINFO_ENDPOINT,
            oidc.userinfo_get,
            methods=["GET"],
            tags=[OIDC_TAG],
            route_class_override=OAuth2ProtocolRoute,
            response_model_exclude_none=True,
            name="userinfo_get",
            responses=oidc.USERINFO_ERROR_RESPONSES,
        )
        router.add_api_route(
            OAUTH2_USERINFO_ENDPOINT,
            oidc.userinfo_post,
            methods=["POST"],
            tags=[OIDC_TAG],
            route_class_override=OAuth2ProtocolRoute,
            response_model_exclude_none=True,
            name="userinfo",
            responses=oidc.USERINFO_ERROR_RESPONSES,
        )


def _register_health(router: APIRouter) -> None:
    """Register liveness and readiness."""
    router.add_api_route(
        "/health/live",
        health.liveness,
        methods=["GET"],
        tags=[HEALTH_TAG],
    )
    router.add_api_route(
        "/health/ready",
        health.readiness,
        methods=["GET"],
        tags=[HEALTH_TAG],
        responses={
            status.HTTP_200_OK: {
                "model": health.HealthResponse,
                "description": "SQLite is reachable and its Alembic schema is current.",
            },
            status.HTTP_503_SERVICE_UNAVAILABLE: {
                "model": health.HealthResponse,
                "description": "SQLite or its Alembic schema is not ready.",
            },
        },
    )


def _register_authentication_pages(router: APIRouter, settings: Settings) -> None:
    """Register built-in authentication and OAuth2 interaction pages."""
    if builtin_landing_enabled(settings):
        router.add_api_route(
            "/",
            landing.landing_page,
            methods=["GET"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
        )
    if builtin_identity_workflows_enabled(settings):
        _register_identity_pages(router, settings)
    if builtin_login_enabled(settings):
        router.add_api_route(
            "/login",
            login_pages.login_page,
            methods=["GET"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
        )
        router.add_api_route(
            "/login",
            login_pages.submit_login,
            methods=["POST"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
        )
    if builtin_management_authentication_enabled(settings):
        router.add_api_route(
            "/logout",
            workflow_pages.logout_page,
            methods=["GET"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
        )
        router.add_api_route(
            "/logout",
            workflow_pages.submit_logout,
            methods=["POST"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
        )
    if (
        settings.ui.oauth2_interaction_is_builtin
        and settings.oauth2.authorization_code_enabled
    ):
        router.add_api_route(
            "/consent",
            consent.consent_page,
            methods=["GET"],
            tags=[OAUTH2_AUTHORIZATION_CODE_FLOW_TAG],
            route_class_override=BrowserPageRoute,
        )
    if (
        settings.ui.oauth2_interaction_is_builtin
        and settings.oauth2.device_code_enabled
    ):
        router.add_api_route(
            "/oauth2/device/verify",
            device_pages.device_verify_page,
            methods=["GET"],
            tags=[OAUTH2_DEVICE_FLOW_TAG],
            route_class_override=BrowserPageRoute,
            name="device_verify_page",
        )
        router.add_api_route(
            "/oauth2/device/verify",
            device_pages.device_verify_submit,
            methods=["POST"],
            tags=[OAUTH2_DEVICE_FLOW_TAG],
            route_class_override=BrowserPageRoute,
        )


def _register_identity_pages(router: APIRouter, settings: Settings) -> None:
    """Register identity workflow pages and enabled public registration."""
    navigation = [Depends(prepare_browser_navigation)]
    router.add_api_route(
        "/verify-email",
        email_pages.verification_page,
        methods=["GET"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/auth-link-unavailable",
        email_pages.invalid_auth_link_page,
        methods=["GET"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/verify-email",
        email_pages.submit_verification,
        methods=["POST"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/reset-password",
        email_pages.reset_password_page,
        methods=["GET"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/reset-password",
        email_pages.submit_password_reset,
        methods=["POST"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/accept-invite",
        email_pages.accept_invite_page,
        methods=["GET"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/accept-invite",
        email_pages.submit_invite_acceptance,
        methods=["POST"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/forgot-password",
        workflow_pages.forgot_password_page,
        methods=["GET"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    router.add_api_route(
        "/forgot-password",
        workflow_pages.submit_forgot_password,
        methods=["POST"],
        tags=[BUILTIN_AUTH_UI_TAG],
        route_class_override=BrowserPageRoute,
        dependencies=navigation,
    )
    if settings.identity_workflow.registration_enabled:
        router.add_api_route(
            "/register",
            workflow_pages.registration_page,
            methods=["GET"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
            dependencies=navigation,
        )
        router.add_api_route(
            "/register",
            workflow_pages.submit_registration,
            methods=["POST"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
            dependencies=navigation,
        )
        router.add_api_route(
            "/resend-verification",
            workflow_pages.resend_verification_page,
            methods=["GET"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
            dependencies=navigation,
        )
        router.add_api_route(
            "/resend-verification",
            workflow_pages.submit_resend_verification,
            methods=["POST"],
            tags=[BUILTIN_AUTH_UI_TAG],
            route_class_override=BrowserPageRoute,
            dependencies=navigation,
        )


def _register_management_pages(router: APIRouter, settings: Settings) -> None:
    """Register management pages before their catch-all."""
    router.add_api_route(
        "/management",
        management_home.management_dashboard,
        methods=["GET"],
        tags=[MANAGEMENT_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/account",
        account.account_page,
        methods=["GET"],
        tags=[ACCOUNT_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/account",
        account.update_account,
        methods=["POST"],
        tags=[ACCOUNT_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    if settings.ui.organization_admin_enabled:
        _register_organization_pages(router, settings)
    if settings.ui.operator_enabled:
        _register_operator_pages(router, settings)
    router.add_api_route(
        "/management/{unmatched_path:path}",
        management_fallback.management_page_not_found,
        methods=["GET", "POST"],
        include_in_schema=False,
        route_class_override=ManagementPageRoute,
    )


def _register_organization_pages(router: APIRouter, settings: Settings) -> None:
    """Register the organization administration pages."""
    router.add_api_route(
        "/management/organization",
        organization_metadata_pages.create_organization_dashboard(settings),
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
        name="organization_ui_dashboard",
    )
    router.add_api_route(
        "/management/organization/settings",
        organization_metadata_pages.organization_settings,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
        name="organization_ui_settings",
    )
    router.add_api_route(
        "/management/organization",
        organization_metadata_pages.update_organization,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users",
        organization_users_pages.users,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/new",
        organization_users_pages.new_user,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users",
        organization_users_pages.create_user,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}",
        organization_users_pages.user_detail,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}",
        organization_users_pages.update_user,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/invitation",
        organization_users_pages.resend_user_invitation,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/delete",
        organization_users_pages.confirm_delete_user,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/delete",
        organization_users_pages.delete_user,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/browser/delete",
        organization_user_sessions.confirm_organization_user_browser_session_deletion,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/oauth2/delete",
        organization_user_sessions.confirm_organization_user_oauth2_session_deletion,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/revoke",
        organization_user_sessions.confirm_organization_user_session_revocation,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/browser/delete",
        organization_user_sessions.delete_organization_user_browser_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/oauth2/delete",
        organization_user_sessions.delete_organization_user_oauth2_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/users/{user_id}/sessions/revoke",
        organization_user_sessions.revoke_organization_user_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/browser/delete",
        organization_security_sessions.confirm_delete_browser_sessions,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/browser/delete",
        organization_security_sessions.delete_browser_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/oauth2/delete",
        organization_security_sessions.confirm_delete_oauth2_sessions,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/oauth2/delete",
        organization_security_sessions.delete_oauth2_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/revoke",
        organization_security_sessions.confirm_revoke_all_sessions,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/organization/sessions/revoke",
        organization_security_sessions.revoke_all_sessions,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    if settings.oauth2.has_enabled_grants:
        router.add_api_route(
            "/management/organization/oauth2/sessions",
            organization_oauth2_pages.oauth2_sessions,
            methods=["GET"],
            tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/organization/oauth2/sessions/{session_id}/revoke",
            organization_oauth2_pages.revoke_oauth2_session,
            methods=["POST"],
            tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/organization/oauth2/clients/{client_id}/revoke",
            organization_oauth2_pages.revoke_client_sessions,
            methods=["POST"],
            tags=[ORGANIZATION_ADMINISTRATION_UI_TAG],
            route_class_override=ManagementPageRoute,
        )


def _register_resource_pages(router: APIRouter) -> None:
    """Mount the operator's protected resource and client permission forms."""
    router.add_api_route(
        "/management/operator/oauth2/resources",
        resource_pages.resources,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/oauth2/resources",
        resource_pages.register,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/oauth2/resources/{resource_id}",
        resource_pages.replace,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/oauth2/clients/{client_id}/resources",
        resource_pages.client_resources,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/oauth2/clients/{client_id}/resources",
        resource_pages.set_client_resources,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )


def _register_operator_pages(router: APIRouter, settings: Settings) -> None:
    """Register the server operator pages."""
    router.add_api_route(
        "/management/operator",
        operator_dashboard.create_dashboard(settings),
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations",
        operator_organizations.organizations,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations",
        operator_organizations.create_organization,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/new",
        operator_organizations.new_organization,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}",
        operator_organizations.organization_detail,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}",
        operator_organizations.update_organization,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions",
        operator_organization_sessions.organization_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/revoke",
        operator_organization_sessions.confirm_revoke_organization_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/browser/delete",
        operator_organization_sessions.confirm_delete_organization_browser_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/browser/delete",
        operator_organization_sessions.delete_organization_browser_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/oauth2/delete",
        operator_organization_sessions.confirm_delete_organization_oauth2_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/oauth2/delete",
        operator_organization_sessions.delete_organization_oauth2_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/organizations/{organization_id}/sessions/revoke",
        operator_organization_sessions.revoke_organization_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users",
        operator_users.users,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/new",
        operator_users.new_user,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users",
        operator_users.create_user,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}",
        operator_users.user_detail,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}",
        operator_users.update_user,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/invitation",
        operator_users.resend_user_invitation,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/delete",
        operator_users.confirm_delete_user,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/delete",
        operator_users.delete_user,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/browser/delete",
        operator_user_sessions.confirm_operator_user_browser_session_deletion,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/oauth2/delete",
        operator_user_sessions.confirm_operator_user_oauth2_session_deletion,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/revoke",
        operator_user_sessions.confirm_operator_user_session_revocation,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/browser/delete",
        operator_user_sessions.delete_operator_user_browser_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/oauth2/delete",
        operator_user_sessions.delete_operator_user_oauth2_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/users/{user_id}/sessions/revoke",
        operator_user_sessions.revoke_operator_user_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions",
        operator_sessions.sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/cleanup",
        operator_sessions.cleanup_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/browser/delete",
        operator_sessions.confirm_delete_all_browser_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/browser/delete",
        operator_sessions.delete_all_browser_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/oauth2/delete",
        operator_sessions.confirm_delete_all_oauth2_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/oauth2/delete",
        operator_sessions.delete_all_oauth2_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/revoke",
        operator_sessions.confirm_revoke_all_sessions,
        methods=["GET"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    router.add_api_route(
        "/management/operator/sessions/revoke",
        operator_sessions.revoke_all_sessions,
        methods=["POST"],
        tags=[OPERATOR_UI_TAG],
        route_class_override=ManagementPageRoute,
    )
    if settings.oauth2.has_enabled_grants:
        _register_resource_pages(router)
        router.add_api_route(
            "/management/operator/oauth2/clients",
            client_registry_pages.clients,
            methods=["GET"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/new",
            client_registry_pages.new_client,
            methods=["GET"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients",
            client_registry_pages.create_client,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}",
            client_registry_pages.client_detail,
            methods=["GET"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}",
            client_registry_pages.update_client,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}/user-organizations",
            client_access_pages.update_user_organizations,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}/machine-organizations",
            client_access_pages.update_machine_organizations,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}/rotate-secret",
            client_credentials_pages.rotate_secret,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}/delete",
            client_deletion_pages.confirm_delete_client,
            methods=["GET"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )
        router.add_api_route(
            "/management/operator/oauth2/clients/{client_id}/delete",
            client_deletion_pages.delete_client,
            methods=["POST"],
            tags=[OPERATOR_UI_TAG],
            route_class_override=ManagementPageRoute,
        )


def _register_mail_pages(router: APIRouter) -> None:
    """Register capture mail detail and fallback pages outside OpenAPI."""
    navigation = [Depends(prepare_browser_navigation)]
    router.add_api_route(
        "/mail/",
        mail_pages.inbox,
        methods=["GET"],
        route_class_override=MailPageRoute,
        include_in_schema=False,
        dependencies=navigation,
    )
    router.add_api_route(
        "/mail/{message_id}",
        mail_pages.message_detail,
        methods=["GET"],
        route_class_override=MailPageRoute,
        include_in_schema=False,
        dependencies=navigation,
    )
    router.add_api_route(
        "/mail/{unmatched_path:path}",
        mail_pages.mail_page_not_found,
        methods=["GET"],
        route_class_override=MailPageRoute,
        include_in_schema=False,
        dependencies=navigation,
    )


def _register_versioned_api(router: APIRouter, settings: Settings) -> None:
    """Register versioned JSON surfaces in their public order."""
    database_busy = app_error_responses(
        DatabaseBusyError,
        descriptions={503: "SQLite is temporarily busy; retry the request."},
    )
    _register_profile_api(router, settings, database_busy)
    if settings.api.interactive_auth_routes_enabled:
        if settings.browser_session.enabled:
            router.add_api_route(
                API_V1_BROWSER_SESSION_LOGIN_PATH,
                browser_session_api.login,
                methods=["POST"],
                tags=[SESSION_TAG],
                status_code=status.HTTP_204_NO_CONTENT,
                responses=database_busy
                | app_error_responses(
                    InvalidLoginCredentialsError,
                    *CSRF_ERRORS,
                    descriptions={
                        401: "Invalid email or password.",
                        403: "Missing or invalid pre-session CSRF proof.",
                    },
                )
                | {
                    204: {
                        "description": (
                            "Browser session created and cookies/headers updated."
                        )
                    },
                    400: {"description": "Invalid request."},
                },
            )
            router.add_api_route(
                API_V1_BROWSER_SESSION_LOGOUT_PATH,
                browser_session_api.logout,
                methods=["POST"],
                tags=[SESSION_TAG],
                status_code=status.HTTP_204_NO_CONTENT,
                responses=database_busy
                | app_error_responses(
                    BrowserSessionInvalidError,
                    *CSRF_ERRORS,
                    descriptions={
                        401: "The required browser session is missing or invalid.",
                        403: (
                            "Missing or invalid CSRF proof for a live browser session."
                        ),
                    },
                )
                | {
                    204: {
                        "description": (
                            "Selected browser sessions revoked; current-session "
                            "cookies cleared when selected."
                        )
                    }
                },
            )
            router.add_api_route(
                API_V1_BROWSER_SESSION_CSRF_PATH,
                browser_session_api.get_csrf_token,
                methods=["GET"],
                tags=[SESSION_TAG],
                status_code=status.HTTP_204_NO_CONTENT,
                responses=database_busy
                | {
                    204: {
                        "description": (
                            "Pre-session or authenticated CSRF state exposed through "
                            "the configured transport."
                        )
                    }
                },
            )
        _register_identity_workflow_api(router, settings, database_busy)
        if settings.ui.oauth2_interaction_is_external:
            register_oauth2_interactions(
                router,
                database_busy,
                authorization_code_enabled=settings.oauth2.authorization_code_enabled,
                device_code_enabled=settings.oauth2.device_code_enabled,
            )
    _register_organization_api(router, settings, database_busy)
    _register_server_api(router, settings, database_busy)


def _register_profile_api(
    router: APIRouter, settings: Settings, database_busy: ErrorResponses
) -> None:
    """Register current-user profile and enabled session surfaces."""
    no_store = [Depends(prevent_authenticated_response_storage)]
    router.add_api_route(
        "/api/v1/me",
        profile.get_me,
        methods=["GET"],
        tags=[IDENTITY_PROFILE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Get current identity profile",
        operation_id="getMe",
        responses=database_busy | PROFILE_AUTH_ERROR_RESPONSES,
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
        responses=database_busy | PROFILE_WRITE_ERROR_RESPONSES,
    )
    if settings.browser_session.enabled:
        router.add_api_route(
            "/api/v1/me/password",
            profile.change_password,
            methods=["POST"],
            tags=[IDENTITY_PROFILE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_204_NO_CONTENT,
            summary="Change current user password",
            operation_id="changeMePassword",
            responses=database_busy
            | PASSWORD_CHANGE_ERROR_RESPONSES
            | {204: {"description": "Password changed and security sessions revoked."}},
        )
        router.add_api_route(
            "/api/v1/me",
            profile.delete_me,
            methods=["DELETE"],
            tags=[IDENTITY_PROFILE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_204_NO_CONTENT,
            summary="Delete current identity profile",
            operation_id="deleteMe",
            responses=database_busy | ACCOUNT_DELETE_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/me/sessions",
            profile_browser_sessions.list_sessions,
            methods=["GET"],
            tags=[IDENTITY_PROFILE_V1_TAG],
            dependencies=no_store,
            summary="List current user's browser sessions",
            operation_id="listMeSessions",
            responses=database_busy | BROWSER_SESSION_AUTH_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/me/sessions/{session_id}",
            profile_browser_sessions.revoke_session,
            methods=["DELETE"],
            tags=[IDENTITY_PROFILE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_204_NO_CONTENT,
            summary="Revoke another browser session owned by the current user",
            operation_id="deleteMeSession",
            responses=database_busy
            | BROWSER_SESSION_WRITE_AUTH_ERROR_RESPONSES
            | app_error_responses(
                BrowserSessionNotFoundError,
                CurrentSessionRequiresLogoutError,
                descriptions={
                    404: "Browser session not found.",
                    409: "Current session must be ended through logout.",
                },
            )
            | {204: {"description": "Browser session revoked."}},
        )
        if settings.oauth2.has_enabled_grants:
            router.add_api_route(
                "/api/v1/me/oauth2/sessions",
                profile_oauth2_sessions.list_oauth2_sessions,
                methods=["GET"],
                tags=[IDENTITY_PROFILE_V1_TAG],
                dependencies=no_store,
                status_code=status.HTTP_200_OK,
                summary="List current user's OAuth2 sessions",
                operation_id="listMeOAuth2Sessions",
                responses=database_busy | BROWSER_SESSION_AUTH_ERROR_RESPONSES,
            )
            router.add_api_route(
                "/api/v1/me/oauth2/sessions/{session_id}",
                profile_oauth2_sessions.revoke_oauth2_session,
                methods=["DELETE"],
                tags=[IDENTITY_PROFILE_V1_TAG],
                dependencies=no_store,
                status_code=status.HTTP_204_NO_CONTENT,
                summary="Revoke one OAuth2 session owned by the current user",
                operation_id="deleteMeOAuth2Session",
                responses=database_busy
                | BROWSER_SESSION_WRITE_AUTH_ERROR_RESPONSES
                | app_error_responses(
                    OAuth2SessionNotFoundError,
                    descriptions={404: "OAuth2 session not found."},
                )
                | {204: {"description": "OAuth2 session revoked."}},
            )


def _register_identity_workflow_api(
    router: APIRouter, settings: Settings, database_busy: ErrorResponses
) -> None:
    """Register application-owned identity and account workflows."""
    if settings.identity_workflow.registration_enabled:
        router.add_api_route(
            "/api/v1/auth/register",
            registration.register_user,
            methods=["POST"],
            tags=[AUTHENTICATION_V1_TAG],
            status_code=status.HTTP_201_CREATED,
            summary="Register a new user",
            responses=database_busy | REGISTRATION_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/auth/email/verify/request",
            email_verification.request_email_verification,
            methods=["POST"],
            tags=[AUTHENTICATION_V1_TAG],
            status_code=status.HTTP_204_NO_CONTENT,
            responses=database_busy,
        )
    router.add_api_route(
        "/api/v1/auth/email/verify/confirm",
        email_verification.confirm_email_verification,
        methods=["POST"],
        tags=[AUTHENTICATION_V1_TAG],
        status_code=status.HTTP_204_NO_CONTENT,
        responses=database_busy | WORKFLOW_TOKEN_CONFIRMATION_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/auth/email/change/confirm",
        email_change.confirm_email_change,
        methods=["POST"],
        tags=[AUTHENTICATION_V1_TAG],
        status_code=status.HTTP_204_NO_CONTENT,
        responses=database_busy | WORKFLOW_TOKEN_CONFIRMATION_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/auth/password/forgot",
        password_recovery.forgot_password,
        methods=["POST"],
        tags=[AUTHENTICATION_V1_TAG],
        status_code=status.HTTP_204_NO_CONTENT,
        responses=database_busy,
    )
    router.add_api_route(
        "/api/v1/auth/password/reset",
        password_recovery.reset_password,
        methods=["POST"],
        tags=[AUTHENTICATION_V1_TAG],
        status_code=status.HTTP_204_NO_CONTENT,
        responses=database_busy | WORKFLOW_TOKEN_CONFIRMATION_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/auth/invite/accept",
        invitations.accept_invite,
        methods=["POST"],
        tags=[AUTHENTICATION_V1_TAG],
        status_code=status.HTTP_204_NO_CONTENT,
        responses=database_busy | WORKFLOW_TOKEN_CONFIRMATION_ERROR_RESPONSES,
    )


def register_oauth2_interactions(
    router: APIRouter,
    database_busy: ErrorResponses,
    *,
    authorization_code_enabled: bool,
    device_code_enabled: bool,
) -> None:
    """Register the enabled external authorization and device interactions."""
    if authorization_code_enabled:
        router.add_api_route(
            "/api/v1/oauth2/authorization-interactions/{transaction_id}",
            oauth2_interactions.continue_authorization_interaction,
            response_model_exclude_none=True,
            methods=["POST"],
            tags=[OAUTH2_INTERACTION_V1_TAG],
            responses=database_busy
            | oauth2_interactions.INTERACTION_MUTATION_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/oauth2/authorization-interactions/{transaction_id}/decision",
            oauth2_interactions.decide_authorization_interaction,
            methods=["POST"],
            tags=[OAUTH2_INTERACTION_V1_TAG],
            responses=database_busy
            | oauth2_interactions.INTERACTION_MUTATION_ERROR_RESPONSES,
        )
    if device_code_enabled:
        router.add_api_route(
            "/api/v1/oauth2/device-interactions/{user_code}",
            oauth2_interactions.get_device_interaction,
            methods=["GET"],
            tags=[OAUTH2_INTERACTION_V1_TAG],
            responses=database_busy | oauth2_interactions.INTERACTION_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/oauth2/device-interactions/{user_code}/decision",
            oauth2_interactions.decide_device_interaction,
            methods=["POST"],
            tags=[OAUTH2_INTERACTION_V1_TAG],
            status_code=status.HTTP_204_NO_CONTENT,
            responses=database_busy
            | oauth2_interactions.INTERACTION_MUTATION_ERROR_RESPONSES
            | {204: {"description": "Device authorization decision recorded."}},
        )


def _register_organization_api(
    router: APIRouter, settings: Settings, database_busy: ErrorResponses
) -> None:
    """Register organization administration and organization-scoped OAuth2 sessions."""
    no_store = [Depends(prevent_authenticated_response_storage)]
    router.add_api_route(
        "/api/v1/organization",
        organization_metadata_api.get_current_organization,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Get current organization metadata",
        responses=database_busy
        | app_error_responses(
            UnauthorizedError,
            BrowserSessionInvalidError,
            ForbiddenOperationError,
            ObjectNotFoundError,
            descriptions={
                401: "Missing or invalid authentication.",
                403: (
                    "Organization-admin role and the organization:read permission are"
                    " both required. Possessing the OAuth2 scope alone does not grant"
                    " organization-admin access."
                ),
                404: "Organization not found.",
            },
        )
        | {200: {"description": "Organization retrieved successfully."}},
    )
    router.add_api_route(
        "/api/v1/organization",
        organization_metadata_api.patch_current_organization,
        methods=["PATCH"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Patch current organization metadata",
        responses=database_busy
        | app_error_responses(
            UnauthorizedError,
            BrowserSessionInvalidError,
            ForbiddenOperationError,
            *CSRF_ERRORS,
            ObjectNotFoundError,
            CheckViolationError,
            descriptions={
                401: "Missing or invalid authentication.",
                403: (
                    "Organization-admin role and the organization:write permission "
                    "are both required. An OAuth2 scope or server-operator role alone"
                    " does not grant organization-admin access; browser sessions must"
                    " also pass CSRF validation."
                ),
                404: "Organization not found.",
                409: "Organization patch conflicts with existing data.",
            },
        )
        | {200: {"description": "Organization patched successfully."}},
    )
    router.add_api_route(
        "/api/v1/organization/users",
        organization_users_api.create_organization_user,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_201_CREATED,
        summary="Create or invite an organization user",
        responses=database_busy
        | {
            **ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
            **ORGANIZATION_USER_CREATE_CONFLICT_RESPONSES,
        },
    )
    router.add_api_route(
        "/api/v1/organization/users",
        organization_users_api.list_users,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        summary="List users in the authenticated organization",
        responses=database_busy | ORGANIZATION_USER_LIST_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/organization/users/{user_id}",
        organization_users_api.get_user,
        methods=["GET"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        summary="Get a user in the authenticated organization",
        responses=database_busy
        | {
            **ORGANIZATION_USER_READ_AUTH_RESPONSES,
            **ORGANIZATION_USER_NOT_FOUND_RESPONSE,
        },
    )
    router.add_api_route(
        "/api/v1/organization/users/{user_id}/invitation",
        organization_users_api.resend_user_invitation,
        methods=["POST"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Resend an organization user invitation",
        responses=database_busy
        | {
            **ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
            **ORGANIZATION_USER_NOT_FOUND_RESPONSE,
            **ORGANIZATION_USER_INVITATION_CONFLICT_RESPONSES,
        },
    )
    router.add_api_route(
        "/api/v1/organization/users/{user_id}",
        organization_users_api.patch_user,
        methods=["PATCH"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        summary="Patch a user in the authenticated organization",
        responses=database_busy
        | {
            **ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
            **ORGANIZATION_USER_NOT_FOUND_RESPONSE,
            **ORGANIZATION_USER_UPDATE_CONFLICT_RESPONSES,
        },
    )
    router.add_api_route(
        "/api/v1/organization/users/{user_id}",
        organization_users_api.replace_user,
        methods=["PUT"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        summary="Replace a user in the authenticated organization",
        responses=database_busy
        | {
            **ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
            **ORGANIZATION_USER_NOT_FOUND_RESPONSE,
            **ORGANIZATION_USER_UPDATE_CONFLICT_RESPONSES,
        },
    )
    router.add_api_route(
        "/api/v1/organization/users/{user_id}",
        organization_users_api.delete_user,
        methods=["DELETE"],
        tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete a user in the authenticated organization",
        responses=database_busy
        | {
            **ORGANIZATION_USER_WRITE_AUTH_RESPONSES,
            **ORGANIZATION_USER_NOT_FOUND_RESPONSE,
            **ORGANIZATION_USER_DELETE_CONFLICT_RESPONSES,
        },
    )
    if settings.oauth2.has_enabled_grants:
        router.add_api_route(
            "/api/v1/organization/oauth2/sessions",
            organization_oauth2_api.list_oauth2_sessions,
            methods=["GET"],
            tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="List retained organization OAuth2 token families",
            responses=database_busy
            | {
                200: {
                    "description": (
                        "Retained OAuth2 token families retrieved successfully."
                    ),
                    "headers": {
                        "Cache-Control": {
                            "description": (
                                "Prevents storage of sensitive session data."
                            ),
                            "schema": {"type": "string", "const": "no-store"},
                        }
                    },
                },
                **organization_oauth2_api.OAUTH2_SESSION_READ_AUTH_RESPONSES,
            },
        )
        router.add_api_route(
            "/api/v1/organization/oauth2/clients/{client_id}/tokens",
            organization_oauth2_api.revoke_oauth2_client_token_families,
            methods=["DELETE"],
            tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Revoke a client's tokens in the current organization",
            responses=database_busy
            | organization_oauth2_api.OAUTH2_SESSION_WRITE_AUTH_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/organization/oauth2/sessions/{session_id}",
            organization_oauth2_api.revoke_oauth2_session,
            methods=["DELETE"],
            tags=[ORGANIZATION_ADMINISTRATION_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Revoke one OAuth2 session in the current organization",
            responses=database_busy
            | organization_oauth2_api.OAUTH2_SESSION_REVOCATION_RESPONSES,
        )


def _register_server_api(
    router: APIRouter, settings: Settings, database_busy: ErrorResponses
) -> None:
    """Register the server control plane for the enabled capabilities."""
    no_store = [Depends(prevent_authenticated_response_storage)]
    router.add_api_route(
        "/api/v1/server/organizations",
        server_organizations.list_organizations,
        methods=["GET"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="List organizations across the server",
        responses=database_busy | server_organizations.AUTH_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/organizations",
        server_organizations.create_organization,
        methods=["POST"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_201_CREATED,
        summary="Create an organization across the server",
        responses=database_busy
        | server_organizations.WRITE_AUTH_ERROR_RESPONSES
        | server_organizations.ORGANIZATION_CONFLICT_RESPONSE,
    )
    router.add_api_route(
        "/api/v1/server/organizations/{organization_id}",
        server_organizations.get_organization,
        methods=["GET"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Get an organization across the server",
        responses=database_busy
        | server_organizations.AUTH_ERROR_RESPONSES
        | server_organizations.ORGANIZATION_NOT_FOUND_RESPONSE,
    )
    router.add_api_route(
        "/api/v1/server/organizations/{organization_id}",
        server_organizations.patch_organization,
        methods=["PATCH"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Patch an organization across the server",
        responses=database_busy
        | server_organizations.WRITE_AUTH_ERROR_RESPONSES
        | server_organizations.ORGANIZATION_NOT_FOUND_RESPONSE
        | server_organizations.ORGANIZATION_CONFLICT_RESPONSE,
    )
    router.add_api_route(
        "/api/v1/server/organizations/{organization_id}/sessions",
        server_organization_sessions.revoke_organization_sessions,
        methods=["DELETE"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Revoke all sessions for one organization",
        description=(
            "Revoke all browser and OAuth2 sessions attributed to an organization. "
            "Server operators require sessions:write. OAuth2 client-credentials "
            "callers also require sessions:write and current machine access to the "
            "target organization. A 404 intentionally does not distinguish a missing "
            "organization from one outside a machine client's assignments."
        ),
        responses=database_busy
        | app_error_responses(
            UnauthorizedError,
            BrowserSessionInvalidError,
            ForbiddenOperationError,
            MachineClientOrganizationAccessDeniedError,
            *CSRF_ERRORS,
            ObjectNotFoundError,
            descriptions={
                401: "Authentication is missing or invalid.",
                403: (
                    "The principal lacks operator authority or sessions:write, or the"
                    " machine client has no organization access policy; browser "
                    "sessions must also pass CSRF validation."
                ),
                404: (
                    "The organization is missing or is not assigned to the machine "
                    "client; these cases are intentionally indistinguishable."
                ),
            },
        )
        | {204: {"description": "All organization sessions were revoked."}},
    )
    router.add_api_route(
        "/api/v1/server/users",
        server_users.list_users,
        methods=["GET"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="List users across organizations",
        responses=database_busy | USER_LIST_ERROR_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/users",
        server_users.create_user,
        methods=["POST"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_201_CREATED,
        summary="Invite a user to any organization",
        description=(
            "Create an active, unverified user with an unusable generated credential "
            "and start the invitation workflow. The user sets their password and "
            "verifies their email by accepting the invitation. Email delivery depends"
            " on the configured notification provider."
        ),
        responses=database_busy
        | SERVER_USER_WRITE_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE
        | USER_CREATE_CONFLICT_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/users/{user_id}",
        server_users.get_user,
        methods=["GET"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Get a user across organizations",
        responses=database_busy
        | SERVER_USER_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE,
    )
    router.add_api_route(
        "/api/v1/server/users/{user_id}/invitation",
        server_users.resend_user_invitation,
        methods=["POST"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Resend a user invitation",
        responses=database_busy
        | SERVER_USER_WRITE_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE
        | USER_INVITATION_CONFLICT_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/users/{user_id}",
        server_users.patch_user,
        methods=["PATCH"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Patch a user across organizations",
        responses=database_busy
        | SERVER_USER_WRITE_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE
        | USER_UPDATE_CONFLICT_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/users/{user_id}",
        server_users.replace_user,
        methods=["PUT"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_200_OK,
        summary="Replace a user across organizations",
        responses=database_busy
        | SERVER_USER_WRITE_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE
        | USER_UPDATE_CONFLICT_RESPONSES,
    )
    router.add_api_route(
        "/api/v1/server/users/{user_id}",
        server_users.delete_user,
        methods=["DELETE"],
        tags=[SERVER_CONTROL_PLANE_V1_TAG],
        dependencies=no_store,
        status_code=status.HTTP_204_NO_CONTENT,
        summary="Delete a user across organizations",
        responses=database_busy
        | SERVER_USER_WRITE_AUTH_ERROR_RESPONSES
        | USER_NOT_FOUND_RESPONSE
        | USER_DELETE_CONFLICT_RESPONSES,
    )
    if settings.oauth2.has_enabled_grants:
        router.add_api_route(
            "/api/v1/server/oauth2/resources",
            resource_api.list_resources,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            responses=database_busy | CLIENT_AUTH_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/resources",
            resource_api.register_resource,
            methods=["POST"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_201_CREATED,
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_RESOURCE_RESPONSE
            | RESOURCE_CONFLICT_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/resources/{resource_id}",
            resource_api.read_resource,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            responses=database_busy
            | CLIENT_AUTH_ERROR_RESPONSES
            | RESOURCE_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/resources/{resource_id}",
            resource_api.replace_resource,
            methods=["PUT"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_RESOURCE_RESPONSE
            | RESOURCE_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/resources",
            resource_api.read_policy,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            responses=database_busy
            | CLIENT_AUTH_ERROR_RESPONSES
            | RESOURCE_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/resources",
            resource_api.replace_policy,
            methods=["PUT"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_RESOURCE_RESPONSE
            | RESOURCE_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients",
            client_registry_api.create_oauth2_client,
            methods=["POST"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_201_CREATED,
            summary="Create a global OAuth2 client",
            description=(
                "Create a global OAuth2 client. Confidential clients receive their "
                "raw secret only in this response; it cannot be retrieved later."
            ),
            responses=database_busy | CREATE_CLIENT_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients",
            client_registry_api.list_oauth2_clients,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="List global OAuth2 clients",
            responses=database_busy | CLIENT_AUTH_ERROR_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}",
            client_registry_api.read_oauth2_client,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Get one global OAuth2 client",
            responses=database_busy
            | CLIENT_AUTH_ERROR_RESPONSES
            | CLIENT_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}",
            client_registry_api.replace_oauth2_client,
            methods=["PUT"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Replace one global OAuth2 client",
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_CLIENT_RESPONSE
            | CLIENT_NOT_FOUND_RESPONSE
            | CLIENT_CONFLICT_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}",
            client_registry_api.delete_oauth2_client,
            methods=["DELETE"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_204_NO_CONTENT,
            summary="Delete one global OAuth2 client",
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | CLIENT_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/secrets",
            client_credentials_api.create_oauth2_client_secret,
            methods=["POST"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Rotate a global OAuth2 client secret",
            description=(
                "Replace a confidential client's secret. The raw replacement is "
                "returned only once and cannot be retrieved later. Existing OAuth2 "
                "sessions and tokens remain valid until expiry or explicit "
                "revocation."
            ),
            responses=database_busy | ROTATE_SECRET_RESPONSES,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/user-organizations",
            client_user_organizations_api.list_oauth2_client_user_organizations,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="List a global OAuth2 client's allowed user organizations",
            responses=database_busy
            | CLIENT_AUTH_ERROR_RESPONSES
            | CLIENT_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/user-organizations",
            client_user_organizations_api.replace_oauth2_client_user_organizations,
            methods=["PUT"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Replace a global OAuth2 client's allowed user organizations",
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_CLIENT_RESPONSE
            | CLIENT_NOT_FOUND_RESPONSE
            | CLIENT_CONFLICT_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/machine-organizations",
            client_machine_organizations_api.list_oauth2_client_machine_organizations,
            methods=["GET"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="List a global OAuth2 client's machine organization access",
            responses=database_busy
            | CLIENT_AUTH_ERROR_RESPONSES
            | CLIENT_NOT_FOUND_RESPONSE,
        )
        router.add_api_route(
            "/api/v1/server/oauth2/clients/{client_id}/machine-organizations",
            client_machine_organizations_api.replace_oauth2_client_machine_organizations,
            methods=["PUT"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Replace a global OAuth2 client's machine organization access",
            responses=database_busy
            | CLIENT_WRITE_AUTH_ERROR_RESPONSES
            | INVALID_CLIENT_RESPONSE
            | CLIENT_NOT_FOUND_RESPONSE
            | CLIENT_CONFLICT_RESPONSE,
        )
    if settings.browser_session.enabled:
        router.add_api_route(
            "/api/v1/server/sessions",
            server_browser_sessions.delete_sessions,
            methods=["DELETE"],
            tags=[SERVER_CONTROL_PLANE_V1_TAG],
            dependencies=no_store,
            status_code=status.HTTP_200_OK,
            summary="Delete browser sessions across the server",
            description=(
                "Delete inactive browser sessions or every browser session. Inactive "
                "sessions are expired or revoked. Selecting `all` also revokes the "
                "operator's current browser session. The response is the number of "
                "deleted sessions."
            ),
            response_description="Number of browser sessions deleted.",
            responses=database_busy
            | app_error_responses(
                UnauthorizedError,
                BrowserSessionInvalidError,
                ForbiddenOperationError,
                *CSRF_ERRORS,
                descriptions={
                    401: "Authentication is missing or invalid.",
                    403: (
                        "Server-operator authority or sessions:write is missing, or a"
                        " browser-session request lacks valid CSRF proof."
                    ),
                },
            ),
        )
