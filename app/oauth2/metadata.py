"""OAuth2 authorization server metadata route factory."""

from fastapi import Request

from app.oauth2.grants.types import OAuth2GrantType
from app.oauth2.schemas import OAuth2AuthorizationServerMetadata
from app.oauth2.settings import OAuth2Settings
from app.oauth2.urls import public_route_url
from app.settings.dependencies import SettingsDep


def token_endpoint_auth_methods_supported(settings: OAuth2Settings) -> list[str]:
    """Return token endpoint authentication methods enabled by settings."""
    public_client_grant_enabled = any(
        settings.is_grant_enabled(grant_type)
        for grant_type in (
            OAuth2GrantType.AUTHORIZATION_CODE,
            OAuth2GrantType.REFRESH_TOKEN,
            OAuth2GrantType.DEVICE_CODE,
        )
    )
    methods = ["client_secret_basic"]
    if settings.allow_client_secret_post:
        methods.append("client_secret_post")
    if public_client_grant_enabled:
        methods.append("none")
    return methods


def enabled_grant_types_supported(settings: OAuth2Settings) -> list[str]:
    """Return enabled OAuth2 grant identifiers in deterministic order."""
    return [grant_type.value for grant_type in sorted(settings.enabled_grants())]


def _build_metadata(
    request: Request,
    root: SettingsDep,
) -> OAuth2AuthorizationServerMetadata:
    """Build one typed metadata response."""
    settings = root.oauth2
    grant_types_supported = enabled_grant_types_supported(settings)
    authorization_code_enabled = settings.is_grant_enabled(
        OAuth2GrantType.AUTHORIZATION_CODE
    )
    token_endpoint_enabled = bool(grant_types_supported)
    token_endpoint_auth_methods = token_endpoint_auth_methods_supported(settings)
    return OAuth2AuthorizationServerMetadata(
        issuer=settings.issuer,
        authorization_response_iss_parameter_supported=(
            settings.authorization_response_iss_parameter_supported
        ),
        registration_endpoint=(
            public_route_url(
                request, issuer=settings.issuer, route_name="register_mcp_client"
            )
            if root.mcp_server.dcr_enabled
            else None
        ),
        authorization_endpoint=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="authorize",
            )
            if authorization_code_enabled
            else None
        ),
        token_endpoint=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="issue_token",
            )
            if token_endpoint_enabled
            else None
        ),
        revocation_endpoint=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="revoke_token",
            )
            if token_endpoint_enabled
            else None
        ),
        introspection_endpoint=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="introspect_token",
            )
            if token_endpoint_enabled
            else None
        ),
        response_types_supported=["code"] if authorization_code_enabled else [],
        grant_types_supported=grant_types_supported,
        token_endpoint_auth_methods_supported=(token_endpoint_auth_methods)
        if token_endpoint_enabled
        else [],
        revocation_endpoint_auth_methods_supported=(
            ["client_secret_basic", "client_secret_post", "none"]
            if settings.allow_client_secret_post
            else ["client_secret_basic", "none"]
        )
        if token_endpoint_enabled
        else [],
        introspection_endpoint_auth_methods_supported=(
            ["client_secret_basic", "client_secret_post"]
            if settings.allow_client_secret_post
            else ["client_secret_basic"]
        )
        if token_endpoint_enabled
        else [],
        code_challenge_methods_supported=(
            ["S256"] if authorization_code_enabled else []
        ),
        device_authorization_endpoint=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="device_authorization",
            )
            if settings.is_grant_enabled(OAuth2GrantType.DEVICE_CODE)
            else None
        ),
        jwks_uri=(
            public_route_url(
                request,
                issuer=settings.issuer,
                route_name="jwks",
            )
            if settings.jwks_enabled
            else None
        ),
    )


async def oauth_authorization_server_metadata(
    request: Request,
    settings: SettingsDep,
) -> OAuth2AuthorizationServerMetadata:
    """Return OAuth2 Authorization Server Metadata."""
    return _build_metadata(request, settings)
