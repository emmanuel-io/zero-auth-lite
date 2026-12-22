"""Optional OpenID Connect protocol endpoints."""

from typing import Annotated, Any

from fastapi import (
    Depends,
    Request,
    Response,
    Security,
    status,
)
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.dependencies import DbSessionDep
from app.identity.dtos import IdentityDTO
from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import (
    OAuth2AccessTokenInvalidError,
    OAuth2ProtocolError,
    OAuth2TokenSessionInvalidError,
    OIDCOpenIDScopeRequiredError,
)
from app.oauth2.metadata import (
    enabled_grant_types_supported,
    token_endpoint_auth_methods_supported,
)
from app.oauth2.oidc.claims import (
    OIDC_ID_TOKEN_SIGNING_ALGS_SUPPORTED,
    OIDC_SUBJECT_TYPES_SUPPORTED,
    OIDC_SUPPORTED_CLAIMS,
    OIDC_SUPPORTED_SCOPES,
)
from app.oauth2.oidc.schemas import OpenIDProviderMetadata, UserInfoResponse
from app.oauth2.oidc.userinfo import get_userinfo
from app.oauth2.principal_dependencies import OAuth2BearerPrincipalServiceDep
from app.oauth2.schemas import OAuth2ErrorResponse
from app.oauth2.settings import OAuth2Settings
from app.oauth2.signing.keys import get_verify_keys
from app.oauth2.urls import public_route_url
from app.security.openapi import bearer
from app.security.principals import OAuth2UserPrincipalContext
from app.settings.dependencies import OAuth2SettingsDep, SettingsDep


async def get_userinfo_context(
    bearer_principal_service: OAuth2BearerPrincipalServiceDep,
    settings: SettingsDep,
    credentials: Annotated[
        HTTPAuthorizationCredentials | None,
        Security(bearer),
    ],
) -> tuple[OAuth2UserPrincipalContext, IdentityDTO]:
    """Resolve one validated bearer principal and its current identity."""
    if credentials is None:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INVALID_TOKEN,
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return await bearer_principal_service.get_current_user_identity(
            access_token=credentials.credentials,
            key=get_verify_keys(settings.oauth2),
        )
    except (OAuth2AccessTokenInvalidError, OAuth2TokenSessionInvalidError) as exc:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INVALID_TOKEN,
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


UserInfoContextDep = Annotated[
    tuple[OAuth2UserPrincipalContext, IdentityDTO],
    Depends(get_userinfo_context),
]


USERINFO_ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: {
        "description": "Bearer token missing or invalid.",
        "model": OAuth2ErrorResponse,
        "headers": {
            "WWW-Authenticate": {
                "schema": {"type": "string"},
                "description": "Bearer authentication challenge.",
            }
        },
    },
    403: {
        "description": "The access token lacks the openid scope.",
        "model": OAuth2ErrorResponse,
        "headers": {
            "WWW-Authenticate": {
                "schema": {"type": "string"},
                "description": "Bearer challenge with the required scope.",
            }
        },
    },
}


async def openid_configuration(
    request: Request,
    settings: SettingsDep,
) -> OpenIDProviderMetadata:
    """Return OpenID Connect discovery metadata."""
    oauth2_settings = settings.oauth2
    grant_types_supported = enabled_grant_types_supported(oauth2_settings)
    return OpenIDProviderMetadata(
        issuer=oauth2_settings.issuer,
        authorization_endpoint=public_route_url(
            request,
            issuer=oauth2_settings.issuer,
            route_name="authorize",
        ),
        token_endpoint=public_route_url(
            request,
            issuer=oauth2_settings.issuer,
            route_name="issue_token",
        ),
        userinfo_endpoint=public_route_url(
            request,
            issuer=oauth2_settings.issuer,
            route_name="userinfo_get",
        ),
        response_types_supported=["code"],
        grant_types_supported=grant_types_supported,
        token_endpoint_auth_methods_supported=(
            token_endpoint_auth_methods_supported(oauth2_settings)
        ),
        subject_types_supported=OIDC_SUBJECT_TYPES_SUPPORTED,
        id_token_signing_alg_values_supported=OIDC_ID_TOKEN_SIGNING_ALGS_SUPPORTED,
        scopes_supported=OIDC_SUPPORTED_SCOPES,
        claims_supported=OIDC_SUPPORTED_CLAIMS,
        code_challenge_methods_supported=["S256"],
        jwks_uri=public_route_url(
            request,
            issuer=oauth2_settings.issuer,
            route_name="jwks",
        ),
    )


def _userinfo_headers(response: Response) -> None:
    """Apply cache headers for UserInfo responses."""
    response.headers["Cache-Control"] = "no-store"


async def _userinfo_response(
    *,
    response: Response,
    db_session: AsyncSession,
    oauth2_settings: OAuth2Settings,
    userinfo_ctx: tuple[OAuth2UserPrincipalContext, IdentityDTO],
) -> UserInfoResponse:
    """Return UserInfo while preserving Bearer error semantics."""
    _userinfo_headers(response)
    try:
        principal_ctx, identity = userinfo_ctx
        return await get_userinfo(
            db_session, oauth2_settings, principal_ctx=principal_ctx, identity=identity
        )
    except OIDCOpenIDScopeRequiredError as exc:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INSUFFICIENT_SCOPE,
            status_code=status.HTTP_403_FORBIDDEN,
            headers={"WWW-Authenticate": 'Bearer scope="openid"'},
        ) from exc
    except OAuth2TokenSessionInvalidError as exc:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INVALID_TOKEN,
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


async def userinfo_get(
    response: Response,
    db_session: DbSessionDep,
    oauth2_settings: OAuth2SettingsDep,
    userinfo_ctx: UserInfoContextDep,
) -> UserInfoResponse:
    """Return OIDC userinfo claims for the bearer access token."""
    return await _userinfo_response(
        response=response,
        db_session=db_session,
        oauth2_settings=oauth2_settings,
        userinfo_ctx=userinfo_ctx,
    )


async def userinfo_post(
    response: Response,
    db_session: DbSessionDep,
    oauth2_settings: OAuth2SettingsDep,
    userinfo_ctx: UserInfoContextDep,
) -> UserInfoResponse:
    """Return OIDC userinfo claims for POST callers."""
    return await _userinfo_response(
        response=response,
        db_session=db_session,
        oauth2_settings=oauth2_settings,
        userinfo_ctx=userinfo_ctx,
    )
