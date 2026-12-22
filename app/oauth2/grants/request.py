"""Validated inputs grouped by the token grant that consumes them."""

from dataclasses import dataclass
from typing import ClassVar

from app.oauth2.grants.types import OAuth2GrantType


@dataclass(frozen=True, slots=True, kw_only=True)
class RefreshTokenGrantRequest:
    """Refresh token and any requested scope or client credentials."""

    grant_type: ClassVar[OAuth2GrantType] = OAuth2GrantType.REFRESH_TOKEN
    refresh_token: str
    client_id: str | None = None
    client_secret: str | None = None
    scope: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationCodeGrantRequest:
    """Authorization code, callback URI, verifier and client credentials."""

    grant_type: ClassVar[OAuth2GrantType] = OAuth2GrantType.AUTHORIZATION_CODE
    code: str
    redirect_uri: str
    code_verifier: str
    client_id: str | None = None
    client_secret: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ClientCredentialsGrantRequest:
    """Client credentials and the requested scope."""

    grant_type: ClassVar[OAuth2GrantType] = OAuth2GrantType.CLIENT_CREDENTIALS
    client_id: str | None = None
    client_secret: str | None = None
    scope: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceCodeGrantRequest:
    """Device code and any client credentials supplied by the device."""

    grant_type: ClassVar[OAuth2GrantType] = OAuth2GrantType.DEVICE_CODE
    device_code: str
    client_id: str | None = None
    client_secret: str | None = None


type GrantRequest = (
    RefreshTokenGrantRequest
    | AuthorizationCodeGrantRequest
    | ClientCredentialsGrantRequest
    | DeviceCodeGrantRequest
)
