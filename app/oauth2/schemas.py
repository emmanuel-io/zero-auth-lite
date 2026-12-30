"""Pydantic schemas for OAuth2 and OpenID Connect routes."""

from typing import Annotated, Literal

from pydantic import AnyUrl, BaseModel, Field

from app.oauth2.error_codes import OAuth2ErrorCode


# Discovery uses validated configuration and named routes. Keep their original
# spelling, including explicit default ports and the case of the public host.
MetadataUrl = Annotated[str, Field(json_schema_extra={"format": "uri"})]


class OAuth2ErrorResponse(BaseModel):
    """RFC-style OAuth2 error response."""

    error: OAuth2ErrorCode
    error_description: str | None = None
    error_uri: AnyUrl | None = None


class OAuth2TokenResponse(BaseModel):
    """Access-token response with optional refresh and OpenID Connect tokens."""

    access_token: Annotated[str, Field(description="Signed JWT access token")]
    scope: str | None = Field(default=None, exclude_if=lambda value: value is None)
    refresh_token: Annotated[
        str | None,
        Field(description="Opaque refresh token"),
    ] = None
    id_token: Annotated[
        str | None,
        Field(description="OIDC ID token when openid scope is requested"),
    ] = None
    token_type: Annotated[
        Literal["bearer"],
        Field(description="Token type (always bearer)"),
    ] = "bearer"  # noqa: S105

    expires_in: Annotated[
        int,
        Field(
            description="Time in seconds until the access token expires",
            gt=0,
        ),
    ]

    model_config = {
        "json_schema_extra": {
            "example": {
                "access_token": "eyJhbGciOiJFZDI1NTE5IiwidHlwIjoiSldUIn0…",
                "refresh_token": "def50200b…",
                "token_type": "bearer",
                "expires_in": 900,
            }
        }
    }


class TokenIntrospectionResponse(BaseModel):
    """RFC 7662-style token introspection response."""

    active: bool
    scope: str | None = None
    client_id: str | None = None
    token_type: Literal["bearer"] | None = None
    exp: int | None = None
    iat: int | None = None
    nbf: int | None = None
    sub: str | None = None
    aud: str | list[str] | None = None
    resource: str | None = None
    organization: str | None = None
    iss: str | None = None
    jti: str | None = None


class DeviceAuthorizationResponse(BaseModel):
    """OAuth2 device authorization response."""

    device_code: str
    user_code: str
    verification_uri: AnyUrl
    verification_uri_complete: AnyUrl
    expires_in: Annotated[int, Field(gt=0)]
    interval: Annotated[int, Field(gt=0)]


class OAuth2AuthorizationServerMetadata(BaseModel):
    """Typed OAuth2 authorization server metadata."""

    issuer: MetadataUrl
    authorization_response_iss_parameter_supported: bool = Field(
        default=False, exclude_if=lambda value: not value
    )
    registration_endpoint: MetadataUrl | None = None
    authorization_endpoint: MetadataUrl | None = None
    token_endpoint: MetadataUrl | None = None
    revocation_endpoint: MetadataUrl | None = None
    introspection_endpoint: MetadataUrl | None = None
    jwks_uri: MetadataUrl | None = None
    device_authorization_endpoint: MetadataUrl | None = None
    response_types_supported: list[str]
    grant_types_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    revocation_endpoint_auth_methods_supported: list[str]
    introspection_endpoint_auth_methods_supported: list[str]
    code_challenge_methods_supported: list[str]
