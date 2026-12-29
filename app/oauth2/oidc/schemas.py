"""Pydantic schemas for OpenID Connect routes."""

from typing import NotRequired, TypedDict

from pydantic import BaseModel, Field, UUID4

from app.core.types import EmailValue
from app.oauth2.schemas import MetadataUrl


class UserInfoResponse(TypedDict):
    """OIDC UserInfo response."""

    sub: UUID4
    email: NotRequired[EmailValue]
    email_verified: NotRequired[bool]
    name: NotRequired[str]
    given_name: NotRequired[str]
    family_name: NotRequired[str]


class OpenIDProviderMetadata(BaseModel):
    """Typed OpenID Connect discovery metadata."""

    issuer: MetadataUrl
    authorization_response_iss_parameter_supported: bool = Field(
        default=False, exclude_if=lambda value: not value
    )
    authorization_endpoint: MetadataUrl
    token_endpoint: MetadataUrl
    userinfo_endpoint: MetadataUrl
    jwks_uri: MetadataUrl
    response_types_supported: list[str]
    grant_types_supported: list[str]
    token_endpoint_auth_methods_supported: list[str]
    subject_types_supported: list[str]
    id_token_signing_alg_values_supported: list[str]
    scopes_supported: list[str]
    claims_supported: list[str]
    code_challenge_methods_supported: list[str]
