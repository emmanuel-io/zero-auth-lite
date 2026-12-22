"""Explicit parsing helpers for supported OAuth2 token grants."""

from typing import Annotated

from fastapi import status
from pydantic import BaseModel, ConfigDict, Field

from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import OAuth2ProtocolError
from app.oauth2.grants.request import (
    AuthorizationCodeGrantRequest,
    ClientCredentialsGrantRequest,
    DeviceCodeGrantRequest,
    GrantRequest,
    RefreshTokenGrantRequest,
)
from app.oauth2.grants.types import OAuth2GrantType
from app.oauth2.specs import OAuth2Specs


class TokenRequestForm(BaseModel):
    """Typed raw form shared by all supported token grants."""

    model_config = ConfigDict(extra="ignore")

    grant_type: OAuth2GrantType
    code: Annotated[
        str | None, Field(max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ] = None
    redirect_uri: Annotated[
        str | None, Field(max_length=OAuth2Specs.REDIRECT_URI_LENGTH_MAX)
    ] = None
    code_verifier: Annotated[
        str | None, Field(max_length=OAuth2Specs.CODE_VERIFIER_LENGTH_MAX)
    ] = None
    refresh_token: Annotated[
        str | None, Field(max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ] = None
    device_code: Annotated[
        str | None, Field(max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ] = None
    scope: Annotated[
        str | None, Field(max_length=OAuth2Specs.SCOPE_LIST_LENGTH_MAX)
    ] = None
    client_id: Annotated[
        str | None, Field(max_length=OAuth2Specs.CLIENT_ID_LENGTH_MAX)
    ] = None
    client_secret: Annotated[
        str | None, Field(max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ] = None


def _require_text(value: str | None, key: str) -> str:
    """Require a grant field that is optional on the shared HTTP form."""
    if not value:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INVALID_REQUEST,
            status_code=status.HTTP_400_BAD_REQUEST,
            error_description=f"Missing required parameter: {key}.",
        )
    return value


def parse_token_grant(form: TokenRequestForm) -> GrantRequest:
    """Select the grant and require its fields after transport validation."""
    client_id = form.client_id or None
    client_secret = form.client_secret or None
    match form.grant_type:
        case OAuth2GrantType.AUTHORIZATION_CODE:
            return AuthorizationCodeGrantRequest(
                code=_require_text(form.code, "code"),
                redirect_uri=_require_text(form.redirect_uri, "redirect_uri"),
                code_verifier=_require_text(form.code_verifier, "code_verifier"),
                client_id=client_id,
                client_secret=client_secret,
            )
        case OAuth2GrantType.REFRESH_TOKEN:
            return RefreshTokenGrantRequest(
                refresh_token=_require_text(form.refresh_token, "refresh_token"),
                client_id=client_id,
                client_secret=client_secret,
                scope=form.scope or None,
            )
        case OAuth2GrantType.CLIENT_CREDENTIALS:
            return ClientCredentialsGrantRequest(
                client_id=client_id,
                client_secret=client_secret,
                scope=form.scope or None,
            )
        case OAuth2GrantType.DEVICE_CODE:
            return DeviceCodeGrantRequest(
                device_code=_require_text(form.device_code, "device_code"),
                client_id=client_id,
                client_secret=client_secret,
            )
        case _:
            raise OAuth2ProtocolError(error=OAuth2ErrorCode.UNSUPPORTED_GRANT_TYPE)
