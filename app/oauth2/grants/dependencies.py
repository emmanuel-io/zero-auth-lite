"""Typed FastAPI extraction for shared OAuth2 token-grant inputs."""

from typing import Annotated

from fastapi import Depends, Form

from app.oauth2.grants.parsing import parse_token_grant, TokenRequestForm
from app.oauth2.grants.request import GrantRequest


async def get_token_grant_request(
    form: Annotated[TokenRequestForm, Form()],
) -> GrantRequest:
    """Convert the typed raw form into a grant-specific domain request."""
    return parse_token_grant(form)


TokenGrantRequestDep = Annotated[GrantRequest, Depends(get_token_grant_request)]
