"""Online resource authorization using the independent MCP example's HTTP flow."""

import logging
import re
import ssl
import time
from contextvars import ContextVar
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

import httpx2

from app.oauth2.schemas import TokenIntrospectionResponse
from app.oauth2.scopes import SCOPE_NAME_PATTERN
from app.oauth2.urls import authorization_server_metadata_path
from app.settings.mcp_server import MCPServerSettings


logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Principal:
    """Verified public identities and authority for one request."""

    subject: UUID
    organization: UUID
    client_id: UUID
    scopes: frozenset[str]


current = ContextVar[Principal]("mcp_principal")


def _identifier(value: str | None) -> UUID:
    """Accept the canonical public identifier spelling only."""
    if value is not None and str(UUID(value)) == value:
        return UUID(value)
    msg = "Invalid public identifier"
    raise ValueError(msg)


def principal(
    claims: TokenIntrospectionResponse, issuer: str, resource: str, now: float
) -> Principal:
    """Accept only a live user access token for this exact resource."""
    if (
        not claims.active
        or claims.iss != issuer
        or claims.aud != resource
        or claims.resource != resource
        or claims.token_type != "bearer"  # noqa: S105
        or claims.exp is None
        or claims.exp <= now
        or (claims.iat is not None and claims.iat > now)
        or (claims.nbf is not None and claims.nbf > now)
        or claims.scope is None
    ):
        msg = "Inactive or incompatible grant"
        raise ValueError(msg)
    scopes = claims.scope.split(" ") if claims.scope else []
    if any(not re.fullmatch(SCOPE_NAME_PATTERN, scope) for scope in scopes):
        msg = "Malformed scope"
        raise ValueError(msg)
    return Principal(
        _identifier(claims.sub),
        _identifier(claims.organization),
        _identifier(claims.client_id),
        frozenset(scopes),
    )


async def verify(
    token: str, issuer: str, resource: str, settings: MCPServerSettings
) -> Principal | None:
    """Discover the issuer and introspect on every request without caching."""
    client_id = settings.inspector_client_id
    secret = settings.inspector_client_secret
    if client_id is None or not secret:
        return None
    origin = urlsplit(issuer)
    discovery = f"https://{origin.netloc}{authorization_server_metadata_path(issuer)}"
    try:
        async with httpx2.AsyncClient(
            verify=ssl.create_default_context(cafile=settings.ca_file),
            trust_env=False,
            timeout=5,
            follow_redirects=False,
        ) as client:
            metadata = (await client.get(discovery)).raise_for_status().json()
            endpoint = urlsplit(metadata["introspection_endpoint"])
            if (
                metadata["issuer"] != issuer
                or endpoint.scheme != "https"
                or endpoint.netloc != origin.netloc
                or endpoint.fragment
                or endpoint.query
            ):
                return None
            response = await client.post(
                metadata["introspection_endpoint"],
                auth=(str(client_id), secret.get_secret_value()),
                data={"token": token, "token_type_hint": "access_token"},
            )
            claims = TokenIntrospectionResponse.model_validate(
                response.raise_for_status().json(), strict=True
            )
            return principal(claims, issuer, resource, time.time())
    except (
        httpx2.HTTPError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        RecursionError,
    ):
        # Exception messages can contain credentials or untrusted response data.
        logger.warning("MCP Server bearer verification failed")
        return None
