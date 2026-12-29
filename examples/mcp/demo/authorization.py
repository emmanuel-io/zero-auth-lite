"""Check a resource-bound user grant through the issuer's public HTTP API."""

import base64
import json
import logging
import os
import re
import ssl
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

import httpx2
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import OKPKey

logger = logging.getLogger("mcp-demo")
SCOPES = ("data:read", "data:write")
SCOPE_LIST = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+(?: [\x21\x23-\x5b\x5d-\x7e]+)*")


@dataclass(frozen=True)
class Settings:
    """Trusted values are supplied by the operator before any token arrives."""

    issuer: str
    resource: str
    mode: Literal["local", "online"]
    inspector: tuple[str, str] | None = field(default=None, repr=False)
    ca_file: str | None = None

    def __post_init__(self):
        for value in (self.issuer, self.resource):
            url = urlsplit(value)
            if (
                url.scheme != "https"
                or not url.hostname
                or url.username is not None
                or url.port == 0
                or not re.fullmatch(
                    r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9._~/-]*)?", value
                )
                or set(url.path.split("/")) & {".", ".."}
            ):
                raise ValueError("Expected a simple absolute HTTPS URL")
        target = urlsplit(self.resource)
        if (
            not target.path
            or target.path.endswith("/")
            or "//" in target.path
            or target.netloc != target.netloc.lower()
        ):
            raise ValueError("Use the registered lowercase host and exact MCP path")
        if self.mode not in ("local", "online"):
            raise ValueError("MCP_MODE must be local or online")
        if self.mode == "online" and not (self.inspector and all(self.inspector)):
            raise ValueError("Online mode requires dedicated inspector credentials")
        if self.mode == "local" and self.inspector is not None:
            raise ValueError("Local mode requires only public keys")

    @classmethod
    def from_env(cls):
        mode = os.environ["MCP_MODE"]
        inspector = None
        if mode == "online":
            credentials = json.loads(Path(os.environ["MCP_INSPECTOR_FILE"]).read_text())
            inspector = (credentials["client_id"], credentials["client_secret"])
        return cls(
            os.environ["MCP_ISSUER"],
            os.environ["MCP_RESOURCE"],
            mode,
            inspector,
            os.getenv("MCP_CA_FILE"),
        )

    @property
    def metadata_url(self):
        target = urlsplit(self.resource)
        return (
            f"https://{target.netloc}/.well-known/oauth-protected-resource{target.path}"
        )

    def tls(self):
        return ssl.create_default_context(cafile=self.ca_file)


@dataclass(frozen=True)
class Principal:
    """Only verified identifiers and permissions reach the tools."""

    subject: str
    organization: str
    scopes: frozenset[str]
    client_id: str


def _identifier(value: object) -> str:
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError("Invalid identifier")
    return value


def principal(claims: dict, settings: Settings, now: float) -> Principal:
    """Apply the same identity, recipient and expiry rules in both modes."""
    if claims["iss"] != settings.issuer or claims["aud"] != settings.resource:
        raise ValueError("Wrong issuer or recipient")
    if type(claims["exp"]) is not int or claims["exp"] <= now:
        raise ValueError("Invalid expiry")
    if claims.get("principal_type", "user") != "user":
        raise ValueError("Expected user authority")
    client_id = _identifier(claims["client_id"])
    if settings.mode == "online" and (
        claims["active"] is not True
        or claims["resource"] != settings.resource
        or claims["token_type"].lower() != "bearer"
    ):
        raise ValueError("Inactive or incompatible grant")
    for name in ("iat", "nbf"):
        if (name in claims or settings.mode == "local") and (
            type(claims[name]) is not int or claims[name] > now
        ):
            raise ValueError("Invalid temporal claim")
    scope = claims["scope"]
    if not isinstance(scope, str) or (scope and not SCOPE_LIST.fullmatch(scope)):
        raise ValueError("Missing or malformed scope")
    return Principal(
        _identifier(claims["sub"]),
        _identifier(claims["organization"]),
        frozenset(scope.split()),
        client_id,
    )


def signed_claims(token: str, keys: list[dict]) -> dict:
    """Select a public Ed25519 key by kid and verify the compact JWS."""
    header = jwt_header(token)
    if header["typ"] != "at+jwt" or header["alg"] != "Ed25519":
        raise ValueError("Expected an Ed25519 access token")
    kid = header["kid"]
    if not isinstance(kid, str) or not kid:
        raise ValueError("Missing key identifier")
    matches = [key for key in keys if key["kid"] == kid]
    if len(matches) != 1:
        raise ValueError("Unknown or ambiguous key")
    key = matches[0]
    if (
        key["kty"] != "OKP"
        or key["crv"] != "Ed25519"
        or key["alg"] != "Ed25519"
        or key["use"] != "sig"
        or "d" in key
    ):
        raise ValueError("Unexpected signing key")
    public_key = OKPKey.import_key(key)
    verified = jwt.decode(token, public_key, algorithms=["Ed25519"])
    return verified.claims


def jwt_header(token: str) -> dict:
    """Use the unverified header solely to select a key from the trusted JWKS."""
    encoded, _, _ = token.split(".")
    return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))


async def discover(client: httpx2.AsyncClient, issuer: str) -> dict:
    """Use RFC 8414 discovery and pin issuer and endpoints to the configured origin."""
    url = urlsplit(issuer)
    origin = f"https://{url.netloc}"
    path = "/.well-known/oauth-authorization-server" + url.path.rstrip("/")
    document = (await client.get(origin + path)).raise_for_status().json()
    if document["issuer"] != issuer:
        raise ValueError("Unexpected authorization server")
    for name in ("jwks_uri", "introspection_endpoint"):
        if name in document:
            endpoint = urlsplit(document[name])
            if (
                endpoint.scheme != "https"
                or endpoint.netloc != url.netloc
                or endpoint.fragment
                or endpoint.query
            ):
                raise ValueError("Unexpected endpoint origin")
    return document


async def verify(token: str, settings: Settings) -> Principal | None:
    """Check each request. An unavailable or malformed authority fails closed."""
    try:
        async with httpx2.AsyncClient(
            verify=settings.tls(), trust_env=False, timeout=5, follow_redirects=False
        ) as client:
            metadata = await discover(client, settings.issuer)
            if settings.mode == "local":
                response = await client.get(metadata["jwks_uri"])
                keys = response.raise_for_status().json()["keys"]
                claims = signed_claims(token, keys)
            else:
                response = await client.post(
                    metadata["introspection_endpoint"],
                    auth=settings.inspector,
                    data={"token": token, "token_type_hint": "access_token"},
                )
                claims = response.raise_for_status().json()
            return principal(claims, settings, time.time())
    except (
        httpx2.HTTPError,
        JoseError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        RecursionError,
    ):
        # Exception messages can contain credentials, tokens or remotely supplied data.
        logger.warning("Bearer verification failed in %s mode", settings.mode)
        return None
