"""Issuer-derived public URL helpers for OAuth2 and OpenID Connect."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import SplitResult, unquote, urlsplit

from pydantic import AnyHttpUrl


if TYPE_CHECKING:
    from fastapi import Request


_HTTP_URI = re.compile(
    r"https?://(?:[a-z0-9.-]+|\[[a-f0-9:.]+\])(?::[0-9]+)?"
    r"(?:[/?](?:[a-z0-9._~!$&'()*+,;=:@/?-]|%[0-9a-f]{2})*)?",
    re.ASCII | re.IGNORECASE,
)
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_MAX_HOST_LENGTH = 253
_UNSAFE_ROUTE_CHAR = re.compile(r"[\x00-\x1f\x7f{}\\]")


def parse_http_uri(value: str) -> SplitResult:
    """Validate the original spelling before any URL library can normalize it."""
    message = "Expected an absolute HTTP(S) URL with a valid hostname and port"
    if not _HTTP_URI.fullmatch(value):
        raise ValueError(message)
    parsed = urlsplit(value)
    host = parsed.hostname
    if not host or parsed.port == 0:
        raise ValueError(message)
    # Reject browser-specific numeric aliases and malformed DNS labels. IPv6
    # literals have their own syntax and can have several equivalent spellings.
    checked = AnyHttpUrl(value)
    if ":" not in host and (
        checked.host != host
        or len(host) > _MAX_HOST_LENGTH
        or not all(
            _DNS_LABEL.fullmatch(label) for label in host.removesuffix(".").split(".")
        )
    ):
        raise ValueError(message)
    return parsed


def issuer_path(issuer: str) -> str:
    """Match the decoded ASGI path while retaining the original issuer identity."""
    path = unquote(urlsplit(issuer).path, errors="strict")
    if _UNSAFE_ROUTE_CHAR.search(path) or any(
        part in {".", ".."} for part in path.split("/")
    ):
        msg = "issuer path must be safe for a literal discovery route"
        raise ValueError(msg)
    return path.rstrip("/")


def authorization_server_metadata_path(issuer: str) -> str:
    """Derive the RFC 8414 authorization-server metadata path."""
    return f"/.well-known/oauth-authorization-server{issuer_path(issuer)}"


def openid_configuration_path(issuer: str) -> str:
    """Derive the OpenID Connect discovery path."""
    return f"{issuer_path(issuer)}/.well-known/openid-configuration"


def public_route_url(request: Request, *, issuer: str, route_name: str) -> str:
    """Return a named application route on the configured issuer origin."""
    origin = urlsplit(issuer)
    path = request.app.url_path_for(route_name)
    return f"{origin.scheme}://{origin.netloc}{path}"
