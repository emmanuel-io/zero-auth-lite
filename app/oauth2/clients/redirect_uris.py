"""Validation rules for registered OAuth2 redirect URIs."""

from urllib.parse import unquote_plus

from app.oauth2.clients.management.errors import OAuth2ClientManagementErrorReason
from app.oauth2.urls import parse_http_uri


LOOPBACK_REDIRECT_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
RESERVED_RESPONSE_PARAMETERS = frozenset(
    {"code", "state", "iss", "error", "error_description", "error_uri"}
)


def validate_redirect_uri(redirect_uri: str) -> None:
    """Validate a callback without changing the registered string."""
    if "#" in redirect_uri:
        raise ValueError(
            OAuth2ClientManagementErrorReason.REDIRECT_URI_FRAGMENT_NOT_ALLOWED
        )
    try:
        parsed_uri = parse_http_uri(redirect_uri)
    except ValueError as exc:
        raise ValueError(
            OAuth2ClientManagementErrorReason.REDIRECT_URI_INVALID
        ) from exc
    # Check every name, including bare keys and encoded duplicates. Split
    # before decoding so encoded separators in legitimate values stay intact.
    for pair in parsed_uri.query.replace(";", "&").split("&"):
        name = unquote_plus(pair.partition("=")[0])
        if name in RESERVED_RESPONSE_PARAMETERS:
            raise ValueError(
                OAuth2ClientManagementErrorReason.REDIRECT_URI_RESERVED_PARAMETER
            )
    if parsed_uri.scheme == "https":
        return
    if parsed_uri.hostname in LOOPBACK_REDIRECT_HOSTS:
        return
    raise ValueError(OAuth2ClientManagementErrorReason.REDIRECT_URI_HTTPS_REQUIRED)


def validate_redirect_uris(redirect_uris: list[str]) -> list[str]:
    """Validate and preserve a list of registered redirect URIs."""
    if len(redirect_uris) != len(set(redirect_uris)):
        raise ValueError(OAuth2ClientManagementErrorReason.DUPLICATE_VALUES_NOT_ALLOWED)
    for redirect_uri in redirect_uris:
        validate_redirect_uri(redirect_uri)
    return redirect_uris


def is_registered_redirect_uri(redirect_uri: str, registered: list[str] | None) -> bool:
    """Require an exact match and reject incompatible legacy registrations."""
    if redirect_uri not in (registered or []):
        return False
    try:
        validate_redirect_uri(redirect_uri)
    except ValueError:
        return False
    return True
