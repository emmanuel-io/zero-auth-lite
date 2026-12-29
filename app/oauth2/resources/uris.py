"""Local validation of protected resource identifiers."""

import re
from ipaddress import IPv6Address
from urllib.parse import urlsplit

from app.oauth2.specs import OAuth2Specs


_MAX_HOST_LENGTH = 253
_CONTROL_OR_SPACE = re.compile(r"[\x00-\x20\x7f]")
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_PATH = re.compile(r"(?:[a-zA-Z0-9._~!$&'()*+,;=:@/-]|%[0-9a-fA-F]{2})*")


def canonical_resource_uri(value: str) -> str:
    """Validate a narrow HTTPS profile and normalize only scheme and host.

    Raises:
        ValueError: If the identifier is outside this server's URI policy.
    """
    message = "Expected an absolute HTTPS resource URI without query or fragment."
    if (
        not value
        or len(value) > OAuth2Specs.RESOURCE_URI_LENGTH_MAX
        or not value.isascii()
        or _CONTROL_OR_SPACE.search(value)
        or "?" in value
        or "#" in value
    ):
        raise ValueError(message)
    uri = urlsplit(value)
    host = uri.hostname
    if (
        uri.scheme != "https"
        or not host
        or "@" in uri.netloc
        or uri.netloc.endswith(":")
    ):
        raise ValueError(message)
    if ":" in host:
        IPv6Address(host)
        if "%" in host or not uri.netloc.lower().startswith(f"[{host}]"):
            raise ValueError(message)
    elif (
        "[" in uri.netloc
        or len(host) > _MAX_HOST_LENGTH
        or not all(_HOST.fullmatch(label) for label in host.split("."))
    ):
        raise ValueError(message)
    if uri.port == 0 or not _PATH.fullmatch(uri.path):
        raise ValueError(message)
    for segment in uri.path.split("/"):
        decoded_dots = segment.lower().replace("%2e", ".")
        if (
            decoded_dots in {".", ".."}
            or "%2f" in decoded_dots
            or "%5c" in decoded_dots
        ):
            raise ValueError(message)
    return f"https://{uri.netloc.lower()}{uri.path}"
