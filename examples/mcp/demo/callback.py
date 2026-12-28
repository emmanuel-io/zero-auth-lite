"""Validate the public test client's authorization response before code exchange."""

from urllib.parse import parse_qs, urlsplit


def callback_code(location, state, *, issuer, callback):
    """Reject an unexpected callback, issuer or state before exchanging a code."""
    url = urlsplit(location)
    fields = parse_qs(url.query, keep_blank_values=True)
    if (
        url._replace(query="").geturl() != callback
        or fields.get("iss") != [issuer]
        or fields.get("state") != [state]
        or len(fields.get("code", [])) != 1
        or not fields["code"][0]
        or "error" in fields
    ):
        raise ValueError("Invalid OAuth callback")
    return fields["code"][0]
