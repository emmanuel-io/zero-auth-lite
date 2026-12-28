"""Check the local resource identifier profile without network access."""

import pytest
from app.oauth2.resources.uris import canonical_resource_uri


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("HTTPS://API.Example:443/Mcp/", "https://api.example:443/Mcp/"),
        ("https://[::1]:8443/path", "https://[::1]:8443/path"),
        ("https://api.example", "https://api.example"),
    ],
)
def test_canonical_resource_uri(uri: str, expected: str) -> None:
    """Preserve path, slash and port distinctions."""
    assert canonical_resource_uri(uri) == expected


@pytest.mark.parametrize(
    "uri",
    [
        "",
        "relative",
        "http://api.example",
        "https://",
        "https://user@api.example",
        "https://api.example/#",
        "https://api.example?",
        "https://api.example:0",
        "https://api.example:65536",
        "https://api.example:",
        "https://api.example/a b",
        "https://api.example/%2e.",
        "https://api.example/%2F",
        "https://api.example/%",
        "https://api.example/../x",
        "https://a.example/\n",
        "https://bad_host.example",
        "https://[::1]suffix/",
        "https://[::1%25zone]/",
        "https://api.example/" + "x" * 1024,
    ],
)
def test_invalid_resource_uri(uri: str) -> None:
    """Reject ambiguous or malformed targets before policy lookup."""
    with pytest.raises(ValueError, match=r".+"):
        canonical_resource_uri(uri)
