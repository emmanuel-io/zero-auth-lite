"""Configuration rejection and verification-key startup boundaries."""

import base64

import pytest
from app.oauth2.settings import OAuth2Settings
from pydantic import ValidationError


pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "values",
    [
        {"issuer": "https://user:password@issuer.example"},
        {"issuer": "https://issuer.example?query=true"},
        {"issuer": "https://issuer.example#fragment"},
        {"issuer": "http:issuer.example"},
        {"issuer": "https://issuer.example?"},
        {"issuer": "https://issuer.example#"},
        {"issuer": "https://@issuer.example"},
        {"issuer": "https://issuer.example:"},
        {"issuer": "https://issuer.example:0"},
        {"issuer": "https://issuer.example:65536"},
        {"issuer": "https://issuer..example"},
        {"issuer": "https://-issuer.example"},
        {"issuer": "https://127.1"},
        {"issuer": "https://issuer.example/%"},
        {"issuer": "https://issuer.example/%xy"},
        {"issuer": "https://issuer.example/%2e%2e"},
        {"issuer": "https://issuer.example/%7Btenant%7D"},
        {"issuer": "https://issuer.example/%0A"},
        {"issuer": "https://issuer.example/%ff"},
        {"issuer": "https://issuer.example/a b"},
        {"issuer": "https://issuer.example/a\\b"},
        {"issuer": " https://issuer.example"},
        {"issuer": "https://issuer.example\n"},
        {"oidc_enabled": True, "jwks_enabled": False},
        {"signing_key_id": None},
        {
            "previous_public_keys": [
                {"kid": "local-dev-key", "signing_public_key_b64": "unused"}
            ]
        },
        {"authorization_code_enabled": False},
        {
            "authorization_code_enabled": False,
            "device_code_enabled": False,
            "oidc_enabled": False,
        },
    ],
)
def test_invalid_protocol_configuration_is_rejected(values: dict[str, object]) -> None:
    """Reject ambiguous issuers and incompatible publication or grant policies."""
    with pytest.raises(ValidationError):
        OAuth2Settings(**values)


@pytest.mark.parametrize(
    "issuer",
    [
        "https://Auth.Example:443",
        "https://auth.example/",
        "https://auth.example:8443/tenant/%7eName/%2F/",
        "https://[2001:DB8::1]:443/issuer",
        "http://localhost:8000",
    ],
)
def test_issuer_identity_preserves_exact_spelling(issuer: str) -> None:
    """Keep the original URI for protocol identity after validating its components."""
    settings = OAuth2Settings(issuer=issuer)
    assert settings.issuer == issuer
    assert settings.authorization_response_iss_parameter_supported is issuer.startswith(
        "https:"
    )


@pytest.mark.parametrize(
    "field", ["signing_private_key_b64", "signing_public_key_b64", "signing_key_id"]
)
def test_enabled_protocol_requires_complete_startup_key_material(field: str) -> None:
    """Section snapshots remain inspectable, but incomplete servers cannot start."""
    values = {"oidc_enabled": False, "jwks_enabled": False, field: None}
    settings = OAuth2Settings(**values)
    with pytest.raises(ValueError, match=field):
        settings.validate_startup_key_material()


@pytest.mark.parametrize("value", ["not base64!", base64.b64encode(b"short").decode()])
@pytest.mark.parametrize("field", ["signing_private_key_b64", "signing_public_key_b64"])
def test_startup_rejects_malformed_or_wrong_length_keys(field: str, value: str) -> None:
    """Surface actionable configuration errors before token traffic begins."""
    settings = OAuth2Settings(**{field: value})
    with pytest.raises(ValueError, match=field):
        settings.validate_startup_key_material()


def test_previous_verification_keys_are_validated_at_startup() -> None:
    """Validate every retained key, including keys after the first entry."""
    settings = OAuth2Settings(
        previous_public_keys=[
            {
                "kid": "previous-good",
                "signing_public_key_b64": OAuth2Settings().signing_public_key_b64,
            },
            {
                "kid": "previous-bad",
                "signing_public_key_b64": base64.b64encode(b"short").decode(),
            },
        ]
    )
    with pytest.raises(ValueError, match=r"previous_public_keys\[previous-bad\]"):
        settings.validate_startup_key_material()
