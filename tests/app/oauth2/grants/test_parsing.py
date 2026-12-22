"""Tests for expected and unexpected OAuth2 grant parsing failures."""

import pytest
from app.oauth2.errors import OAuth2ProtocolError

from app.oauth2.grants import parsing


pytestmark = pytest.mark.unit


def test_token_grant_missing_required_field_becomes_invalid_request() -> None:
    """Require the refresh token once the transport has selected the grant."""
    with pytest.raises(OAuth2ProtocolError) as exc_info:
        parsing.parse_token_grant(parsing.TokenRequestForm(grant_type="refresh_token"))

    assert exc_info.value.error == "invalid_request"


def test_token_grant_unexpected_error_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Do not disguise an internal grant-construction regression as client input."""

    def fail(**_fields: object) -> None:
        msg = "grant parser regression"
        raise RuntimeError(msg)

    monkeypatch.setattr(parsing, "RefreshTokenGrantRequest", fail)

    sample = "refresh-token"
    with pytest.raises(RuntimeError, match="grant parser regression"):
        parsing.parse_token_grant(
            parsing.TokenRequestForm(grant_type="refresh_token", refresh_token=sample)
        )
