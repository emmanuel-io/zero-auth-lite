"""Application security normalization handles optional and custom schemas."""

from copy import deepcopy
from typing import Any

import pytest
from app.http_paths import (
    API_V1_BROWSER_SESSION_CSRF_PATH,
    API_V1_BROWSER_SESSION_LOGIN_PATH,
    API_V1_BROWSER_SESSION_LOGOUT_PATH,
)
from app.oauth2.settings import OAuth2Settings
from app.security.openapi import configure_application_api_security
from app.settings.root import Settings


pytestmark = pytest.mark.unit
EXPECTED_CSRF_PARAMETER_COUNT = 2


@pytest.mark.parametrize(
    "path",
    [
        API_V1_BROWSER_SESSION_CSRF_PATH,
        API_V1_BROWSER_SESSION_LOGIN_PATH,
        API_V1_BROWSER_SESSION_LOGOUT_PATH,
    ],
)
@pytest.mark.parametrize("shape", [None, [], {"get": [], "post": []}])
def test_optional_session_operations_can_be_absent_or_non_operations(
    path: str, shape: object
) -> None:
    """Do not synthesize missing session operations while normalizing security."""
    schema = {"paths": {path: shape}}
    configure_application_api_security(schema, Settings())
    assert schema["paths"][path] == shape


def test_security_normalization_ignores_path_metadata_and_duplicate_choices() -> None:
    """Normalize valid requirements once while retaining unrelated metadata."""
    schema: dict[str, Any] = {
        "paths": {
            "/api/invalid": [],
            "/api/custom": {
                "summary": "Path metadata",
                "get": {
                    "security": [None, {}, {"HTTPBearer": ["read"]}, {"HTTPBearer": []}]
                },
            },
            "/oauth2/custom": {"get": {"security": [{"HTTPBearer": []}]}},
        }
    }
    configure_application_api_security(schema, Settings())
    assert schema["paths"]["/api/custom"]["get"]["security"] == [{"HTTPBearer": []}]
    first = deepcopy(schema)
    configure_application_api_security(schema, Settings())
    assert schema == first


def test_disabled_protocol_filters_malformed_and_optional_security_choices() -> None:
    """Remove disabled schemes without treating path metadata as an operation."""
    schema: dict[str, Any] = {
        "paths": {
            "/custom": {"summary": "Metadata", "get": {"security": "invalid"}},
            "/other": [],
            "/example": {
                "get": {
                    "security": [None, {}, {"HTTPBearer": []}, {"APIKeyCookie": []}]
                }
            },
        }
    }
    configure_application_api_security(
        schema, Settings(oauth2=OAuth2Settings.disabled())
    )
    assert schema["paths"]["/example"]["get"]["security"] == [{}, {"APIKeyCookie": []}]


def test_existing_login_csrf_parameters_are_not_duplicated() -> None:
    """Preserve a caller's existing session header and cookie documentation."""
    settings = Settings()
    existing = {"name": settings.browser_session.csrf.header_name, "in": "header"}
    schema: dict[str, Any] = {
        "paths": {
            API_V1_BROWSER_SESSION_LOGIN_PATH: {"post": {"parameters": [existing]}}
        }
    }
    configure_application_api_security(schema, settings)
    parameters = schema["paths"][API_V1_BROWSER_SESSION_LOGIN_PATH]["post"][
        "parameters"
    ]
    assert parameters.count(existing) == 1
    assert len(parameters) == EXPECTED_CSRF_PARAMETER_COUNT
