"""Explicit helpers for configuring the test application."""

import base64
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from app.settings.root import Settings
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from pydantic import BaseModel


def app_settings(**overrides: object) -> Callable[[Any], Any]:
    """Parametrize a test with explicit application setting overrides."""
    return pytest.mark.parametrize(
        "settings_overrides",
        [overrides],
        indirect=True,
    )


def _with_model_updates(model: BaseModel, updates: dict[str, object]) -> BaseModel:
    """Return a validated immutable model with recursive section updates."""
    values = model.model_dump()
    for field_name, value in updates.items():
        current_value = getattr(model, field_name)
        updated_value = value
        if isinstance(current_value, BaseModel) and isinstance(value, dict):
            updated_value = _with_model_updates(current_value, value)
        values[field_name] = updated_value
    return type(model).model_validate(values)


def _raw_oauth2_key_pair_b64() -> tuple[str, str]:
    """Return a generated raw Ed25519 private/public key pair as base64 text."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(private_bytes).decode(),
        base64.b64encode(public_bytes).decode(),
    )


def configure_test_environment(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    """Set the common test profile with a private database and signing keys."""
    signing_private_key_b64, signing_public_key_b64 = _raw_oauth2_key_pair_b64()
    monkeypatch.setenv(
        "ZA_DB_PATH",
        str(db_path),
    )
    monkeypatch.setenv("ZA_OAUTH2__SIGNING_PRIVATE_KEY_B64", signing_private_key_b64)
    monkeypatch.setenv("ZA_OAUTH2__SIGNING_PUBLIC_KEY_B64", signing_public_key_b64)
    monkeypatch.setenv("ZA_OAUTH2__ISSUER", "https://issuer.test")
    monkeypatch.setenv("ZA_OAUTH2__ACCESS_TOKEN_AUDIENCE", "test-zero-auth-lite-api")
    monkeypatch.setenv("ZA_OAUTH2__SIGNING_KEY_ID", "test-key")
    monkeypatch.setenv("ZA_OAUTH2__JWKS_ENABLED", "true")
    monkeypatch.setenv("ZA_OAUTH2__OIDC_ENABLED", "true")
    monkeypatch.setenv("ZA_OAUTH2__ALLOW_CLIENT_SECRET_POST", "false")
    monkeypatch.setenv("ZA_OAUTH2__AUTHORIZATION_CODE_ENABLED", "true")
    monkeypatch.setenv("ZA_OAUTH2__REFRESH_TOKEN_ENABLED", "true")
    monkeypatch.setenv("ZA_OAUTH2__CLIENT_CREDENTIALS_ENABLED", "true")
    monkeypatch.setenv("ZA_OAUTH2__DEVICE_CODE_ENABLED", "true")
    monkeypatch.setenv(
        "ZA_OAUTH2__AUTHORIZATION_CODE_HASH_SECRET",
        "test-authorization-code-hash-secret-with-more-than-32-bytes",
    )
    monkeypatch.setenv(
        "ZA_OAUTH2__TOKEN_HASH_SECRET",
        "test-oauth2-token-hash-secret-with-more-than-32-bytes",
    )
    monkeypatch.setenv("ZA_BROWSER_SESSION__COOKIE_DOMAIN", "")
    monkeypatch.setenv("ZA_BROWSER_SESSION__COOKIE_SECURE", "false")
    monkeypatch.setenv(
        "ZA_BROWSER_SESSION__HASH_SECRET",
        "test-session-id-hash-secret-with-more-than-32-bytes",
    )
    monkeypatch.setenv("ZA_BROWSER_SESSION__CSRF__COOKIE_DOMAIN", "")
    monkeypatch.setenv("ZA_BROWSER_SESSION__CSRF__COOKIE_SECURE", "false")
    monkeypatch.setenv("ZA_MAIL__ENABLED", "false")
    monkeypatch.setenv(
        "ZA_UI__URLS__DEVICE_INTERACTION",
        "https://auth.zero-auth-lite.localhost:8443/oauth2/device/verify",
    )
    monkeypatch.delenv("ZA_BOOTSTRAP__OPERATOR_EMAIL", raising=False)
    monkeypatch.delenv("ZA_BOOTSTRAP__OPERATOR_PASSWORD", raising=False)


def build_test_settings(settings_overrides: dict[str, object]) -> Settings:
    """Load the selected profile and validate explicit nested overrides."""
    settings = Settings()
    if settings_overrides:
        section_updates = {
            section_name: (
                _with_model_updates(getattr(settings, section_name), values)
                if isinstance(getattr(settings, section_name), BaseModel)
                and isinstance(values, dict)
                else values
            )
            for section_name, values in settings_overrides.items()
        }
        settings = Settings.model_validate(
            {
                **settings.model_dump(),
                **section_updates,
            }
        )
    return settings


@pytest.fixture
def settings_overrides(request: pytest.FixtureRequest) -> dict[str, object]:
    """Return overrides supplied through the settings parametrization."""
    return getattr(request, "param", {})


@pytest.fixture
def test_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    settings_overrides: dict[str, object],
) -> Settings:
    """Build the base test profile for service and feature integration tests."""
    configure_test_environment(monkeypatch, tmp_path / "zero_auth.db")
    return build_test_settings(settings_overrides)
