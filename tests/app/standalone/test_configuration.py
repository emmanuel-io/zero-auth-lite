"""Verify standalone configuration selection and durable initialization."""

import os
import tomllib
from pathlib import Path
from stat import S_IMODE
from unittest.mock import patch

import pytest
from app.oauth2.signing.keys import get_signing_key, get_verify_key
from app.password.validation import validate_password
from app.settings.defaults import DEV_OAUTH2_PUBLIC_KEY_B64
from app.standalone.configuration import InitializationError, load_standalone_settings
from pydantic import ValidationError


PRIVATE_DIRECTORY_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


@pytest.fixture
def db_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Isolate file selection and settings from the checkout and caller's shell."""
    for name in tuple(os.environ):
        if name.startswith("ZA_"):
            monkeypatch.delenv(name)
    monkeypatch.chdir(tmp_path)
    database = tmp_path / "data" / "app.db"
    monkeypatch.setenv("ZA_DB_PATH", str(database))
    return database


def test_fresh_installation_and_retry(db_path: Path) -> None:
    """Publish a complete private TOML and reuse it even before migration."""
    settings, config = load_standalone_settings()
    assert config is not None
    assert config.parent.parent == db_path.parent
    assert S_IMODE(config.stat().st_mode) == PRIVATE_FILE_MODE
    assert S_IMODE(config.parent.stat().st_mode) == PRIVATE_DIRECTORY_MODE
    assert not db_path.exists()
    assert settings.db_path == db_path
    assert settings.oauth2.issuer == "http://localhost:8000"
    assert settings.browser_session.csrf.public_origin == "http://localhost:8000"
    assert not settings.browser_session.cookie_secure
    assert not settings.browser_session.csrf.cookie_secure
    assert settings.browser_session.cookie_domain == ""
    assert settings.browser_session.csrf.cookie_domain == ""
    assert settings.mail.provider == "capture"
    assert settings.ui.mail_reader_enabled
    assert settings.bootstrap.operator_email == "operator@example.com"
    assert settings.bootstrap.operator_password is not None
    validate_password(settings.bootstrap.operator_password.get_secret_value())

    oauth = settings.oauth2
    assert oauth.signing_public_key_b64 is not None
    assert oauth.signing_public_key_b64 != DEV_OAUTH2_PUBLIC_KEY_B64
    assert (
        get_signing_key(oauth.signing_private_key_b64).public_key().public_bytes_raw()
        == get_verify_key(oauth.signing_public_key_b64).public_bytes_raw()
    )
    secrets = (
        oauth.authorization_code_hash_secret,
        oauth.token_hash_secret,
        settings.browser_session.hash_secret,
        settings.identity_workflow.workflow_tokens.derivation_secret,
        settings.bootstrap.operator_password,
    )
    assert len({value.get_secret_value() for value in secrets}) == len(secrets)

    original = config.read_bytes()
    assert load_standalone_settings() == (settings, config)
    db_path.touch()
    assert load_standalone_settings() == (settings, config)
    assert config.read_bytes() == original
    assert "ZA_CONFIG_FILE" not in os.environ


def test_first_start_accepts_existing_overrides(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep environment precedence and persist the chosen bootstrap across retries."""
    chosen_password = 'Chosen1!"password\\'  # noqa: S105
    monkeypatch.setenv("ZA_BOOTSTRAP__OPERATOR_EMAIL", "chosen@example.com")
    monkeypatch.setenv("ZA_BOOTSTRAP__OPERATOR_PASSWORD", chosen_password)
    monkeypatch.setenv("ZA_UI__MAIL_READER_ENABLED", "false")
    settings, config = load_standalone_settings()
    assert config is not None
    assert not settings.ui.mail_reader_enabled
    assert settings.db_path == db_path
    assert settings.bootstrap.operator_email == "chosen@example.com"
    assert settings.bootstrap.operator_password is not None
    assert settings.bootstrap.operator_password.get_secret_value() == chosen_password
    monkeypatch.delenv("ZA_BOOTSTRAP__OPERATOR_EMAIL")
    monkeypatch.delenv("ZA_BOOTSTRAP__OPERATOR_PASSWORD")
    assert load_standalone_settings() == (settings, config)


@pytest.mark.parametrize("explicit_path", [True, False])
def test_explicit_config_keeps_canonical_defaults(
    db_path: Path, monkeypatch: pytest.MonkeyPatch, *, explicit_path: bool
) -> None:
    """File-based installations keep their file, settings precedence and bootstrap."""
    config = Path("custom.toml" if explicit_path else "zero-auth-lite.toml")
    original = "[ui]\noperator_enabled = false\n"
    config.write_text(original, encoding="utf-8")
    if explicit_path:
        monkeypatch.setenv("ZA_CONFIG_FILE", str(config))
    monkeypatch.setenv("ZA_UI__OPERATOR_ENABLED", "true")
    settings, selected = load_standalone_settings()
    assert selected is None
    assert settings.db_path == db_path
    assert settings.mail.provider == "smtp"
    assert settings.browser_session.cookie_secure
    assert settings.ui.operator_enabled
    assert settings.bootstrap.operator_password is None
    assert config.read_text(encoding="utf-8") == original
    assert not db_path.parent.exists()


def test_env_only_deployment_never_generates_local_defaults(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep deployment validation when environment settings select deployment."""
    monkeypatch.setenv("ZA_APP", '{"environment":"deployment"}')
    with pytest.raises(ValidationError, match="rejects development secrets"):
        load_standalone_settings()
    assert not db_path.parent.exists()


def test_partial_bootstrap_does_not_publish_configuration(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail before publishing or migrating when only one credential is supplied."""
    monkeypatch.setenv("ZA_BOOTSTRAP__OPERATOR_EMAIL", "chosen@example.com")
    with pytest.raises(InitializationError, match="Supply both"):
        load_standalone_settings()
    assert not db_path.exists()
    assert not list(db_path.parent.rglob("*.toml"))


def test_invalid_candidate_does_not_publish_configuration(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Retry with corrected overrides after validation rejects a candidate."""
    monkeypatch.setenv("ZA_MAIL__PROVIDER", "smtp")
    with pytest.raises(ValidationError, match="mail reader requires enabled capture"):
        load_standalone_settings()
    assert not list(db_path.parent.rglob("*.toml"))
    monkeypatch.setenv("ZA_UI__MAIL_READER_ENABLED", "false")
    settings, config = load_standalone_settings()
    assert config is not None
    assert settings.mail.provider == "smtp"
    assert not settings.ui.mail_reader_enabled


@pytest.mark.parametrize("suffix", ["", "-wal", "-shm"])
def test_retained_sqlite_without_configuration_fails_closed(
    db_path: Path, suffix: str
) -> None:
    """Retained data must never acquire fallback signing material."""
    db_path.parent.mkdir()
    existing = Path(f"{db_path}{suffix}")
    existing.write_bytes(b"retained")
    with pytest.raises(InitializationError, match="Restore the original"):
        load_standalone_settings()
    assert existing.read_bytes() == b"retained"
    assert not list(db_path.parent.rglob("*.toml"))


@pytest.mark.parametrize(
    "failure", ["malformed", "missing-key", "permissions", "symlink"]
)
def test_invalid_persisted_configuration_is_never_replaced(
    db_path: Path, failure: str
) -> None:
    """Reject an incomplete or exposed private TOML without rewriting it."""
    _, config = load_standalone_settings()
    assert config is not None
    if failure == "malformed":
        config.write_text("[oauth2\n", encoding="utf-8")
    elif failure == "missing-key":
        source = config.read_text(encoding="utf-8")
        lines = [
            line
            for line in source.splitlines()
            if not line.startswith("token_hash_secret")
        ]
        config.write_text("\n".join(lines), encoding="utf-8")
    elif failure == "permissions":
        config.chmod(0o644)
    else:
        target = config.with_name("moved.toml")
        config.rename(target)
        config.symlink_to(target)
    original = config.read_bytes()
    with pytest.raises(InitializationError, match="Standalone"):
        load_standalone_settings()
    assert config.read_bytes() == original
    assert not db_path.exists()


def test_publication_does_not_replace_a_concurrently_created_file(
    db_path: Path,
) -> None:
    """Exclusive publication leaves an existing file intact and discards the draft."""
    original = "# operator-selected file\n"

    def create_before_link(source: str, dest: Path) -> None:
        del source
        dest.write_text(original, encoding="utf-8")
        raise FileExistsError

    with (
        patch("app.standalone.configuration.os.link", side_effect=create_before_link),
        pytest.raises(FileExistsError),
    ):
        load_standalone_settings()
    configs = list(db_path.parent.rglob("*.toml"))
    assert len(configs) == 1
    assert configs[0].read_text(encoding="utf-8") == original
    assert not db_path.exists()


def test_distinct_installations_have_distinct_identity(
    db_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Generate a new identity only when selecting empty, different storage."""
    first, config = load_standalone_settings()
    monkeypatch.setenv("ZA_DB_PATH", str(db_path.parent / "other" / db_path.name))
    second, other_config = load_standalone_settings()
    assert config is not None
    assert other_config is not None
    assert config != other_config
    assert first.oauth2.signing_public_key_b64 != second.oauth2.signing_public_key_b64
    assert first.browser_session.hash_secret != second.browser_session.hash_secret
    assert first.bootstrap.operator_password != second.bootstrap.operator_password
    assert tomllib.loads(config.read_text(encoding="utf-8"))["db_path"] == str(db_path)
