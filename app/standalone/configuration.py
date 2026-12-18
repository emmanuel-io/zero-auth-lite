"""Prepare and select the persistent TOML for a local standalone installation."""

import base64
import json
import os
import secrets
import stat
import tomllib
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic_settings import EnvSettingsSource

from app.bootstrap.lock import serialized_bootstrap
from app.bootstrap.settings import BootstrapSettings
from app.password.validation import validate_password
from app.settings.root import (
    CONFIG_FILE_ENVIRONMENT_VARIABLE,
    DEFAULT_CONFIG_FILE,
    load_database_settings,
    load_settings,
    Settings,
)
from app.settings.ui import (
    BUILTIN_DEVICE_INTERACTION_PATH,
    BUILTIN_INVITATION_PATH,
    BUILTIN_PASSWORD_RESET_PATH,
    BUILTIN_VERIFICATION_PATH,
)


LOCAL_ORIGIN = "http://localhost:8000"
STATE_DIRECTORY = ".zero-auth-lite"
CONFIG_NAME = "zero-auth-lite.toml"
MATERIAL_FIELDS = (
    ("db_path",),
    ("browser_session", "hash_secret"),
    ("oauth2", "authorization_code_hash_secret"),
    ("oauth2", "token_hash_secret"),
    ("oauth2", "signing_key_id"),
    ("oauth2", "signing_private_key_b64"),
    ("oauth2", "signing_public_key_b64"),
    ("identity_workflow", "workflow_tokens", "derivation_key_id"),
    ("identity_workflow", "workflow_tokens", "derivation_secret"),
)


class InitializationError(RuntimeError):
    """Report a standalone configuration failure without revealing secrets."""


def _render_configuration(db_path: Path, bootstrap: BootstrapSettings) -> str:
    """Generate an independent signing identity and secrets for one installation."""
    email = bootstrap.operator_email
    configured_password = bootstrap.operator_password
    if (email is None) != (configured_password is None):
        msg = "Supply both existing bootstrap operator settings or omit both."
        raise InitializationError(msg)
    password = (
        f"Aa1!{secrets.token_urlsafe(32)}"
        if configured_password is None
        else configured_password.get_secret_value()
    )
    validate_password(password)
    private_key = Ed25519PrivateKey.generate()
    private_b64 = base64.b64encode(private_key.private_bytes_raw()).decode("ascii")
    public_b64 = base64.b64encode(private_key.public_key().public_bytes_raw()).decode(
        "ascii"
    )
    return f"""# Local standalone configuration. Keep with the SQLite database.
db_path = {json.dumps(str(db_path), ensure_ascii=False)}

[app]
trusted_hosts = ["localhost"]

[cors]
allowed_origins = []

[browser_session]
cookie_domain = ""
cookie_secure = false
hash_secret = "{secrets.token_hex(32)}"

[browser_session.csrf]
cookie_domain = ""
cookie_secure = false
public_origin = "{LOCAL_ORIGIN}"
trusted_origins = ["{LOCAL_ORIGIN}"]

[oauth2]
issuer = "{LOCAL_ORIGIN}"
authorization_code_hash_secret = "{secrets.token_hex(32)}"
token_hash_secret = "{secrets.token_hex(32)}"
signing_key_id = "{secrets.token_hex(16)}"
signing_private_key_b64 = "{private_b64}"
signing_public_key_b64 = "{public_b64}"

[identity_workflow.workflow_tokens]
derivation_key_id = "{secrets.token_hex(16)}"
derivation_secret = "{secrets.token_hex(32)}"

[mail]
provider = "capture"

[ui]
mail_reader_enabled = true

[ui.urls]
verification = "{LOCAL_ORIGIN}{BUILTIN_VERIFICATION_PATH}"
password_reset = "{LOCAL_ORIGIN}{BUILTIN_PASSWORD_RESET_PATH}"
invitation = "{LOCAL_ORIGIN}{BUILTIN_INVITATION_PATH}"
device_interaction = "{LOCAL_ORIGIN}{BUILTIN_DEVICE_INTERACTION_PATH}"

[bootstrap]
operator_email = {json.dumps(email or "operator@example.com", ensure_ascii=False)}
operator_password = {json.dumps(password, ensure_ascii=False)}
"""


def _load_selected(path: Path) -> Settings:
    """Validate with the canonical source order without retaining a global override."""
    os.environ[CONFIG_FILE_ENVIRONMENT_VARIABLE] = str(path)
    try:
        return load_settings()
    finally:
        del os.environ[CONFIG_FILE_ENVIRONMENT_VARIABLE]


def _require_private(path: Path, *, directory: bool = False) -> None:
    """Accept only a private owner-controlled directory or regular file."""
    metadata = path.lstat()
    is_expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not is_expected_type(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    ):
        msg = "Standalone state requires a private, runtime-owned directory and TOML."
        raise InitializationError(msg)


def _load_persisted(path: Path) -> Settings:
    """Reject missing material before canonical defaults can replace it."""
    _require_private(path)
    msg = (
        "Standalone TOML is incomplete or invalid. Restore the original configuration."
    )
    try:
        with path.open("rb") as stream:
            data = tomllib.load(stream)
        material: list[object] = []
        for field in MATERIAL_FIELDS:
            value = data
            for name in field:
                value = value[name]
            material.append(value)
    except (KeyError, TypeError, ValueError) as exc:
        raise InitializationError(msg) from exc
    if not all(
        isinstance(value, str) and value for value in material
    ) or not isinstance(data.get("bootstrap"), dict):
        raise InitializationError(msg)
    try:
        return _load_selected(path)
    except ValueError as exc:
        raise InitializationError(msg) from exc


def _initialize(path: Path, db_path: Path, bootstrap: BootstrapSettings) -> Settings:
    """Validate and publish a complete file without replacing an existing one."""
    if any(
        os.path.lexists(f"{db_path}{suffix}")
        for suffix in ("", "-wal", "-shm", "-journal")
    ):
        msg = (
            "SQLite state exists without its standalone TOML. Restore the original "
            "configuration or select your existing TOML with ZA_CONFIG_FILE."
        )
        raise InitializationError(msg)
    content = _render_configuration(db_path, bootstrap)
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent) as staged:
        staged.write(content)
        staged.flush()
        settings = _load_selected(Path(staged.name))
        os.fsync(staged.fileno())
        os.link(staged.name, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    return settings


def load_standalone_settings() -> tuple[Settings, Path | None]:
    """Resolve explicit settings or prepare the local standalone installation."""
    if CONFIG_FILE_ENVIRONMENT_VARIABLE in os.environ or os.path.lexists(
        DEFAULT_CONFIG_FILE
    ):
        return load_settings(), None

    environment = EnvSettingsSource(Settings)()
    if environment.get("app", {}).get("environment") == "deployment":
        return load_settings(), None

    db_path = load_database_settings().db_path.resolve()
    state_dir = db_path.parent / STATE_DIRECTORY
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    _require_private(state_dir, directory=True)
    path = state_dir / CONFIG_NAME
    with serialized_bootstrap(state_dir, lock_filename="initialize.lock"):
        if os.path.lexists(path):
            return _load_persisted(path), path
        bootstrap = BootstrapSettings.model_validate(environment.get("bootstrap", {}))
        return _initialize(path, db_path, bootstrap), path
