"""Create a fresh, private loopback-only test profile before starting Compose."""

import base64
import os
import secrets
import subprocess
import tarfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

STATE = Path(".local")
ISSUER = "https://127.0.0.1:18443"
RESOURCE_A = "https://127.0.0.1:18444/mcp/a"
RESOURCE_B = "https://127.0.0.1:18444/mcp/b"
CALLBACK = "https://client.example.org/oauth/callback"
OPERATOR = "operator@example.org"


def password():
    return "Aa1!" + secrets.token_urlsafe(32)


def snapshot(*extra):
    """Build the canonical image from tracked source with Git file modes."""
    from io import BytesIO

    archive = subprocess.check_output(
        [
            "git",
            "-C",
            "../..",
            "archive",
            "HEAD",
            "app",
            "alembic",
            "alembic.ini",
            "docker/Dockerfile",
            "pyproject.toml",
            "uv.lock",
            *extra,
        ]
    )
    with tarfile.open(fileobj=BytesIO(archive)) as files:
        files.extractall(STATE / "issuer", filter="data")


def prepare(*extra):
    os.umask(0o077)
    STATE.mkdir(mode=0o700)
    snapshot(*extra)
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            "tls.key",
            "-out",
            "tls.crt",
        ],
        cwd=STATE,
        check=True,
        stderr=subprocess.DEVNULL,
    )
    key = Ed25519PrivateKey.generate()
    private = base64.b64encode(key.private_bytes_raw()).decode()
    public = base64.b64encode(key.public_key().public_bytes_raw()).decode()
    config = STATE / "issuer.toml"
    config.write_text(f"""[app]
trusted_hosts = ["127.0.0.1"]
openapi_enabled = false

[bootstrap]
operator_email = "{OPERATOR}"
operator_password = "{password()}"

[cors]
allowed_origins = []

[browser_session]
cookie_domain = ""
hash_secret = "{secrets.token_hex(32)}"

[browser_session.csrf]
cookie_domain = ""
public_origin = "{ISSUER}"
trusted_origins = ["{ISSUER}"]

[oauth2]
issuer = "{ISSUER}"
device_code_enabled = false
allow_client_secret_post = false
signing_private_key_b64 = "{private}"
signing_public_key_b64 = "{public}"
signing_key_id = "{secrets.token_hex(16)}"
authorization_code_hash_secret = "{secrets.token_hex(32)}"
token_hash_secret = "{secrets.token_hex(32)}"

[identity_workflow]
registration_enabled = false

[identity_workflow.workflow_tokens]
derivation_secret = "{secrets.token_hex(32)}"

[mail]
provider = "capture"

[ui]
mail_reader_enabled = true

[ui.urls]
verification = "{ISSUER}/verify-email"
invitation = "{ISSUER}/accept-invite"
password_reset = "{ISSUER}/reset-password"

[notification_outbox]
poll_interval_seconds = 0.1
""")
    # The enclosing directory is private. Container UIDs need read access to
    # their own bind-mounted files, never to this directory as a whole.
    for path in (config, STATE / "tls.crt"):
        path.chmod(0o444)


if __name__ == "__main__":
    prepare()
