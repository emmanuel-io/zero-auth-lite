"""Prepare one private deployment from the tracked issuer and manual templates."""

import argparse
import base64
import ipaddress
import json
import os
import re
import secrets
import sys
from getpass import getpass
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from prepare import STATE, snapshot

TEMPLATES = Path(__file__).parent


def hostname(value: str) -> str:
    """Keep template substitutions to literal, lowercase DNS names."""
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", value):
        raise argparse.ArgumentTypeError("Expected a lowercase DNS hostname")
    return value


def private_input(prompt: str) -> str:
    """Read from a terminal without including credentials in arguments or logs."""
    if not sys.stdin.isatty():
        raise SystemExit("Use an interactive terminal")
    value = getpass(prompt)
    if not value or not value.isprintable():
        raise SystemExit("Expected a nonempty printable value")
    return value


def issuer_config(host: str, smtp_host: str, credentials: dict[str, str]) -> str:
    """Create distinct secrets for each purpose and one fresh signing identity."""
    key = Ed25519PrivateKey.generate()
    values = {
        **credentials,
        "smtp_host": smtp_host,
        "signing_key_id": secrets.token_hex(16),
        "signing_private_key_b64": base64.b64encode(key.private_bytes_raw()).decode(),
        "signing_public_key_b64": base64.b64encode(
            key.public_key().public_bytes_raw()
        ).decode(),
        "hash_secret": secrets.token_hex(32),
        "authorization_code_hash_secret": secrets.token_hex(32),
        "token_hash_secret": secrets.token_hex(32),
        "derivation_secret": secrets.token_hex(32),
    }
    template = (
        (TEMPLATES / "issuer.toml.example")
        .read_text()
        .replace("auth.example.org", host)
    )
    lines = []
    for line in template.splitlines():
        field = line.partition(" = ")[0]
        if field in values:
            line = f"{field} = {json.dumps(values[field], ensure_ascii=False)}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def prepare(issuer: str, resource: str, operator_ip: str, smtp_host: str) -> None:
    """Build a fresh isolated directory and leave the inspector unconfigured."""
    credentials = {
        "operator_email": input("Operator email: "),
        "operator_password": private_input("New operator password: "),
        "default_from_email": input("Dedicated SMTP sender: "),
        "smtp_username": private_input("Dedicated SMTP username: "),
        "smtp_password": private_input("Dedicated SMTP password: "),
    }
    STATE.mkdir(mode=0o700)
    snapshot()
    (STATE / "issuer.toml").write_text(issuer_config(issuer, smtp_host, credentials))
    for name in ("Caddyfile", "mcp.env.example"):
        template = (TEMPLATES / name).read_text()
        template = template.replace("auth.example.org", issuer).replace(
            "mcp.example.org", resource
        )
        (STATE / name.removesuffix(".example")).write_text(
            template.replace("192.0.2.10", operator_ip)
        )


def save_inspector() -> None:
    """Keep the one-time inspector credential out of the public client configuration."""
    client_id = str(UUID(input("Inspector client ID: ")))
    secret = private_input("Inspector secret: ")
    with (STATE / "inspector.json").open("x") as file:
        json.dump({"client_id": client_id, "client_secret": secret}, file)


def main() -> None:
    """Require explicit operator selections before preparing either hostname."""
    parser = argparse.ArgumentParser(description=__doc__)
    os.umask(0o077)
    commands = parser.add_subparsers(dest="action", required=True)
    init = commands.add_parser("init")
    init.add_argument("issuer", type=hostname)
    init.add_argument("resource", type=hostname)
    init.add_argument("operator_ip", type=ipaddress.ip_address)
    init.add_argument("smtp_host", type=hostname)
    commands.add_parser("inspector")
    args = parser.parse_args()
    if args.action == "inspector":
        save_inspector()
        return
    if args.issuer == args.resource or "%" in str(args.operator_ip):
        parser.error("Use two distinct hosts and a single operator IP")
    prepare(args.issuer, args.resource, str(args.operator_ip), args.smtp_host)


if __name__ == "__main__":
    main()
