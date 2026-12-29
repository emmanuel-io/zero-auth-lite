"""Prepare and provision a fresh local MCP Server lab from examples/mcp."""

import argparse
import json

import httpx2

from prepare import STATE, prepare
from provision import provision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("prepare", "provision"))
    if parser.parse_args().step == "prepare":
        prepare()
        (STATE / "mcp.env").write_text("")
        # A short lifetime makes real expiry testable in this isolated lab.
        config = STATE / "issuer.toml"
        config.chmod(0o600)
        config.write_text(
            config.read_text().replace(
                "[oauth2]", "[oauth2]\naccess_token_lifetime_seconds = 45"
            )
        )
        config.chmod(0o444)
    else:
        provision(embedded=True)
        inspector = json.loads((STATE / "inspector.json").read_text())
        (STATE / "mcp.env").write_text(
            f"ZA_MCP_SERVER__INSPECTOR_CLIENT_ID={inspector['client_id']}\n"
            f"ZA_MCP_SERVER__INSPECTOR_CLIENT_SECRET={inspector['client_secret']}\n"
        )


if __name__ == "__main__":
    try:
        main()
    except (httpx2.HTTPError, ValueError, KeyError, OSError, RuntimeError) as exc:
        raise SystemExit(f"Lab failed ({type(exc).__name__})") from None
