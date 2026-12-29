"""Probe a confirmed public deployment from an independent network without credentials."""

import argparse
import re
import sys

import httpx2

from demo.authorization import SCOPES, Settings
from manual.prepare import hostname


def require(condition: bool, label: str) -> None:
    """Report only fixed labels, never remote response content or headers."""
    if not condition:
        print(f"Failed {label}", file=sys.stderr)
        raise ValueError(label)
    print(f"OK {label}")


def check(client: httpx2.Client, settings: Settings) -> None:
    """Compare every advertised endpoint to the operator's exact HTTPS origins."""
    issuer = settings.issuer
    resource = settings.resource
    metadata = client.get(settings.metadata_url).raise_for_status().json()
    require(
        metadata["resource"] == resource
        and metadata["authorization_servers"] == [issuer]
        and set(metadata["scopes_supported"]) == set(SCOPES)
        and metadata["bearer_methods_supported"] == ["header"],
        "TLS and protected resource metadata",
    )
    oauth = (
        client.get(issuer + "/.well-known/oauth-authorization-server")
        .raise_for_status()
        .json()
    )
    oidc = (
        client.get(issuer + "/.well-known/openid-configuration")
        .raise_for_status()
        .json()
    )
    require(
        oauth["issuer"] == oidc["issuer"] == issuer
        and oauth["authorization_response_iss_parameter_supported"] is True
        and oauth["code_challenge_methods_supported"] == ["S256"]
        and {"authorization_code", "refresh_token"}
        <= set(oauth["grant_types_supported"])
        and {"none", "client_secret_basic"}
        <= set(oauth["token_endpoint_auth_methods_supported"])
        and {"openid", "email", "profile"} <= set(oidc["scopes_supported"]),
        "TLS, exact issuer, RFC 9207, PKCE, grants and OIDC scopes",
    )
    for field, path in (
        ("authorization_endpoint", "/oauth2/authorize"),
        ("token_endpoint", "/oauth2/token"),
        ("jwks_uri", "/oauth2/jwks.json"),
        ("introspection_endpoint", "/oauth2/introspect"),
        ("revocation_endpoint", "/oauth2/revoke"),
    ):
        require(oauth[field] == issuer + path, field)
    require(
        all(
            oidc[field] == oauth[field]
            for field in ("authorization_endpoint", "token_endpoint", "jwks_uri")
        ),
        "OAuth and OIDC endpoint agreement",
    )
    keys = client.get(oauth["jwks_uri"]).raise_for_status().json()["keys"]
    require(
        bool(keys)
        and len({key["kid"] for key in keys}) == len(keys)
        and all(
            key["kty"] == "OKP"
            and key["crv"] == "Ed25519"
            and key["x"]
            and "d" not in key
            for key in keys
        ),
        "Public JWKS",
    )
    for response in (
        client.get(oauth["authorization_endpoint"]),
        client.post(oauth["token_endpoint"], data={"grant_type": "authorization_code"}),
    ):
        require(
            response.status_code == 400
            and response.json()["error"] == "invalid_request"
            and "location" not in response.headers,
            "OAuth endpoint rejects an incomplete request without redirect",
        )
    for path in ("/management/operator", "/api/v1/server/users", "/mail/"):
        response = client.get(issuer + path, headers={"X-Forwarded-For": "192.0.2.10"})
        require(response.status_code == 404, "Private route blocked " + path)
    for response in (
        client.get(resource, headers={"Accept": "text/event-stream"}),
        client.post(
            resource,
            headers={"Accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        ),
    ):
        challenge = response.headers["www-authenticate"]
        require(
            response.status_code == 401
            and challenge.startswith("Bearer ")
            and re.search(
                r'\bresource_metadata="' + re.escape(settings.metadata_url) + '"',
                challenge,
            )
            and 'scope="data:read"' in challenge,
            f"MCP {response.request.method} Bearer challenge",
        )


def main() -> None:
    """Use system TLS trust and deny redirects, proxy overrides and credential reuse."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("issuer", type=hostname)
    parser.add_argument("resource", type=hostname)
    args = parser.parse_args()
    if args.issuer == args.resource:
        parser.error("Use two distinct hosts")
    try:
        settings = Settings(
            f"https://{args.issuer}", f"https://{args.resource}/mcp", "local"
        )
        with httpx2.Client(
            timeout=10, trust_env=False, follow_redirects=False
        ) as client:
            check(client, settings)
    except (httpx2.HTTPError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(
            f"Check failed ({type(error).__name__}). Review the last successful step.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
