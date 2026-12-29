"""One-time operator registration on the disposable local issuer, over HTTPS."""

import json
import os
import re
import ssl
import time
import tomllib
from urllib.parse import parse_qs, urlsplit

import httpx2

from demo.authorization import SCOPES
from prepare import CALLBACK, ISSUER, OPERATOR, RESOURCE_A, RESOURCE_B, STATE, password

CLIENTS = "/api/v1/server/oauth2/clients"
RESOURCES = "/api/v1/server/oauth2/resources"
USERS = "/api/v1/server/users"


def http():
    return httpx2.Client(
        base_url=ISSUER,
        verify=ssl.create_default_context(cafile=str(STATE / "tls.crt")),
        trust_env=False,
        timeout=10,
    )


def login(client, email, secret):
    csrf = (
        client.get("/api/v1/sessions/csrf").raise_for_status().headers["X-CSRF-Token"]
    )
    headers = {"Origin": ISSUER, "X-CSRF-Token": csrf}
    response = client.post(
        "/api/v1/sessions/login",
        headers=headers,
        json={"email": email, "password": secret},
    ).raise_for_status()
    return headers | {"X-CSRF-Token": response.headers["X-CSRF-Token"]}


def operator_login(client):
    bootstrap = tomllib.loads((STATE / "issuer.toml").read_text())["bootstrap"]
    return login(client, OPERATOR, bootstrap["operator_password"])


def invite(client, headers, name, organization):
    email = f"{name}@example.org"
    user = (
        client.post(
            USERS,
            headers=headers,
            json={"email": email, "organization_id": organization},
        )
        .raise_for_status()
        .json()
    )
    # Read only this local test user's invitation from the capture UI.
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        inbox = client.get("/mail/").raise_for_status().text
        for path in re.findall(r'href="(/mail/\d+)"', inbox):
            detail = client.get(path).raise_for_status().text
            if email not in detail:
                continue
            link = re.search(
                r'href="([^"]+)" rel="noreferrer" data-workflow-link', detail
            )
            if link:
                url = urlsplit(link[1])
                if (
                    f"{url.scheme}://{url.netloc}{url.path}"
                    != ISSUER + "/accept-invite"
                ):
                    raise RuntimeError("Unexpected invitation destination")
                token = parse_qs(url.query)["token"][0]
                secret = password()
                client.post(
                    "/api/v1/auth/invite/accept",
                    json={"token": token, "password": secret},
                ).raise_for_status()
                return {
                    "email": email,
                    "password": secret,
                    "sub": user["id"],
                    "organization": organization,
                }
        time.sleep(0.25)
    raise RuntimeError("No matching local invitation")


def register(
    client,
    headers,
    *,
    uris=(RESOURCE_A, RESOURCE_B),
    scopes=(*SCOPES, "openid"),
    organizations=(),
    operator_forms=False,
):
    scopes = list(scopes)
    resource_ids = {}
    for uri in uris:
        if operator_forms:
            from embedded.operator import register_resource

            resource_ids[uri] = register_resource(client, scopes)
            continue
        response = client.post(
            RESOURCES, headers=headers, json={"uri": uri, "scopes": scopes}
        )
        resource = response.raise_for_status().json()
        if resource["uri"] != uri:
            raise RuntimeError("The issuer registered a different resource")
        resource_ids[uri] = resource["id"]
    public = (
        client.post(
            CLIENTS,
            headers=headers,
            json={
                "name": "MCP test client",
                "grant_types": ["authorization_code", "refresh_token"],
                "scopes": scopes,
                "redirect_uris": [CALLBACK],
                "is_confidential": False,
                "requires_consent": True,
                "user_organization_access": "selected"
                if organizations
                else "unrestricted",
                "user_organization_ids": list(organizations),
            },
        )
        .raise_for_status()
        .json()
    )
    inspector = (
        client.post(
            CLIENTS,
            headers=headers,
            json={
                "name": "MCP inspector",
                "grant_types": ["client_credentials"],
                "is_confidential": True,
                "scopes": [],
                "redirect_uris": [],
            },
        )
        .raise_for_status()
        .json()
    )
    if public["client_id"] == inspector["client_id"] or public["client_secret"]:
        raise RuntimeError("Expected distinct public and confidential clients")
    for registration, permissions in (
        (public, {"scopes": scopes}),
        (inspector, {"can_introspect": True, "scopes": None}),
    ):
        allowed = (
            resource_ids.values() if registration is public else [resource_ids[uris[0]]]
        )
        assignments = [{"resource_id": value, **permissions} for value in allowed]
        if operator_forms:
            from embedded.operator import submit

            field = "grants" if registration is public else "inspectors"
            value = (
                " ".join([resource_ids[uris[0]], *scopes])
                if registration is public
                else resource_ids[uris[0]]
            )
            submit(
                client,
                f"/management/operator/oauth2/clients/{registration['client_id']}/resources",
                {"resource_policy": "resource_bound", field: value},
            )
            continue
        client.put(
            f"{CLIENTS}/{registration['client_id']}/resources",
            headers=headers,
            json={"resource_policy": "resource_bound", "assignments": assignments},
        ).raise_for_status()
    return public["client_id"], resource_ids, inspector


def provision(*, embedded=False):
    os.umask(0o077)
    if (STATE / "clients.json").exists():
        raise RuntimeError("Use a fresh disposable stack")
    with http() as client:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:
                if client.get("/health/ready").status_code == 200:
                    break
            except httpx2.RequestError:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("The disposable issuer did not become ready")
        headers = operator_login(client)
        if embedded:
            first = (
                client.post(
                    "/api/v1/server/organizations",
                    headers=headers,
                    json={"name": "MCP profile lab"},
                )
                .raise_for_status()
                .json()
            )
            first_id = first["id"]
        else:
            first = (
                client.get(USERS, headers=headers).raise_for_status().json()["items"][0]
            )
            first_id = first["organization_id"]
        other = (
            client.post(
                "/api/v1/server/organizations",
                headers=headers,
                json={"name": "Second team"},
            )
            .raise_for_status()
            .json()
        )
        users = {
            "alice": invite(client, headers, "alice", first_id),
            "bob": invite(client, headers, "bob", first_id),
            "carol": invite(client, headers, "carol", other["id"]),
        }
        if embedded:
            client_id, resources, inspector = register(
                client,
                headers,
                uris=(ISSUER + "/mcp",),
                scopes=("profile:read", "profile:write"),
                organizations=(first_id, other["id"]),
                operator_forms=True,
            )
        else:
            client_id, resources, inspector = register(client, headers)
    credentials = STATE / "inspector.json"
    credentials.write_text(
        json.dumps({name: inspector[name] for name in ("client_id", "client_secret")})
    )
    credentials.chmod(0o444)
    (STATE / "clients.json").write_text(
        json.dumps({"client_id": client_id, "resources": resources, "users": users})
    )
    print(
        f"Registered three test users, {len(resources)} resource(s), a public client and an inspector."
    )


if __name__ == "__main__":
    try:
        provision()
    except (httpx2.HTTPError, ValueError, KeyError, OSError, RuntimeError) as exc:
        # Keep bodies, headers and credentials out of terminal logs.
        status = (
            exc.response.status_code
            if isinstance(exc, httpx2.HTTPStatusError)
            else None
        )
        raise SystemExit(
            f"Provisioning failed ({type(exc).__name__}, HTTP status {status})"
        ) from None
