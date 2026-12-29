"""Exercise the composed image through the loopback HTTPS gateway."""

import asyncio
import base64
import hashlib
import json
import secrets
import ssl
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp_types import CLIENT_CAPABILITIES_META_KEY, PROTOCOL_VERSION_META_KEY

from demo.callback import callback_code
from embedded.operator import submit
from prepare import CALLBACK, ISSUER, STATE
from provision import CLIENTS, USERS, http, login, operator_login

pytestmark = pytest.mark.integration
RESOURCE = ISSUER + "/mcp"
METADATA = ISSUER + "/.well-known/oauth-protected-resource/mcp"
READ = "get_my_profile"
WRITE = "update_my_profile"
SCOPES = "profile:read profile:write"


@pytest.fixture(scope="module")
def registrations():
    return json.loads((STATE / "clients.json").read_text())


def issue(registrations, user="alice", scope=SCOPES, *, resource=RESOURCE):
    """Obtain a grant using browser consent and S256."""
    identity = registrations["users"][user]
    target = {"resource": resource} if resource else {}
    verifier = secrets.token_urlsafe(64)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    state = secrets.token_urlsafe(32)
    with http() as browser:
        headers = login(browser, identity["email"], identity["password"])
        start = browser.get(
            "/oauth2/authorize",
            params={
                "response_type": "code",
                "client_id": registrations["client_id"],
                "redirect_uri": CALLBACK,
                **target,
                "scope": scope,
                "state": state,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert start.status_code == 303
        location = start.headers["location"]
        consent = browser.get(location).raise_for_status().text
        assert not resource or resource in consent
        assert all(s in consent for s in scope.split())
        transaction = parse_qs(urlsplit(location).query)["transaction_id"][0]
        decision = browser.post(
            "/oauth2/authorize/decision",
            headers=headers,
            data={"transaction_id": transaction, "decision": "approve"},
        )
        code = callback_code(
            decision.headers["location"], state, issuer=ISSUER, callback=CALLBACK
        )
    with http() as client:
        pair = (
            client.post(
                "/oauth2/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": registrations["client_id"],
                    "redirect_uri": CALLBACK,
                    **target,
                    "code_verifier": verifier,
                    "code": code,
                },
            )
            .raise_for_status()
            .json()
        )
        if resource:
            assert pair["scope"] == scope
        return pair


@asynccontextmanager
async def connect(token):
    async with (
        httpx2.AsyncClient(
            verify=ssl.create_default_context(cafile=str(STATE / "tls.crt")),
            trust_env=False,
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        ) as transport,
        Client(streamable_http_client(RESOURCE, http_client=transport)) as client,
    ):
        yield client


def call(token, name=READ, arguments=None):
    """Send an actual tool request without relying on client-side annotations."""
    revision = "2026-07-28"
    with http() as client:
        return client.post(
            RESOURCE,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": revision,
                "Mcp-Method": "tools/call",
                "Mcp-Name": name,
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": arguments or {},
                    "_meta": {
                        PROTOCOL_VERSION_META_KEY: revision,
                        CLIENT_CAPABILITIES_META_KEY: {},
                    },
                },
            },
        )


def test_bearer_only_and_discovery(registrations):
    user = registrations["users"]["alice"]
    with http() as browser:
        login(browser, user["email"], user["password"])
        assert browser.get("/health/ready").status_code == 200
        missing = browser.get(RESOURCE)
        assert missing.status_code == 401
        assert METADATA in missing.headers["www-authenticate"]
        assert 'scope="profile:read"' in missing.headers["www-authenticate"]
        assert browser.get(METADATA).json() == {
            "resource": RESOURCE,
            "authorization_servers": [ISSUER],
            "scopes_supported": SCOPES.split(),
            "bearer_methods_supported": ["header"],
        }
        redirect = browser.get(RESOURCE + "/")
        assert redirect.status_code == 307
        assert urlsplit(redirect.headers["location"]).path == "/mcp"
        assert (
            browser.get(
                RESOURCE, headers={"Authorization": "Basic invalid"}
            ).status_code
            == 401
        )
        assert (
            browser.get(
                RESOURCE,
                headers=[
                    ("Authorization", "Bearer invalid"),
                    ("Authorization", "Bearer invalid"),
                ],
            ).status_code
            == 401
        )
    pair = issue(registrations)
    assert call(pair["refresh_token"]).status_code == 401
    assert call("invalid").status_code == 401
    with http() as client:
        assert (
            client.get(
                "/api/v1/me",
                headers={"Authorization": f"Bearer {pair['access_token']}"},
            ).status_code
            == 401
        )


def test_default_audience_is_rejected(registrations):
    """A valid default API grant with the same scope cannot authorize MCP."""
    with http() as operator:
        headers = operator_login(operator)
        default_client = (
            operator.post(
                CLIENTS,
                headers=headers,
                json={
                    "name": "Default audience control",
                    "grant_types": ["authorization_code"],
                    "redirect_uris": [CALLBACK],
                    "scopes": ["profile:read"],
                    "requires_consent": True,
                    "is_confidential": False,
                },
            )
            .raise_for_status()
            .json()
        )
    pair = issue(
        registrations | {"client_id": default_client["client_id"]},
        scope="profile:read",
        resource=None,
    )
    token = pair["access_token"]
    with http() as client:
        assert (
            client.get(
                "/api/v1/me", headers={"Authorization": f"Bearer {token}"}
            ).status_code
            == 200
        )
    assert call(token).status_code == 401


async def test_profile_and_account_page(registrations):
    token = issue(registrations)["access_token"]
    async with connect(token) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert set(tools) == {READ, WRITE}
        assert tools[READ].annotations.read_only_hint
        assert not tools[WRITE].annotations.read_only_hint
        assert set(tools[WRITE].input_schema["properties"]) == {"first_name"}
        assert tools[WRITE].input_schema["additionalProperties"] is False
        before = (await client.call_tool(READ)).structured_content
        assert set(before) == {"first_name", "last_name"}
        result = await client.call_tool(WRITE, {"first_name": "MCP-Verified"})
        assert not result.is_error
        assert (await client.call_tool(READ)).structured_content == {
            **before,
            "first_name": "MCP-Verified",
        }
    user = registrations["users"]["alice"]
    with http() as browser:
        login(browser, user["email"], user["password"])
        account = browser.get("/management/account").raise_for_status().text
        assert 'name="first_name"' in account and 'value="MCP-Verified"' in account
        assert browser.get("/api/v1/me").json()["first_name"] == "MCP-Verified"


@pytest.mark.parametrize(
    ("scope", "denied", "required"),
    [("profile:read", WRITE, "profile:write"), ("profile:write", READ, "profile:read")],
)
def test_scope_boundary(registrations, scope, denied, required):
    token = issue(registrations, scope=scope)["access_token"]
    response = call(
        token, denied, {"first_name": "Forbidden"} if denied == WRITE else {}
    )
    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]
    assert f'scope="{required}"' in response.headers["www-authenticate"]


async def test_isolation_and_forbidden_arguments(registrations):
    users = registrations["users"]
    tokens = {name: issue(registrations, name)["access_token"] for name in users}

    async def write_and_read(name):
        async with connect(tokens[name]) as client:
            assert not (await client.call_tool(WRITE, {"first_name": name})).is_error
            assert (await client.call_tool(READ)).structured_content[
                "first_name"
            ] == name

    await asyncio.gather(*(write_and_read(name) for name in users))
    async with connect(tokens["alice"]) as client:
        for field, value in {
            "user_id": users["bob"]["sub"],
            "sub": users["carol"]["sub"],
            "organization_id": users["carol"]["organization"],
            "email": "other@example.org",
            "password": "discarded",
            "role": "admin",
            "is_operator": True,
            "permissions": ["users:write"],
            "last_name": "Other",
        }.items():
            result = await client.call_tool(
                WRITE, {"first_name": "Forbidden", field: value}
            )
            assert result.is_error
        for value in (None, 42, "a" * 65, "a\nb"):
            assert (await client.call_tool(WRITE, {"first_name": value})).is_error
        assert (await client.call_tool(READ, {"user_id": users["bob"]["sub"]})).is_error
    for name, token in tokens.items():
        async with connect(token) as client:
            assert (await client.call_tool(READ)).structured_content[
                "first_name"
            ] == name


def test_moved_member_loses_access(registrations):
    user = registrations["users"]["alice"]
    token = issue(registrations)["access_token"]
    with http() as operator:
        headers = operator_login(operator)
        url = f"{USERS}/{user['sub']}"
        operator.patch(
            url,
            headers=headers,
            json={"organization_id": registrations["users"]["carol"]["organization"]},
        ).raise_for_status()
        try:
            assert call(token).status_code == 401
        finally:
            operator.patch(
                url, headers=headers, json={"organization_id": user["organization"]}
            ).raise_for_status()


def test_rotation_and_revocation(registrations):
    pair = issue(registrations)
    client_id = registrations["client_id"]
    with http() as client:
        rotated = (
            client.post(
                "/oauth2/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": pair["refresh_token"],
                    "resource": RESOURCE,
                },
            )
            .raise_for_status()
            .json()
        )
        assert call(pair["access_token"]).status_code == 401
        assert call(rotated["access_token"]).status_code == 200
        client.post(
            "/oauth2/revoke",
            data={"client_id": client_id, "token": rotated["access_token"]},
        ).raise_for_status()
        assert call(rotated["access_token"]).status_code == 401


def test_expiry(registrations):
    pair = issue(registrations)
    assert call(pair["access_token"]).status_code == 200
    assert pair["expires_in"] == 45
    time.sleep(pair["expires_in"] + 1)
    assert call(pair["access_token"]).status_code == 401


def test_live_operator_policy(registrations):
    """Apply changes from the operator forms while the same process serves MCP."""
    resource_id = registrations["resources"][RESOURCE]
    registry = "/management/operator/oauth2/resources"
    assignments = (
        "/management/operator/oauth2/clients/"
        + registrations["client_id"]
        + "/resources"
    )
    token = issue(registrations)["access_token"]
    with http() as operator:
        operator_login(operator)
        assert call(token).status_code == 200
        try:
            submit(
                operator,
                assignments,
                {
                    "resource_policy": "resource_bound",
                    "grants": f"{resource_id} profile:read",
                },
            )
            assert call(token).status_code == 401
            reader = issue(registrations, scope="profile:read")["access_token"]
            assert call(reader).status_code == 200
            assert call(reader, WRITE, {"first_name": "Forbidden"}).status_code == 403
            submit(
                operator,
                f"{registry}/{resource_id}",
                {"scopes": "profile:read", "is_active": "true"},
                form_path=registry,
            )
            assert operator.get(METADATA).json()["scopes_supported"] == ["profile:read"]
            submit(
                operator,
                f"{registry}/{resource_id}",
                {"scopes": "profile:read"},
                form_path=registry,
            )
            assert call(reader).status_code == 503
            assert operator.get(METADATA).json()["scopes_supported"] == []
            assert operator.get("/health/ready").status_code == 200
        finally:
            submit(
                operator,
                f"{registry}/{resource_id}",
                {"scopes": SCOPES, "is_active": "true"},
                form_path=registry,
            )
            submit(
                operator,
                assignments,
                {
                    "resource_policy": "resource_bound",
                    "grants": f"{resource_id} {SCOPES}",
                },
            )
        assert call(reader).status_code == 401
        assert call(issue(registrations)["access_token"]).status_code == 200
