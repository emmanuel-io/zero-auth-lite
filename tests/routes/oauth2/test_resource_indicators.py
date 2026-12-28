"""Resource isolation across authorization, exchange and refresh."""

import base64
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from app.oauth2.authorization.code import create_s256_code_challenge
from app.oauth2.errors import OAuth2AccessTokenInvalidError
from app.oauth2.signing.keys import get_verify_keys
from app.oauth2.tokens.verification import verify_access_token
from fastapi import FastAPI, status

from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2 import (
    authorization_code_from_redirect,
    CODE_VERIFIER,
    create_confidential_machine_client,
    create_other_public_client,
    create_public_authorization_code_client,
    decode_unverified_jwt_payload,
    login_browser_session,
    request_authorization_code,
)
from tests.fixtures.oauth2_resources import (
    CALLBACK,
    CLIENTS_PATH,
    RESOURCE_A,
    RESOURCE_B,
    RESOURCE_C,
    RESOURCES_PATH,
    setup_resource_client,
)
from tests.identifiers import (
    MACHINE_CLIENT_ID,
    OTHER_PUBLIC_CLIENT_ID,
    PUBLIC_CLIENT_ID,
)


@pytest.mark.asyncio
@pytest.mark.system
async def test_resource_binding_survives_conflicting_requests(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """A code for A cannot issue for B, and refresh cannot move to C."""
    handle = await setup_resource_client(client, verified_user_credentials)
    form = await handle.authorize()
    for target in (RESOURCE_B, "bad", "", "x" * 1025):
        result = await client.post("/oauth2/token", data=form | {"resource": target})
        assert result.status_code == status.HTTP_400_BAD_REQUEST
        assert result.json() == {"error": "invalid_target"}
    invalid_proof = await client.post(
        "/oauth2/token", data=form | {"code_verifier": "x" * 43}
    )
    assert invalid_proof.json()["error"] == "invalid_grant"
    issued = await client.post("/oauth2/token", data=form)
    assert issued.status_code == status.HTTP_200_OK
    assert issued.json()["scope"] == "read"
    repeated = await client.post(
        "/oauth2/token",
        content="grant_type=refresh_token&resource=A&resource=B",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert repeated.json() == {"error": "invalid_target"}
    assert (await client.post("/oauth2/token", data=form)).json()[
        "error"
    ] == "invalid_grant"
    refresh = {
        "grant_type": "refresh_token",
        "client_id": handle.client_id,
        "refresh_token": issued.json()["refresh_token"],
    }
    for target in (RESOURCE_C, RESOURCE_B, "https://a.example/mcp/"):
        rejected = await client.post(
            "/oauth2/token", data=refresh | {"resource": target}
        )
        assert rejected.json() == {"error": "invalid_target"}
    assert (
        await client.post("/oauth2/token", data=refresh | {"scope": "read write"})
    ).json()["error"] == "invalid_grant"
    rotated = await client.post(
        "/oauth2/token", data=refresh | {"resource": RESOURCE_A, "scope": "read"}
    )
    assert rotated.status_code == status.HTTP_200_OK
    assert rotated.json()["refresh_token"] != refresh["refresh_token"]
    settings = app.state.settings.oauth2
    for response in (issued, rotated):
        token = response.json()["access_token"]
        expected = {
            "token": token,
            "issuer": settings.issuer,
            "key": get_verify_keys(settings),
            "resource_bound": True,
        }
        claims = verify_access_token(**expected, access_token_audience=RESOURCE_A)
        assert claims.audience == RESOURCE_A
        assert claims.scope == "read"
        with pytest.raises(OAuth2AccessTokenInvalidError):
            verify_access_token(
                **(expected | {"issuer": settings.issuer + "/"}),
                access_token_audience=RESOURCE_A,
            )
        for wrong in (RESOURCE_B, settings.access_token_audience):
            with pytest.raises(OAuth2AccessTokenInvalidError):
                verify_access_token(**expected, access_token_audience=wrong)
        with pytest.raises(OAuth2AccessTokenInvalidError):
            verify_access_token(
                token=token,
                issuer=settings.issuer,
                access_token_audience=RESOURCE_A,
                key=get_verify_keys(settings),
            )


@pytest.mark.asyncio
async def test_authorize_resource_errors_and_consent(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Reject unregistered targets, cross-resource scopes and missing assignments."""
    handle = await setup_resource_client(client, verified_user_credentials)
    fields = {
        "client_id": handle.client_id,
        "redirect_uri": CALLBACK,
        "response_type": "code",
        "scope": "read",
        "state": "opaque",
        "code_challenge_method": "S256",
        "code_challenge": create_s256_code_challenge(code_verifier=CODE_VERIFIER),
    }
    for method in ("GET", "POST"):
        for target in (None, "https://a.example/mcp#fragment", RESOURCE_C, "invalid"):
            params = fields if target is None else fields | {"resource": target}
            response = await client.request(
                method,
                "/oauth2/authorize",
                params=params if method == "GET" else None,
                data=params if method == "POST" else None,
                headers=handle.headers,
            )
            assert response.status_code == status.HTTP_302_FOUND
            assert parse_qs(urlsplit(response.headers["location"]).query) == {
                "error": ["invalid_target"],
                "state": ["opaque"],
                "iss": [app.state.settings.oauth2.issuer],
            }
    repeated = await client.get(
        "/oauth2/authorize",
        params=[*fields.items(), ("resource", RESOURCE_A), ("resource", RESOURCE_B)],
    )
    assert repeated.json() == {"error": "invalid_target"}
    invalid = await client.get(
        "/oauth2/authorize",
        params=fields
        | {"resource": RESOURCE_C, "redirect_uri": "https://unknown.example"},
    )
    assert invalid.status_code == status.HTTP_400_BAD_REQUEST
    assert "location" not in invalid.headers
    invalid_scope = await request_authorization_code(
        client, client_id=handle.client_id, resource=RESOURCE_A, scope="write"
    )
    assert parse_qs(urlsplit(invalid_scope.headers["location"]).query)["error"] == [
        "invalid_scope"
    ]
    consent = await client.post(
        "/oauth2/authorize",
        data=fields | {"resource": RESOURCE_A},
        headers=handle.headers,
        follow_redirects=True,
    )
    assert RESOURCE_A in consent.text
    assert RESOURCE_B not in consent.text
    await create_other_public_client(app)
    foreign = await request_authorization_code(
        client,
        client_id=str(OTHER_PUBLIC_CLIENT_ID),
        redirect_uri="https://other.example/callback",
        resource=RESOURCE_A,
    )
    assert parse_qs(urlsplit(foreign.headers["location"]).query)["error"] == [
        "invalid_target"
    ]


@pytest.mark.asyncio
async def test_resource_oidc_and_inherited_audience(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Keep the ID token for the client and the API token for the resource."""
    handle = await setup_resource_client(client, verified_user_credentials)
    form = await handle.authorize(scope="read openid")
    del form["resource"]
    del form["redirect_uri"]
    issued = await client.post("/oauth2/token", data=form)
    assert issued.status_code == status.HTTP_200_OK
    body = issued.json()
    assert decode_unverified_jwt_payload(body["id_token"])["aud"] == handle.client_id
    assert decode_unverified_jwt_payload(body["access_token"])["aud"] == RESOURCE_A
    for token in (body["id_token"], body["access_token"]):
        response = await client.get(
            "/oauth2/userinfo", headers={"Authorization": f"Bearer {token}"}
        )
        assert response.status_code == status.HTTP_401_UNAUTHORIZED
    rotated = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "client_id": handle.client_id,
            "refresh_token": body["refresh_token"],
        },
    )
    assert (
        decode_unverified_jwt_payload(rotated.json()["access_token"])["aud"]
        == RESOURCE_A
    )


@pytest.mark.asyncio
async def test_resource_reduction_revokes_only_affected_authority(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Reactivation cannot resurrect old codes or refresh families."""
    handle = await setup_resource_client(client, verified_user_credentials)
    issued = await handle.issue()
    other = await handle.issue(RESOURCE_B)
    code = await handle.authorize()
    path = f"{RESOURCES_PATH}/{handle.ids[RESOURCE_A]}"
    for active in (False, True):
        result = await client.put(
            path,
            headers=handle.headers,
            json={"scopes": ["read", "write", "openid"], "is_active": active},
        )
        assert result.status_code == status.HTTP_200_OK
    assert (await client.post("/oauth2/token", data=code)).json()[
        "error"
    ] == "invalid_grant"
    refresh = {"grant_type": "refresh_token", "client_id": handle.client_id}
    rejected = await client.post(
        "/oauth2/token", data=refresh | {"refresh_token": issued["refresh_token"]}
    )
    assert rejected.json()["error"] == "invalid_grant"
    allowed = await client.post(
        "/oauth2/token", data=refresh | {"refresh_token": other["refresh_token"]}
    )
    assert allowed.status_code == status.HTTP_200_OK
    policy = {"resource_policy": "resource_bound", "assignments": []}
    assert (
        await client.put(handle.policy_path, headers=handle.headers, json=policy)
    ).status_code == status.HTTP_200_OK
    response = await request_authorization_code(client, client_id=handle.client_id)
    assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == [
        "invalid_target"
    ]
    rejected = await client.post(
        "/oauth2/token",
        data=refresh | {"refresh_token": allowed.json()["refresh_token"]},
    )
    assert rejected.json()["error"] == "invalid_grant"


@pytest.mark.asyncio
async def test_device_and_machine_grants_reject_resource(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Neither an explicit resource nor a bound client can use the default profile."""
    handle = await setup_resource_client(client, verified_user_credentials)
    secret = await create_confidential_machine_client(app)
    auth = base64.b64encode(f"{MACHINE_CLIENT_ID}:{secret}".encode()).decode()
    data = {"grant_type": "client_credentials", "scope": "service:read"}
    headers = {"Authorization": f"Basic {auth}"}
    result = await client.post(
        "/oauth2/token", data=data | {"resource": RESOURCE_A}, headers=headers
    )
    assert result.json() == {"error": "invalid_target"}
    policy = {"resource_policy": "resource_bound", "assignments": []}
    result = await client.put(
        f"{CLIENTS_PATH}/{MACHINE_CLIENT_ID}/resources",
        headers=handle.headers,
        json=policy,
    )
    assert result.status_code == status.HTTP_200_OK
    assert (await client.post("/oauth2/token", data=data, headers=headers)).json() == {
        "error": "invalid_target"
    }
    result = await client.post(
        "/oauth2/device_authorization",
        data={"client_id": handle.client_id, "resource": RESOURCE_A},
    )
    assert result.json() == {"error": "invalid_target"}
    result = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": handle.client_id,
            "device_code": "test",
            "resource": RESOURCE_A,
        },
    )
    assert result.json() == {"error": "invalid_target"}


@pytest.mark.asyncio
async def test_resource_grant_respects_organization_and_callback(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """A resource assignment cannot bypass organization or redirect policy."""
    handle = await setup_resource_client(client, verified_user_credentials)
    code = await handle.authorize()
    client_path = f"{CLIENTS_PATH}/{handle.client_id}"
    replacement = {
        "name": "Test application",
        "grant_types": ["authorization_code", "refresh_token"],
        "scopes": ["read", "write", "openid"],
        "redirect_uris": ["https://client.example/new"],
        "is_confidential": False,
        "is_active": True,
        "requires_consent": True,
    }
    result = await client.put(client_path, json=replacement, headers=handle.headers)
    assert result.status_code == status.HTTP_200_OK
    assert (await client.post("/oauth2/token", data=code)).json()[
        "error"
    ] == "invalid_grant"
    replacement["redirect_uris"] = [CALLBACK]
    assert (
        await client.put(client_path, json=replacement, headers=handle.headers)
    ).status_code == status.HTTP_200_OK
    organization = await client.post(
        "/api/v1/server/organizations", headers=handle.headers, json={"name": "Foreign"}
    )
    result = await client.put(
        f"{client_path}/user-organizations",
        headers=handle.headers,
        json={
            "user_organization_access": "single",
            "organization_ids": [organization.json()["id"]],
        },
    )
    assert result.status_code == status.HTTP_200_OK
    response = await request_authorization_code(
        client, client_id=handle.client_id, resource=RESOURCE_A
    )
    assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == [
        "access_denied"
    ]


@pytest.mark.asyncio
async def test_scope_ceiling_restore_does_not_restore_assignment(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Narrowing removes the assignment scope and ends the session."""
    handle = await setup_resource_client(client, verified_user_credentials)
    issued = await handle.issue()
    sessions = await client.get("/api/v1/me/oauth2/sessions")
    assert sessions.json()["items"][0]["resource"] == RESOURCE_A
    for scopes in (["openid"], ["openid", "read"]):
        response = await client.put(
            f"{RESOURCES_PATH}/{handle.ids[RESOURCE_A]}",
            headers=handle.headers,
            json={"scopes": scopes, "is_active": True},
        )
        assert response.status_code == status.HTTP_200_OK
    response = await request_authorization_code(
        client, client_id=handle.client_id, resource=RESOURCE_A
    )
    assert parse_qs(urlsplit(response.headers["location"]).query)["error"] == [
        "invalid_scope"
    ]
    refresh = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "client_id": handle.client_id,
            "refresh_token": issued["refresh_token"],
        },
    )
    assert refresh.json()["error"] == "invalid_grant"


@pytest.mark.asyncio
async def test_default_grant_cannot_be_upgraded_to_resource(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Legacy codes and refresh tokens cannot be retargeted."""
    await create_public_authorization_code_client(app)
    login = await login_browser_session(client, verified_user_credentials)
    consent = await request_authorization_code(client, login_response=login)
    form = {
        "grant_type": "authorization_code",
        "client_id": str(PUBLIC_CLIENT_ID),
        "code": authorization_code_from_redirect(consent),
        "redirect_uri": CALLBACK,
        "code_verifier": CODE_VERIFIER,
    }
    rejected = await client.post("/oauth2/token", data=form | {"resource": RESOURCE_A})
    assert rejected.json() == {"error": "invalid_target"}
    missing_callback = await client.post(
        "/oauth2/token",
        data={key: value for key, value in form.items() if key != "redirect_uri"},
    )
    assert missing_callback.json()["error"] == "invalid_request"
    issued = await client.post("/oauth2/token", data=form)
    assert issued.status_code == status.HTTP_200_OK
    refresh = {
        "grant_type": "refresh_token",
        "client_id": str(PUBLIC_CLIENT_ID),
        "refresh_token": issued.json()["refresh_token"],
    }
    rejected = await client.post(
        "/oauth2/token", data=refresh | {"resource": RESOURCE_A}
    )
    assert rejected.json() == {"error": "invalid_target"}
    rotated = await client.post("/oauth2/token", data=refresh)
    assert rotated.status_code == status.HTTP_200_OK
    assert (
        decode_unverified_jwt_payload(rotated.json()["access_token"])["aud"]
        == app.state.settings.oauth2.access_token_audience
    )


@pytest.mark.asyncio
async def test_resource_reuse_revokes_the_rotated_family(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """A later replay through the issuing client ends the same bound family."""
    handle = await setup_resource_client(client, verified_user_credentials)
    issued = await handle.issue()
    form = {
        "grant_type": "refresh_token",
        "client_id": handle.client_id,
        "refresh_token": issued["refresh_token"],
        "resource": RESOURCE_A,
    }
    rotated = await client.post("/oauth2/token", data=form)
    assert rotated.status_code == status.HTTP_200_OK
    replay = await client.post("/oauth2/token", data=form)
    assert replay.json()["error"] == "invalid_grant"
    replacement = await client.post(
        "/oauth2/token", data=form | {"refresh_token": rotated.json()["refresh_token"]}
    )
    assert replacement.json()["error"] == "invalid_grant"


@pytest.mark.asyncio
async def test_client_scope_reduction_cannot_be_undone_by_expansion(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Removing a client scope invalidates grants and prunes the assignment."""
    handle = await setup_resource_client(client, verified_user_credentials)
    token_pair = await handle.issue()
    form = await handle.authorize()
    path = f"{CLIENTS_PATH}/{handle.client_id}"
    replacement = {
        "name": "Test application",
        "grant_types": ["authorization_code", "refresh_token"],
        "redirect_uris": [CALLBACK],
        "is_confidential": False,
        "requires_consent": True,
        "is_active": True,
    }
    for scopes in (["openid", "write"], ["openid", "write", "read"]):
        result = await client.put(
            path, headers=handle.headers, json=replacement | {"scopes": scopes}
        )
        assert result.status_code == status.HTTP_200_OK
    policy = (await client.get(handle.policy_path, headers=handle.headers)).json()
    assert policy["resource_policy"] == "resource_bound"
    assert all("read" not in item["scopes"] for item in policy["assignments"])
    assert (await client.post("/oauth2/token", data=form)).json()[
        "error"
    ] == "invalid_grant"
    refresh = await client.post(
        "/oauth2/token",
        data={
            "grant_type": "refresh_token",
            "client_id": handle.client_id,
            "refresh_token": token_pair["refresh_token"],
            "resource": RESOURCE_A,
        },
    )
    assert refresh.json()["error"] == "invalid_grant"
    denied = await request_authorization_code(
        client, client_id=handle.client_id, resource=RESOURCE_A
    )
    assert parse_qs(urlsplit(denied.headers["location"]).query)["error"] == [
        "invalid_scope"
    ]


@pytest.mark.asyncio
async def test_resource_disabled_during_consent_requires_new_authorization(
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """An old consent page cannot resurrect an authorization after reactivation."""
    handle = await setup_resource_client(client, verified_user_credentials)
    start = await client.get(
        "/oauth2/authorize",
        params={
            "client_id": handle.client_id,
            "redirect_uri": CALLBACK,
            "response_type": "code",
            "scope": "read",
            "resource": RESOURCE_A,
            "code_challenge_method": "S256",
            "code_challenge": create_s256_code_challenge(code_verifier=CODE_VERIFIER),
        },
    )
    tx = parse_qs(urlsplit(start.headers["location"]).query)["transaction_id"][0]
    consent = await client.get(start.headers["location"])
    assert RESOURCE_A in consent.text
    for active in (False, True):
        result = await client.put(
            f"{RESOURCES_PATH}/{handle.ids[RESOURCE_A]}",
            headers=handle.headers,
            json={"scopes": ["read", "write", "openid"], "is_active": active},
        )
        assert result.status_code == status.HTTP_200_OK
    decision = await client.post(
        "/oauth2/authorize/decision",
        headers=handle.headers,
        data={"transaction_id": tx, "decision": "approve"},
    )
    assert decision.status_code == status.HTTP_400_BAD_REQUEST
    assert "location" not in decision.headers
    tokens = await handle.issue()
    assert decode_unverified_jwt_payload(tokens["access_token"])["aud"] == RESOURCE_A
