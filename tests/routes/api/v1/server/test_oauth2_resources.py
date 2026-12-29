"""Operator resource registry and client assignment contracts."""

import httpx
import pytest
from fastapi import status

from tests.fixtures.auth import UserCredentials
from tests.fixtures.settings import app_settings
from tests.identifiers import deterministic_uuid
from tests.routes.api.v1.server.oauth2_client_helpers import (
    create_public_client,
    operator_auth_headers,
    SERVER_CLIENTS_PATH,
)


RESOURCES = "/api/v1/server/oauth2/resources"


@pytest.mark.asyncio
async def test_resource_management(
    client: httpx.AsyncClient, verified_user_credentials: UserCredentials
) -> None:
    """Register one resource, replace client permissions and remove all assignments."""
    assert (await client.get(RESOURCES)).status_code == status.HTTP_401_UNAUTHORIZED
    headers = await operator_auth_headers(client, verified_user_credentials)
    registration = {"uri": "https://API.example/data", "scopes": ["read", "write"]}
    created = await client.post(RESOURCES, headers=headers, json=registration)
    assert created.status_code == status.HTTP_201_CREATED
    resource = created.json()
    assert resource["uri"] == "https://api.example/data"
    assert (
        await client.post(RESOURCES, headers=headers, json=registration)
    ).status_code == status.HTTP_409_CONFLICT
    assert (await client.get(RESOURCES, headers=headers)).json()["items"] == [resource]
    resource_id = resource["id"]
    assert (
        await client.get(f"{RESOURCES}/{resource_id}", headers=headers)
    ).json() == resource
    registered = await create_public_client(client, headers)
    path = f"{SERVER_CLIENTS_PATH}/{registered.json()['client_id']}/resources"
    assert (await client.get(path, headers=headers)).json() == {
        "resource_policy": "default",
        "assignments": [],
    }
    assignment = {
        "resource_id": resource_id,
        "scopes": ["read"],
        "can_introspect": False,
    }
    policy = {"resource_policy": "resource_bound", "assignments": [assignment]}
    assert (await client.put(path, headers=headers, json=policy)).json() == policy
    for invalid in (
        assignment | {"scopes": ["write"]},
        assignment | {"scopes": ["read", "read"]},
        assignment | {"can_introspect": True},
        assignment | {"scopes": None},
    ):
        result = await client.put(
            path, headers=headers, json=policy | {"assignments": [invalid]}
        )
        assert result.status_code == status.HTTP_400_BAD_REQUEST
    assert (await client.get(path, headers=headers)).json() == policy
    empty = policy | {"assignments": []}
    assert (await client.put(path, headers=headers, json=empty)).json() == empty
    assert (await client.get(path, headers=headers)).json() == empty


@pytest.mark.asyncio
@app_settings(oauth2={"access_token_audience": "https://reserved.example/api"})
async def test_resource_management_rejects_invalid_policy(
    client: httpx.AsyncClient, verified_user_credentials: UserCredentials
) -> None:
    """Reject invalid URI, unknown IDs and accidental duplicate assignments."""
    headers = await operator_auth_headers(client, verified_user_credentials)
    invalid = await client.post(
        RESOURCES, headers=headers, json={"uri": "http://api.example", "scopes": []}
    )
    assert invalid.status_code == status.HTTP_400_BAD_REQUEST
    reserved = await client.post(
        RESOURCES,
        headers=headers,
        json={"uri": "https://reserved.example/api", "scopes": ["read"]},
    )
    assert reserved.status_code == status.HTTP_400_BAD_REQUEST
    duplicate = await client.post(
        RESOURCES,
        headers=headers,
        json={"uri": "https://api.example", "scopes": ["read", "read"]},
    )
    assert duplicate.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
    missing = deterministic_uuid("missing")
    assert (
        await client.get(f"{SERVER_CLIENTS_PATH}/{missing}/resources", headers=headers)
    ).status_code == status.HTTP_404_NOT_FOUND
    assert (
        await client.get(f"{RESOURCES}/{missing}", headers=headers)
    ).status_code == status.HTTP_404_NOT_FOUND
    registered = await create_public_client(client, headers)
    path = f"{SERVER_CLIENTS_PATH}/{registered.json()['client_id']}/resources"
    item = {"resource_id": str(missing), "scopes": ["read"]}
    for assignments, expected in [
        ([item], status.HTTP_404_NOT_FOUND),
        ([item, item], status.HTTP_400_BAD_REQUEST),
    ]:
        response = await client.put(
            path,
            headers=headers,
            json={"resource_policy": "resource_bound", "assignments": assignments},
        )
        assert response.status_code == expected
