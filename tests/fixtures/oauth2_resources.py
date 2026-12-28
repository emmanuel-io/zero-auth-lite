"""Disposable resource registry and client setup through the operator API."""

from dataclasses import dataclass

import httpx
from fastapi import status

from tests.fixtures.auth import login_browser, UserCredentials
from tests.fixtures.oauth2 import (
    authorization_code_from_redirect,
    CODE_VERIFIER,
    request_authorization_code,
)


RESOURCE_A = "https://a.example/mcp"
RESOURCE_B = "https://b.example/mcp"
RESOURCE_C = "https://c.example/mcp"
RESOURCES_PATH = "/api/v1/server/oauth2/resources"
CLIENTS_PATH = "/api/v1/server/oauth2/clients"
CALLBACK = "https://client.example/callback"


@dataclass(frozen=True)
class ResourceClient:
    """A registered public client and two authorized targets."""

    client: httpx.AsyncClient
    client_id: str
    login: httpx.Response
    headers: dict[str, str]
    ids: dict[str, str]

    @property
    def policy_path(self) -> str:
        """Return the client resource policy endpoint."""
        return f"{CLIENTS_PATH}/{self.client_id}/resources"

    async def authorize(
        self, resource: str = RESOURCE_A, *, scope: str = "read"
    ) -> dict[str, str]:
        """Run consent and return a code redemption form."""
        response = await request_authorization_code(
            self.client,
            login_response=self.login,
            client_id=self.client_id,
            resource=resource,
            scope=scope,
        )
        assert response.status_code == status.HTTP_302_FOUND
        return {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "code": authorization_code_from_redirect(response),
            "redirect_uri": CALLBACK,
            "code_verifier": CODE_VERIFIER,
            "resource": resource,
        }

    async def issue(self, resource: str = RESOURCE_A) -> dict[str, str]:
        """Obtain one access and refresh pair."""
        result = await self.client.post(
            "/oauth2/token", data=await self.authorize(resource)
        )
        assert result.status_code == status.HTTP_200_OK
        return result.json()


async def setup_resource_client(
    client: httpx.AsyncClient, credentials: UserCredentials
) -> ResourceClient:
    """Register two allowed resources and a third unassigned resource."""
    login = await login_browser(client, credentials)
    headers = {"Origin": str(client.base_url).rstrip("/")}
    headers.update(
        {
            name: value
            for name, value in login.headers.items()
            if name.lower().startswith("x-csrf")
        }
    )
    ids: dict[str, str] = {}
    for uri in (RESOURCE_A, RESOURCE_B, RESOURCE_C):
        registered = await client.post(
            RESOURCES_PATH,
            headers=headers,
            json={"uri": uri, "scopes": ["read", "write", "openid"]},
        )
        assert registered.status_code == status.HTTP_201_CREATED
        ids[uri] = registered.json()["public_id"]
    result = await client.post(
        CLIENTS_PATH,
        headers=headers,
        json={
            "name": "Test application",
            "grant_types": ["authorization_code", "refresh_token"],
            "redirect_uris": [CALLBACK],
            "scopes": ["read", "write", "openid"],
        },
    )
    assert result.status_code == status.HTTP_201_CREATED
    handle = ResourceClient(client, result.json()["client_id"], login, headers, ids)
    policy = {
        "resource_policy": "resource_bound",
        "assignments": [
            {"resource_id": ids[RESOURCE_A], "scopes": ["read", "openid"]},
            {"resource_id": ids[RESOURCE_B], "scopes": ["read", "write"]},
        ],
    }
    assert (
        await client.put(handle.policy_path, headers=headers, json=policy)
    ).status_code == status.HTTP_200_OK
    return handle
