"""Characterize the JSON user-list boundary for persisted values."""

from uuid import UUID

import httpx
import pytest
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from app.identity.users.enums import UserEmailStatus
from app.identity.users.specs import UserSpecs
from fastapi import FastAPI, status
from sqlalchemy import select, update

from tests.fixtures.auth import current_user_id_for_email, UserCredentials
from tests.routes.api.helpers import login_headers


pytestmark = [pytest.mark.api, pytest.mark.asyncio]

LIST_PATHS = ("/api/v1/server/users", "/api/v1/organization/users")
UUID_VERSION = 4
LEGACY_UUID = UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


async def test_user_lists_project_pending_email_without_internal_fields(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Normalize persisted email and filter the organization response."""
    await login_headers(client, verified_user_credentials)
    async with app.state.core_session_factory.begin() as session:
        user_id = await session.scalar(
            select(current_user_id_for_email(verified_user_credentials.email))
        )
        assert user_id is not None
        session.add(
            UserEmailDB(
                user_id=user_id,
                email="pending@EXAMPLE.COM",
                normalized_email="pending@example.com",
                status=UserEmailStatus.PENDING,
            )
        )

    server, organization = [await client.get(path) for path in LIST_PATHS]
    assert server.status_code == organization.status_code == status.HTTP_200_OK
    server_user, organization_user = (
        next(
            item
            for item in response.json()["items"]
            if item["email"] == verified_user_credentials.email
        )
        for response in (server, organization)
    )
    assert server_user["pending_email"] == "pending@example.com"
    assert server_user["id"] == organization_user["id"]
    assert UUID(server_user["id"]).version == UUID_VERSION
    assert UUID(server_user["organization_id"]).version == UUID_VERSION
    assert server_user["created_at"].endswith("Z")
    assert "public_id" not in server_user
    assert "is_operator" in server_user
    assert {
        key: value
        for key, value in server_user.items()
        if key not in {"is_operator", "organization_id"}
    } == organization_user


@pytest.mark.parametrize("path", LIST_PATHS)
@pytest.mark.parametrize(
    "invalid_field", ["current_email", "pending_email", "name", "id"]
)
async def test_user_lists_reject_malformed_persisted_data(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
    path: str,
    invalid_field: str,
) -> None:
    """Return the standard internal error for invalid persisted user fields."""
    await login_headers(client, verified_user_credentials)
    async with app.state.core_session_factory.begin() as session:
        organization_id = await session.scalar(
            select(OrganizationMembershipDB.organization_id).where(
                OrganizationMembershipDB.user_id
                == current_user_id_for_email(verified_user_credentials.email)
            )
        )
        assert organization_id is not None
        member = UserDB(
            first_name="Legacy",
            last_name="Member",
            hashed_password="unused-password-hash",  # noqa: S106
        )
        session.add(member)
        await session.flush()
        user_id = member.id
        session.add_all(
            [
                OrganizationMembershipDB(
                    user_id=user_id, organization_id=organization_id
                ),
                UserEmailDB(
                    user_id=user_id,
                    email="member@example.com",
                    normalized_email="member@example.com",
                    status=UserEmailStatus.CURRENT,
                ),
            ]
        )
        await session.flush()
        if invalid_field == "current_email":
            await session.execute(
                update(UserEmailDB)
                .where(UserEmailDB.user_id == user_id)
                .values(email="invalid-email")
            )
        elif invalid_field == "pending_email":
            session.add(
                UserEmailDB(
                    user_id=user_id,
                    email="invalid-email",
                    normalized_email="invalid-email",
                    status=UserEmailStatus.PENDING,
                )
            )
        elif invalid_field == "name":
            await session.execute(
                update(UserDB)
                .where(UserDB.id == user_id)
                .values(first_name="a" * (UserSpecs.FIRST_NAME_LENGTH_MAX + 1))
            )
        else:
            await session.execute(
                update(UserDB).where(UserDB.id == user_id).values(public_id=LEGACY_UUID)
            )

    await assert_internal_error(app, client, path)


async def test_server_list_rejects_non_v4_organization_id(
    app: FastAPI,
    client: httpx.AsyncClient,
    verified_user_credentials: UserCredentials,
) -> None:
    """Validate the public organization UUID separately from the service DTO."""
    await login_headers(client, verified_user_credentials)
    async with app.state.core_session_factory.begin() as session:
        await session.execute(update(OrganizationDB).values(public_id=LEGACY_UUID))

    await assert_internal_error(app, client, LIST_PATHS[0])


async def assert_internal_error(
    app: FastAPI, client: httpx.AsyncClient, path: str
) -> None:
    """Assert the wire error produced when reconstruction of a page fails."""
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url=client.base_url,
        cookies=client.cookies,
    ) as error_client:
        response = await error_client.get(path)

    assert response.status_code == status.HTTP_500_INTERNAL_SERVER_ERROR
    assert response.json() == {
        "code": "INTERNAL_ERROR",
        "message": "Internal server error.",
        "details": [],
    }
