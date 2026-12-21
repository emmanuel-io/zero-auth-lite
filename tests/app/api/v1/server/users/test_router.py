"""Tests for operator user API route handlers."""

import pytest
from app.api.v1.server.users.router import (
    create_user,
    delete_user,
    get_user,
    list_users,
    patch_user,
    replace_user,
)
from app.api.v1.server.users.schemas import (
    ServerUserCreateRequest,
    ServerUserPatchRequest,
    ServerUserReplaceRequest,
    ServerUserSearchQuery,
)
from fastapi import status

from tests.fixtures.api import (
    TEST_LIST_LIMIT,
    TEST_LIST_OFFSET,
    TEST_ORGANIZATION_PUBLIC_ID,
    TEST_USER_PUBLIC_ID,
)
from tests.identifiers import (
    PublicId,
)
from tests.mocks.api import FakeServerUsersService


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_operator_user_routes_call_service() -> None:
    """Assert operator user handlers return direct response models."""
    service = FakeServerUsersService()
    user_path_id = PublicId(TEST_USER_PUBLIC_ID)
    organization_path_id = PublicId(TEST_ORGANIZATION_PUBLIC_ID)

    list_response = await list_users(
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
        query=ServerUserSearchQuery(
            offset=TEST_LIST_OFFSET,
            limit=TEST_LIST_LIMIT,
            organization_id=organization_path_id,
        ),
    )
    create_response = await create_user(
        payload=ServerUserCreateRequest(
            organization_id=organization_path_id,
            email="new@example.com",
        ),
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
    )
    get_response = await get_user(
        user_id=user_path_id,
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
    )
    patch_response = await patch_user(
        user_id=user_path_id,
        payload=ServerUserPatchRequest(email="patched@example.com", is_operator=True),
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
    )
    replace_response = await replace_user(
        user_id=user_path_id,
        payload=ServerUserReplaceRequest(
            organization_id=organization_path_id,
            email="updated@example.com",
            first_name="Updated",
            last_name="User",
            is_active=True,
            role="member",
            is_operator=True,
            email_verified=True,
        ),
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
    )
    delete_response = await delete_user(
        user_id=user_path_id,
        users_service=service,  # type: ignore[arg-type]  # ty: ignore[invalid-argument-type]
    )

    assert list_response.total == 1
    assert list_response.limit == TEST_LIST_LIMIT
    assert list_response.offset == TEST_LIST_OFFSET
    assert str(create_response.email) == "new@example.com"
    assert get_response.public_id == TEST_USER_PUBLIC_ID
    assert str(patch_response.email) == "patched@example.com"
    assert str(replace_response.email) == "updated@example.com"
    assert delete_response.status_code == status.HTTP_204_NO_CONTENT
