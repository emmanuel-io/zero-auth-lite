"""Tests for operator user API route handlers."""

from unittest.mock import AsyncMock, MagicMock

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
from app.identity.services.lifecycle import UserLifecycleService
from app.security.principals import UserPrincipalContext
from fastapi import status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.server.users import router
from tests.fixtures.api import (
    TEST_LIST_LIMIT,
    TEST_LIST_OFFSET,
    TEST_ORGANIZATION_PUBLIC_ID,
    TEST_USER_PUBLIC_ID,
)
from tests.identifiers import (
    PublicId,
)
from tests.mocks.api import FakeServerUsersService, user_operation_double


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_operator_user_routes_call_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assert operator user handlers return direct response models."""
    service = FakeServerUsersService()
    session = AsyncMock(spec=AsyncSession)
    actor = MagicMock(spec=UserPrincipalContext)
    lifecycle = MagicMock(spec=UserLifecycleService)
    monkeypatch.setattr(
        router, "create_server_user", user_operation_double(service.create)
    )
    monkeypatch.setattr(
        router, "delete_server_user", user_operation_double(service.delete)
    )
    monkeypatch.setattr(router, "get_server_user", user_operation_double(service.get))
    monkeypatch.setattr(
        router, "patch_server_user", user_operation_double(service.patch)
    )
    monkeypatch.setattr(
        router, "replace_server_user", user_operation_double(service.replace)
    )
    monkeypatch.setattr(
        router, "search_server_users", user_operation_double(service.search)
    )
    user_path_id = PublicId(TEST_USER_PUBLIC_ID)
    organization_path_id = PublicId(TEST_ORGANIZATION_PUBLIC_ID)

    list_response = await list_users(
        db_session=session,
        actor=actor,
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
        db_session=session,
        actor=actor,
        lifecycle=lifecycle,
    )
    get_response = await get_user(
        user_id=user_path_id,
        db_session=session,
        actor=actor,
    )
    patch_response = await patch_user(
        user_id=user_path_id,
        payload=ServerUserPatchRequest(email="patched@example.com", is_operator=True),
        db_session=session,
        actor=actor,
        lifecycle=lifecycle,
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
        db_session=session,
        actor=actor,
        lifecycle=lifecycle,
    )
    delete_response = await delete_user(
        user_id=user_path_id,
        db_session=session,
        actor=actor,
        lifecycle=lifecycle,
    )

    assert list_response.total == 1
    assert list_response.limit == TEST_LIST_LIMIT
    assert list_response.offset == TEST_LIST_OFFSET
    assert str(create_response.email) == "new@example.com"
    assert get_response.public_id == TEST_USER_PUBLIC_ID
    assert str(patch_response.email) == "patched@example.com"
    assert str(replace_response.email) == "updated@example.com"
    assert delete_response.status_code == status.HTTP_204_NO_CONTENT
