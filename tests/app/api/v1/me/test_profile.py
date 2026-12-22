"""Tests for current-user API route handlers."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from app.api.v1.me.profile import change_password, delete_me, get_me, patch_me
from app.api.v1.me.schemas import (
    CurrentUserPasswordChangeRequest,
    CurrentUserProfilePatchRequest,
)
from app.browser_sessions.response_transport import (
    BrowserSessionCookieMutation,
    BrowserSessionCookieMutationKind,
)
from app.identity.services.lifecycle import UserLifecycleService
from app.identity.users.dtos import UserSelfPatchDTO
from app.security.principals import BrowserUserPrincipalContext, UserPrincipalContext
from fastapi import status
from fastapi.responses import Response
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import Request

from app.api.v1.me import profile
from tests.fixtures.api import TEST_PASSWORD
from tests.mocks.api import FakeUserSelfService


pytestmark = pytest.mark.unit
NEW_PASSWORD = "N3wSecretPass2!"  # noqa: S105


@pytest.mark.asyncio
async def test_me_routes_call_user_service(monkeypatch: pytest.MonkeyPatch) -> None:
    """Assert /me route handlers return service results."""
    service = FakeUserSelfService()
    session = AsyncMock(spec=AsyncSession)
    actor = MagicMock(spec=UserPrincipalContext)
    lifecycle = MagicMock(spec=UserLifecycleService)
    monkeypatch.setattr(
        profile, "read_own_profile", AsyncMock(return_value=await service.read())
    )
    update = AsyncMock(
        return_value=await service.patch(
            data=UserSelfPatchDTO(email="patched@example.com")
        )
    )
    monkeypatch.setattr(profile, "update_own_profile", update)

    get_response = await get_me(
        db_session=session,
        actor=actor,
    )
    patch_response = await patch_me(
        payload=CurrentUserProfilePatchRequest(email="patched@example.com"),
        db_session=session,
        actor=actor,
        lifecycle=lifecycle,
    )
    assert get_response.organization.name == "Test Organization"
    assert str(patch_response.email) == "patched@example.com"
    update.assert_awaited_once_with(
        session, actor, lifecycle, data=UserSelfPatchDTO(email="patched@example.com")
    )


@pytest.mark.asyncio
async def test_browser_account_routes_call_user_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assert browser-bound account handlers invoke user commands."""
    session = AsyncMock(spec=AsyncSession)
    actor = MagicMock(spec=BrowserUserPrincipalContext)
    lifecycle = MagicMock(spec=UserLifecycleService)
    change = AsyncMock()
    delete = AsyncMock()
    monkeypatch.setattr(profile, "change_own_password", change)
    monkeypatch.setattr(profile, "delete_own_account", delete)
    password_request = Request({"type": "http"})
    delete_request = Request({"type": "http"})

    password_response = await change_password(
        request=password_request,
        response=Response(),
        payload=CurrentUserPasswordChangeRequest(
            current_password=TEST_PASSWORD,
            new_password=NEW_PASSWORD,
        ),
        db_session=session,
        user_ctx=actor,
        lifecycle=lifecycle,
    )
    delete_response = await delete_me(
        request=delete_request,
        response=Response(),
        db_session=session,
        user_ctx=actor,
        lifecycle=lifecycle,
    )

    assert password_response.status_code == status.HTTP_204_NO_CONTENT
    change.assert_awaited_once()
    assert delete_response.status_code == status.HTTP_204_NO_CONTENT
    delete.assert_awaited_once_with(session, actor, lifecycle)
    for request in (password_request, delete_request):
        mutation = request.state.session_cookie_mutation
        assert isinstance(mutation, BrowserSessionCookieMutation)
        assert mutation.kind == BrowserSessionCookieMutationKind.CLEAR_ON_SUCCESS


@pytest.mark.negative
def test_me_update_payload_rejects_role_fields() -> None:
    """Assert self-service account payloads cannot include admin fields."""
    with pytest.raises(ValueError, match="role"):
        CurrentUserProfilePatchRequest.model_validate({"role": "admin"})


@pytest.mark.negative
def test_profile_payload_rejects_password_fields() -> None:
    """Keep credential changes out of the profile patch contract."""
    with pytest.raises(ValueError, match="password"):
        CurrentUserProfilePatchRequest.model_validate({"password": TEST_PASSWORD})


@pytest.mark.negative
@pytest.mark.parametrize("field", ["email", "first_name", "last_name"])
def test_profile_patch_rejects_explicit_nulls(field: str) -> None:
    """Keep omission as the only no-op signal at the HTTP PATCH boundary."""
    with pytest.raises(ValidationError, match="Explicit null is not allowed"):
        CurrentUserProfilePatchRequest.model_validate({field: None})
