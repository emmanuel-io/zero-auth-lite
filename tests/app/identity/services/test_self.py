"""Tests for current-user self-service."""

import pytest
from app.core.errors.common import ObjectNotFoundError
from app.db.models.user import UserDB
from app.identity.errors import CurrentPasswordMismatchError
from app.identity.services.self import UserSelfService
from app.identity.users.dtos import UserPasswordChangeDTO, UserSelfPatchDTO
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from .helpers import (
    build_lifecycle,
    create_organization,
    create_user,
    TEST_PASSWORD,
    user_context,
)


pytestmark = pytest.mark.integration
NEW_PASSWORD = "N3wS3cretPass1!"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105


@pytest.mark.asyncio
async def test_self_service_reads_and_patches_only_current_user(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Return public organization data and stage email changes for verification."""
    organization = await create_organization(
        isolated_session_factory, name="Self Service"
    )
    actor = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="self-service@example.com",
    )
    async with isolated_session_factory() as db_session:
        service = UserSelfService(
            db_session=db_session,
            user_ctx=user_context(actor),
            lifecycle=build_lifecycle(isolated_session_factory, db_session),
        )
        before = await service.read()
        after = await service.patch(
            data=UserSelfPatchDTO(email="self-service-new@example.com")
        )

    assert before.organization.name == organization.name
    assert str(after.email) == "self-service@example.com"
    assert str(after.pending_email) == "self-service-new@example.com"


@pytest.mark.asyncio
async def test_self_service_rejects_wrong_current_password(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Require the persisted credential before changing a password."""
    organization = await create_organization(
        isolated_session_factory, name="Self Password"
    )
    actor = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="self-password@example.com",
    )
    async with isolated_session_factory() as db_session:
        service = UserSelfService(
            db_session=db_session,
            user_ctx=user_context(actor),
            lifecycle=build_lifecycle(isolated_session_factory, db_session),
        )
        with pytest.raises(CurrentPasswordMismatchError):
            await service.change_password(
                data=UserPasswordChangeDTO(
                    current_password=WRONG_PASSWORD,
                    new_password=NEW_PASSWORD,
                )
            )


@pytest.mark.asyncio
async def test_self_service_changes_password(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Delegate password replacement through the shared lifecycle."""
    organization = await create_organization(
        isolated_session_factory, name="Self Password Change"
    )
    actor = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="self-password-change@example.com",
    )
    async with isolated_session_factory() as db_session:
        service = UserSelfService(
            db_session=db_session,
            user_ctx=user_context(actor),
            lifecycle=build_lifecycle(isolated_session_factory, db_session),
        )
        await service.change_password(
            data=UserPasswordChangeDTO(
                current_password=TEST_PASSWORD,
                new_password=NEW_PASSWORD,
            )
        )


@pytest.mark.asyncio
async def test_empty_self_patch_preserves_the_current_profile(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """An omitted patch leaves profile and security authority unchanged."""
    organization = await create_organization(
        isolated_session_factory, name="Self no-op"
    )
    actor = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="self-noop@example.com",
    )
    async with isolated_session_factory() as session:
        service = UserSelfService(
            db_session=session,
            user_ctx=user_context(actor),
            lifecycle=build_lifecycle(isolated_session_factory, session),
        )
        assert await service.patch(data=UserSelfPatchDTO()) == await service.read()


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["read", "password"])
async def test_self_service_rejects_a_deleted_identity(
    isolated_session_factory: async_sessionmaker[AsyncSession], operation: str
) -> None:
    """Stale service contexts cannot read or change an identity that was deleted."""
    organization = await create_organization(
        isolated_session_factory, name="Deleted self"
    )
    actor = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="deleted-self@example.com",
    )
    context = user_context(actor)
    async with isolated_session_factory.begin() as session:
        await session.execute(delete(UserDB).where(UserDB.id == actor.id))
    async with isolated_session_factory() as session:
        service = UserSelfService(
            db_session=session,
            user_ctx=context,
            lifecycle=build_lifecycle(isolated_session_factory, session),
        )
        if operation == "read":
            with pytest.raises(ObjectNotFoundError):
                await service.read()
        else:
            with pytest.raises(ObjectNotFoundError):
                await service.change_password(
                    data=UserPasswordChangeDTO(
                        current_password=TEST_PASSWORD, new_password=NEW_PASSWORD
                    )
                )
