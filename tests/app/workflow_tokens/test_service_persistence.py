"""Integration tests for persisted workflow-token behavior."""

import asyncio
from datetime import datetime, UTC

import pytest
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from app.identity.users.enums import UserEmailStatus
from app.workflow_tokens.enums import WorkflowTokenPurpose
from app.workflow_tokens.errors import (
    InvalidWorkflowTokenError,
    WorkflowTokenDerivationKeyError,
)
from app.workflow_tokens.service import WorkflowTokenService
from app.workflow_tokens.settings import WorkflowTokenSettings
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from tests.identifiers import deterministic_uuid


pytestmark = pytest.mark.integration


async def seed_user(
    session_factory: async_sessionmaker[AsyncSession], *, email: str
) -> int:
    """Create the email row that owns identity workflow tokens."""
    async with session_factory() as db_session:
        organization = (
            await db_session.execute(
                insert(OrganizationDB)
                .values(name=f"Organization {email}")
                .returning(OrganizationDB)
            )
        ).scalar_one()
        user = (
            await db_session.execute(
                insert(UserDB)
                .values(
                    hashed_password="unused-password-hash",  # noqa: S106
                    is_active=True,
                )
                .returning(UserDB)
            )
        ).scalar_one()
        user_email = (
            await db_session.execute(
                insert(UserEmailDB)
                .values(
                    user_id=user.id,
                    email=email,
                    normalized_email=email.lower(),
                    status=UserEmailStatus.CURRENT,
                    verified_at=datetime.now(UTC),
                )
                .returning(UserEmailDB)
            )
        ).scalar_one()
        db_session.add(
            OrganizationMembershipDB(
                user_id=user.id,
                organization_id=organization.id,
            )
        )
        await db_session.commit()
        return int(user_email.id)


@pytest.mark.asyncio
async def test_workflow_token_service_replaces_and_consumes_once(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Assert replacement, purpose checks, and atomic one-time consumption."""
    user_email_id = await seed_user(
        isolated_session_factory, email="consume@example.com"
    )
    async with isolated_session_factory() as db_session:
        service = WorkflowTokenService(
            db_session=db_session, settings=WorkflowTokenSettings()
        )
        first = await service.issue_token_for_event(
            event_id="1" * 32,
            event_occurred_at=datetime.now(UTC),
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.VERIFY_EMAIL,
        )
        second = await service.issue_token_for_event(
            event_id="2" * 32,
            event_occurred_at=datetime.now(UTC),
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.VERIFY_EMAIL,
        )
        assert first is not None
        assert second is not None

        with pytest.raises(InvalidWorkflowTokenError):
            await service.consume_token(
                token=first,
                purposes=frozenset({WorkflowTokenPurpose.VERIFY_EMAIL}),
            )
        with pytest.raises(InvalidWorkflowTokenError):
            await service.consume_token(
                token=second,
                purposes=frozenset({WorkflowTokenPurpose.RESET_PASSWORD}),
            )
        consumed = await service.consume_token(
            token=second,
            purposes=frozenset({WorkflowTokenPurpose.VERIFY_EMAIL}),
        )

        assert consumed.user_email_id == user_email_id
        assert consumed.used_at is not None
        with pytest.raises(InvalidWorkflowTokenError):
            await service.consume_token(
                token=second,
                purposes=frozenset({WorkflowTokenPurpose.VERIFY_EMAIL}),
            )


@pytest.mark.asyncio
async def test_workflow_token_service_reuses_unique_source_event(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Look up the persisted token metadata used by an outbox retry."""
    user_email_id = await seed_user(isolated_session_factory, email="event@example.com")
    async with isolated_session_factory() as db_session:
        service = WorkflowTokenService(
            db_session=db_session, settings=WorkflowTokenSettings()
        )
        occurred_at = datetime.now(UTC)
        created = await service.issue_token_for_event(
            event_id="e" * 32,
            event_occurred_at=occurred_at,
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.INVITE,
        )
        await db_session.commit()
        retried = await service.issue_token_for_event(
            event_id="e" * 32,
            event_occurred_at=occurred_at,
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.INVITE,
        )

    assert retried == created


@pytest.mark.asyncio
async def test_workflow_token_service_consumes_concurrently_only_once(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Allow only one transaction to consume the same workflow token."""
    user_email_id = await seed_user(
        isolated_session_factory, email="concurrent@example.com"
    )
    async with isolated_session_factory() as db_session:
        service = WorkflowTokenService(
            db_session=db_session, settings=WorkflowTokenSettings()
        )
        token = await service.issue_token_for_event(
            event_id="3" * 32,
            event_occurred_at=datetime.now(UTC),
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.RESET_PASSWORD,
        )
        assert token is not None
        await db_session.commit()

    async def consume_once() -> bool:
        async with isolated_session_factory() as db_session:
            service = WorkflowTokenService(
                db_session=db_session, settings=WorkflowTokenSettings()
            )
            try:
                await service.consume_token(
                    token=token,
                    purposes=frozenset({WorkflowTokenPurpose.RESET_PASSWORD}),
                )
                await db_session.commit()
            except InvalidWorkflowTokenError:
                return False
            return True

    results = await asyncio.gather(consume_once(), consume_once())

    assert results.count(True) == 1


@pytest.mark.asyncio
async def test_existing_event_cannot_be_rebound_to_another_purpose(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """An idempotency key cannot authorize a different credential workflow."""
    user_email_id = await seed_user(
        isolated_session_factory, email="event-purpose@example.com"
    )
    async with isolated_session_factory() as session:
        service = WorkflowTokenService(
            db_session=session, settings=WorkflowTokenSettings()
        )
        occurred_at = datetime.now(UTC)
        await service.issue_token_for_event(
            event_id="f" * 32,
            event_occurred_at=occurred_at,
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.VERIFY_EMAIL,
        )
        with pytest.raises(InvalidWorkflowTokenError):
            await service.issue_token_for_event(
                event_id="f" * 32,
                event_occurred_at=occurred_at,
                user_email_id=user_email_id,
                purpose=WorkflowTokenPurpose.RESET_PASSWORD,
            )


@pytest.mark.asyncio
async def test_reusing_a_key_id_with_different_secret_fails_without_changing_token(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Misconfigured rotation must not send a link unlike the persisted digest."""
    user_email_id = await seed_user(
        isolated_session_factory, email="key-mismatch@example.com"
    )
    async with isolated_session_factory() as session:
        original = WorkflowTokenService(
            db_session=session, settings=WorkflowTokenSettings()
        )
        occurred_at = datetime.now(UTC)
        token = await original.issue_token_for_event(
            event_id="d" * 32,
            event_occurred_at=occurred_at,
            user_email_id=user_email_id,
            purpose=WorkflowTokenPurpose.VERIFY_EMAIL,
        )
        misconfigured = WorkflowTokenService(
            db_session=session,
            settings=WorkflowTokenSettings(
                derivation_secret=deterministic_uuid("different-derivation-secret").hex
            ),
        )
        with pytest.raises(WorkflowTokenDerivationKeyError, match="does not match"):
            await misconfigured.issue_token_for_event(
                event_id="d" * 32,
                event_occurred_at=occurred_at,
                user_email_id=user_email_id,
                purpose=WorkflowTokenPurpose.VERIFY_EMAIL,
            )
        assert token is not None
        assert (
            await original.read_valid_token(
                token=token, purposes=frozenset({WorkflowTokenPurpose.VERIFY_EMAIL})
            )
        ).used_at is None
