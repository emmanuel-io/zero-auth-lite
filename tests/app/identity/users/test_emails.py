"""Integration tests for persisted user email lifecycle invariants."""

from datetime import datetime, UTC

import pytest
from app.db.models.user import UserDB, UserEmailDB
from app.identity.users.emails import (
    active_email_predicate,
    create_user_email,
    retire_email,
)
from app.identity.users.enums import UserEmailStatus
from sqlalchemy import insert, select
from sqlalchemy.dialects import sqlite
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession


pytestmark = pytest.mark.integration


@pytest.mark.asyncio
@pytest.mark.parametrize("current_only", [False, True])
async def test_normalized_email_lookup_uses_active_address_index(
    isolated_session_factory: async_sessionmaker[AsyncSession], *, current_only: bool
) -> None:
    """Use the partial index with bound email and optional current-status values."""
    statement = select(UserEmailDB.id).where(
        UserEmailDB.normalized_email == "lookup@example.com",
        active_email_predicate(),
    )
    if current_only:
        statement = statement.where(UserEmailDB.status == UserEmailStatus.CURRENT)
    compiled = statement.compile(dialect=sqlite.dialect())
    parameters = tuple(compiled.params[key] for key in compiled.positiontup or ())
    async with isolated_session_factory() as session:
        connection = await session.connection()
        plan = await connection.exec_driver_sql(
            f"EXPLAIN QUERY PLAN {compiled}", parameters
        )
        details = " ".join(row["detail"] for row in plan.mappings()).replace(
            "USING COVERING INDEX", "USING INDEX"
        )
    assert "SEARCH user_email USING INDEX uq_user_email_active_normalized" in details


async def _create_user(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> int:
    """Persist a minimal account and return its internal identifier."""
    async with isolated_session_factory() as session:
        user_id = await session.scalar(
            insert(UserDB)
            .values(hashed_password="unused")  # noqa: S106
            .returning(UserDB.id)
        )
        assert user_id is not None
        await session.commit()
        return int(user_id)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("first_status", "second_status"),
    [
        (UserEmailStatus.CURRENT, UserEmailStatus.CURRENT),
        (UserEmailStatus.PENDING, UserEmailStatus.PENDING),
    ],
)
async def test_user_has_at_most_one_email_in_each_active_state(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    first_status: UserEmailStatus,
    second_status: UserEmailStatus,
) -> None:
    """Enforce one current and one pending address per user in SQLite."""
    user_id = await _create_user(isolated_session_factory)
    async with isolated_session_factory() as session:
        session.add(
            UserEmailDB(
                user_id=user_id,
                email=f"first-{first_status}@example.com",
                normalized_email=f"first-{first_status}@example.com",
                status=first_status,
            )
        )
        await session.commit()
        session.add(
            UserEmailDB(
                user_id=user_id,
                email=f"second-{second_status}@example.com",
                normalized_email=f"second-{second_status}@example.com",
                status=second_status,
            )
        )
        with pytest.raises(IntegrityError):
            await session.flush()


@pytest.mark.asyncio
async def test_active_normalized_email_is_unique_across_users(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Prevent current and pending addresses from claiming the same identity."""
    current_user_id = await _create_user(isolated_session_factory)
    pending_user_id = await _create_user(isolated_session_factory)
    async with isolated_session_factory() as session:
        session.add(
            UserEmailDB(
                user_id=current_user_id,
                email="Unique@Example.com",
                normalized_email="unique@example.com",
                status=UserEmailStatus.CURRENT,
            )
        )
        await session.commit()
        session.add(
            UserEmailDB(
                user_id=pending_user_id,
                email="unique@example.com",
                normalized_email="unique@example.com",
                status=UserEmailStatus.PENDING,
            )
        )
        with pytest.raises(IntegrityError):
            await session.flush()


@pytest.mark.asyncio
async def test_retired_email_can_be_reused_and_preserves_history(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Release normalized ownership while retaining the retired address row."""
    first_user_id = await _create_user(isolated_session_factory)
    second_user_id = await _create_user(isolated_session_factory)
    async with isolated_session_factory() as session:
        original = await create_user_email(
            session,
            user_id=first_user_id,
            email="Reusable@Example.com",
            status=UserEmailStatus.CURRENT,
            verified_at=datetime.now(UTC),
        )
        await retire_email(session, email=original)
        replacement = await create_user_email(
            session,
            user_id=second_user_id,
            email="reusable@example.com",
            status=UserEmailStatus.CURRENT,
        )
        await session.commit()

        history = list(
            await session.scalars(select(UserEmailDB).order_by(UserEmailDB.id))
        )

    assert original.status == UserEmailStatus.RETIRED
    assert original.retired_at is not None
    assert replacement.status == UserEmailStatus.CURRENT
    assert [row.email for row in history] == [
        "Reusable@example.com",
        "reusable@example.com",
    ]
    assert {row.normalized_email for row in history} == {"reusable@example.com"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "verified_at", "retired_at"),
    [
        (UserEmailStatus.PENDING, datetime.now(UTC), None),
        (UserEmailStatus.PENDING, None, datetime.now(UTC)),
        (UserEmailStatus.CURRENT, None, datetime.now(UTC)),
        (UserEmailStatus.RETIRED, None, None),
    ],
)
async def test_email_state_timestamps_are_constrained(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    status: UserEmailStatus,
    verified_at: datetime | None,
    retired_at: datetime | None,
) -> None:
    """Reject timestamp combinations that contradict an address state."""
    user_id = await _create_user(isolated_session_factory)
    async with isolated_session_factory() as session:
        session.add(
            UserEmailDB(
                user_id=user_id,
                email=f"invalid-{status}@example.com",
                normalized_email=f"invalid-{status}@example.com",
                status=status,
                verified_at=verified_at,
                retired_at=retired_at,
            )
        )
        with pytest.raises(IntegrityError):
            await session.flush()
