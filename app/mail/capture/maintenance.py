"""Incremental mailbox expiration owned by the outbox maintenance loop."""

import asyncio
from datetime import datetime, UTC
from typing import cast, TYPE_CHECKING

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from app.db.models.captured_email import CapturedEmailDB


if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult


async def drain_capture_cleanup(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    batch_size: int,
    stop_event: asyncio.Event,
) -> int:
    """Drain one fixed expiry cutoff, committing and checking shutdown per batch."""
    if batch_size < 1:
        msg = "Capture cleanup batch size must be positive"
        raise ValueError(msg)
    cutoff = datetime.now(UTC)
    expired_ids = (
        select(CapturedEmailDB.id)
        .where(CapturedEmailDB.expires_at <= cutoff)
        .order_by(CapturedEmailDB.expires_at, CapturedEmailDB.id)
        .limit(batch_size)
    )
    statement = delete(CapturedEmailDB).where(CapturedEmailDB.id.in_(expired_ids))
    total_deleted = 0
    while not stop_event.is_set():
        async with session_factory() as session:
            result = cast("CursorResult[object]", await session.execute(statement))
            deleted = int(result.rowcount or 0)
            await session.commit()
        total_deleted += deleted
        if deleted < batch_size:
            break
        await asyncio.sleep(0)
    return total_deleted
