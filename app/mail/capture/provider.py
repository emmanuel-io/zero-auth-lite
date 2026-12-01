"""Accept rendered mail by committing it to the canonical SQLite database."""

import asyncio
from datetime import datetime, timedelta, UTC
from typing import cast, TYPE_CHECKING

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from app.db.models.captured_email import CapturedEmailDB
from app.mail.errors import CapturedMessageTooLargeError
from app.mail.message import resolve_message
from app.mail.schemas import EmailMessage
from app.mail.settings import MailSettings


if TYPE_CHECKING:
    from sqlalchemy.engine import CursorResult


EVICTION_BATCH_SIZE = 100


class CaptureMailProvider:
    """Persist one delivery in its own short transaction before acknowledging it."""

    def __init__(
        self, settings: MailSettings, session_factory: async_sessionmaker[AsyncSession]
    ) -> None:
        """Reuse the owning process's database factory, never an active session."""
        self.settings = settings
        self.session_factory = session_factory

    async def send(self, message: EmailMessage) -> None:
        """Trim old captures and commit one effective envelope and rendered bodies."""
        message = resolve_message(message, self.settings)
        # Bound the UTF-8 JSON representation of the entire resolved message,
        # including its addresses and headers, rather than only body characters.
        if (
            len(message.model_dump_json().encode("utf-8"))
            > self.settings.capture.max_message_bytes
        ):
            raise CapturedMessageTooLargeError
        assert message.from_email is not None  # noqa: S101
        now = datetime.now(UTC)
        # DELETE acquires the writer lock before inspecting the count. Keep the
        # last eviction and insertion atomic so concurrent sends obey the bound.
        # A reduced limit can need several short, separately committed batches.
        oldest_ids = (
            select(CapturedEmailDB.id)
            .order_by(CapturedEmailDB.id.desc())
            .offset(self.settings.capture.max_messages - 1)
            .limit(EVICTION_BATCH_SIZE)
        )
        while True:
            async with self.session_factory() as session:
                result = cast(
                    "CursorResult[object]",
                    await session.execute(
                        delete(CapturedEmailDB).where(
                            CapturedEmailDB.id.in_(oldest_ids)
                        )
                    ),
                )
                if result.rowcount == EVICTION_BATCH_SIZE:
                    await session.commit()
                else:
                    self._insert(session, message, now)
                    await session.commit()
                    return
            await asyncio.sleep(0)

    def _insert(
        self, session: AsyncSession, message: EmailMessage, now: datetime
    ) -> None:
        """Stage one capture in the same writer transaction as the final eviction."""
        assert message.from_email is not None  # noqa: S101
        session.add(
            CapturedEmailDB(
                sender=message.from_email.model_dump(),
                recipients=[address.model_dump() for address in message.to],
                reply_to=message.reply_to.model_dump() if message.reply_to else None,
                subject=message.subject,
                text_body=message.text_body,
                html_body=message.html_body,
                created_at=now,
                expires_at=now
                + timedelta(seconds=self.settings.capture.retention_seconds),
            )
        )
