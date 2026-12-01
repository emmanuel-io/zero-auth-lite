"""Bounded mailbox queries for a future reader; no HTTP or authorization surface."""

from datetime import datetime, UTC

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.time import as_utc_aware
from app.db.models.captured_email import CapturedEmailDB
from app.mail.schemas import EmailAddress


class CapturedEmailSummary(BaseModel):
    """Envelope and lifecycle metadata without loading message bodies."""

    model_config = ConfigDict(frozen=True)

    id: int
    sender: EmailAddress
    recipients: list[EmailAddress]
    reply_to: EmailAddress | None
    subject: str
    created_at: datetime
    expires_at: datetime


class CapturedEmail(CapturedEmailSummary):
    """One rendered local message, including both available body alternatives."""

    text_body: str | None
    html_body: str | None


class CaptureMailbox:
    """Read unexpired messages using an explicitly owned caller session."""

    def __init__(self, session: AsyncSession) -> None:
        """Keep the caller's read transaction composable."""
        self.session = session

    async def list_messages(
        self,
        *,
        limit: int = 25,
        before_id: int | None = None,
        now: datetime | None = None,
    ) -> list[CapturedEmailSummary]:
        """List newest first with an exclusive cursor and at most 100 rows."""
        if not 1 <= limit <= 100:  # noqa: PLR2004
            msg = "Mailbox list limit must be between 1 and 100"
            raise ValueError(msg)
        columns = [
            getattr(CapturedEmailDB, name) for name in CapturedEmailSummary.model_fields
        ]
        query = select(*columns).where(
            CapturedEmailDB.expires_at > (now or datetime.now(UTC))
        )
        if before_id is not None:
            query = query.where(CapturedEmailDB.id < before_id)
        rows = (
            await self.session.execute(
                query.order_by(CapturedEmailDB.id.desc()).limit(limit)
            )
        ).mappings()
        return [self._read_summary(dict(row)) for row in rows]

    async def get_message(
        self, message_id: int, *, now: datetime | None = None
    ) -> CapturedEmail | None:
        """Retrieve one visible message without changing workflow state."""
        row = await self.session.scalar(
            select(CapturedEmailDB).where(
                CapturedEmailDB.id == message_id,
                CapturedEmailDB.expires_at > (now or datetime.now(UTC)),
            )
        )
        if row is None:
            return None
        values = {name: getattr(row, name) for name in CapturedEmail.model_fields}
        values["created_at"] = as_utc_aware(row.created_at)
        values["expires_at"] = as_utc_aware(row.expires_at)
        return CapturedEmail.model_validate(values)

    @staticmethod
    def _read_summary(values: dict[str, object]) -> CapturedEmailSummary:
        """Restore UTC awareness lost in SQLite's DATETIME representation."""
        for name in ("created_at", "expires_at"):
            value = values[name]
            assert isinstance(value, datetime)  # noqa: S101
            values[name] = as_utc_aware(value)
        return CapturedEmailSummary.model_validate(values)
