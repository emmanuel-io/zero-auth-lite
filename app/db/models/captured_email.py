"""Locally captured rendered mail, independent of events and workflow tokens."""

from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, JSON, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class CapturedEmailDB(Base):
    """One accepted local delivery; its integer identifier is also a list cursor."""

    __tablename__ = "captured_email"
    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="expiry_after_creation"),
        CheckConstraint(
            "text_body IS NOT NULL OR html_body IS NOT NULL", name="body_present"
        ),
        CheckConstraint("length(subject) > 0", name="subject_present"),
        CheckConstraint("json_array_length(recipients) > 0", name="recipients_present"),
        Index("ix_captured_email_expires_at_id", "expires_at", "id"),
        {"sqlite_autoincrement": True},
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sender: Mapped[dict[str, str | None]] = mapped_column(JSON, nullable=False)
    recipients: Mapped[list[dict[str, str | None]]] = mapped_column(
        JSON, nullable=False
    )
    reply_to: Mapped[dict[str, str | None] | None] = mapped_column(
        JSON(none_as_null=True), nullable=True
    )
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    text_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    html_body: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
