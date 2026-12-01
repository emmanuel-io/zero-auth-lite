"""Add the independent local captured-email mailbox.

Revision ID: 20261201_0002
Revises: 20260917_0001
"""

import sqlalchemy as sa
from alembic import op


revision = "20261201_0002"
down_revision = "20260917_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Create bounded-mailbox persistence without changing identity tables."""
    op.create_table(
        "captured_email",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("sender", sa.JSON(), nullable=False),
        sa.Column("recipients", sa.JSON(), nullable=False),
        sa.Column("reply_to", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("text_body", sa.Text(), nullable=True),
        sa.Column("html_body", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_captured_email_expiry_after_creation"),
        ),
        sa.CheckConstraint(
            "text_body IS NOT NULL OR html_body IS NOT NULL",
            name=op.f("ck_captured_email_body_present"),
        ),
        sa.CheckConstraint(
            "length(subject) > 0", name=op.f("ck_captured_email_subject_present")
        ),
        sa.CheckConstraint(
            "json_array_length(recipients) > 0",
            name=op.f("ck_captured_email_recipients_present"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_captured_email")),
        sqlite_autoincrement=True,
    )
    op.create_index(
        "ix_captured_email_expires_at_id", "captured_email", ["expires_at", "id"]
    )


def downgrade() -> None:
    """Remove captured mail while preserving all identity and outbox data."""
    op.drop_index("ix_captured_email_expires_at_id", table_name="captured_email")
    op.drop_table("captured_email")
