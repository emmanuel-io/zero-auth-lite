"""Bind OAuth grants to registered protected resources."""

import sqlalchemy as sa
from alembic import op


revision = "20261228_0003"
down_revision = "20261201_0002"
branch_labels = None
depends_on = None

_BOUND_TABLES = (
    "oauth2_authorization_transaction",
    "oauth2_authorization_code",
    "oauth2_session",
)


def upgrade() -> None:
    """Preserve existing grants and clients under the default audience."""
    op.create_table(
        "oauth2_resource",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("public_id", sa.Uuid(), nullable=False),
        sa.Column("uri", sa.String(1024), nullable=False, unique=True),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("length(uri) > 0", name="uri_not_blank"),
        sa.CheckConstraint("json_type(scopes) = 'array'", name="scopes_array"),
    )
    op.create_index(
        "ix_oauth2_resource_public_id", "oauth2_resource", ["public_id"], unique=True
    )
    op.create_table(
        "oauth2_client_resource",
        sa.Column(
            "client_id",
            sa.Integer(),
            sa.ForeignKey("oauth2_client.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "resource_id",
            sa.Integer(),
            sa.ForeignKey("oauth2_resource.id", ondelete="RESTRICT"),
            primary_key=True,
        ),
        sa.Column("scopes", sa.JSON(none_as_null=True), nullable=True),
        sa.Column("can_introspect", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            "scopes IS NOT NULL OR can_introspect = 1", name="has_permission"
        ),
        sa.CheckConstraint(
            "scopes IS NULL OR json_type(scopes) = 'array'", name="scopes_array"
        ),
    )
    op.create_index(
        "ix_oauth2_client_resource_resource_id",
        "oauth2_client_resource",
        ["resource_id"],
    )

    # SQLite supports inline constraints on added columns. Avoid copying
    # parent tables with cascading foreign keys and live token families.
    op.execute(
        "ALTER TABLE oauth2_client ADD COLUMN resource_policy VARCHAR(14) "
        "NOT NULL DEFAULT 'default' CONSTRAINT ck_oauth2_client_resource_policy_valid "
        "CHECK (resource_policy IN ('default', 'resource_bound'))"
    )
    for table in _BOUND_TABLES:
        op.execute(
            f"ALTER TABLE {table} ADD COLUMN resource_id INTEGER "
            f"CONSTRAINT fk_{table}_resource_id_oauth2_resource "
            "REFERENCES oauth2_resource(id)"
        )
        op.create_index(f"ix_{table}_resource_id", table, ["resource_id"])


def downgrade() -> None:
    """Refuse to turn a restricted registration into a default client."""
    connection = op.get_bind()
    if connection.scalar(
        sa.text(
            "SELECT EXISTS (SELECT 1 FROM oauth2_client WHERE resource_policy != 'default') "
            "OR EXISTS (SELECT 1 FROM oauth2_client_resource)"
        )
    ):
        msg = "Remove resource assignments and explicitly reset restricted clients before downgrade."
        raise RuntimeError(msg)
    for table in _BOUND_TABLES:
        if connection.scalar(
            sa.text(
                f"SELECT EXISTS (SELECT 1 FROM {table} WHERE resource_id IS NOT NULL)"
            )
        ):
            msg = "Resource-bound grant records must expire before downgrade."
            raise RuntimeError(msg)
    for table in _BOUND_TABLES:
        op.drop_index(f"ix_{table}_resource_id", table_name=table)
        op.drop_column(table, "resource_id")
    op.drop_column("oauth2_client", "resource_policy")
    op.drop_table("oauth2_client_resource")
    op.drop_table("oauth2_resource")
