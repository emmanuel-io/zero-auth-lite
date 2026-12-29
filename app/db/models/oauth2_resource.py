"""Protected OAuth resources and independent client permissions."""

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.mixins import CreatedAtMixin, PublicIdMixin, UpdatedAtMixin
from app.oauth2.specs import OAuth2Specs


class OAuth2ResourceDB(Base, PublicIdMixin, CreatedAtMixin, UpdatedAtMixin):
    """An immutable audience URI with an operator-managed scope ceiling."""

    __tablename__ = "oauth2_resource"
    __table_args__ = (
        CheckConstraint("length(uri) > 0", name="uri_not_blank"),
        CheckConstraint("json_type(scopes) = 'array'", name="scopes_array"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    uri: Mapped[str] = mapped_column(
        String(OAuth2Specs.RESOURCE_URI_LENGTH_MAX), unique=True
    )
    scopes: Mapped[list[str]] = mapped_column(JSON)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)


class OAuth2ClientResourceDB(Base):
    """A null grant scope list gives the client no authorization grant here."""

    __tablename__ = "oauth2_client_resource"
    __table_args__ = (
        CheckConstraint(
            "scopes IS NOT NULL OR can_introspect = 1", name="has_permission"
        ),
        CheckConstraint(
            "scopes IS NULL OR json_type(scopes) = 'array'", name="scopes_array"
        ),
    )

    client_id: Mapped[int] = mapped_column(
        ForeignKey("oauth2_client.id", ondelete="CASCADE"), primary_key=True
    )
    resource_id: Mapped[int] = mapped_column(
        ForeignKey("oauth2_resource.id", ondelete="RESTRICT"),
        primary_key=True,
        index=True,
    )
    scopes: Mapped[list[str] | None] = mapped_column(JSON(none_as_null=True))
    can_introspect: Mapped[bool] = mapped_column(Boolean)
