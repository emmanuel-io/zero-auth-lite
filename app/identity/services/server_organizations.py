"""Server-wide organization service."""

from uuid import UUID

from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors.common import ForbiddenOperationError, ObjectNotFoundError
from app.db.helpers import map_integrity_error
from app.db.models.organization import OrganizationDB
from app.identity.organizations.dtos import (
    OrganizationCreateDTO,
    OrganizationReadDTO,
    OrganizationUpdateDTO,
)
from app.security.principals import UserPrincipalContext


def _require_actor(actor_ctx: UserPrincipalContext) -> None:
    """Require server-operator authority."""
    if not actor_ctx.is_operator:
        raise ForbiddenOperationError


async def list_organizations(
    db_session: AsyncSession,
    actor_ctx: UserPrincipalContext,
    *,
    offset: int = 0,
    limit: int = 20,
) -> list[OrganizationReadDTO]:
    """List organizations through the operator boundary."""
    _require_actor(actor_ctx)
    rows = await db_session.scalars(
        select(OrganizationDB)
        .order_by(func.lower(OrganizationDB.name), OrganizationDB.id)
        .offset(offset)
        .limit(limit)
    )
    return [OrganizationReadDTO.model_validate(row) for row in rows]


async def count_organizations(
    db_session: AsyncSession, actor_ctx: UserPrincipalContext
) -> int:
    """Count all organizations through the operator boundary."""
    _require_actor(actor_ctx)
    return int(
        await db_session.scalar(select(func.count()).select_from(OrganizationDB)) or 0
    )


async def create_organization(
    db_session: AsyncSession,
    actor_ctx: UserPrincipalContext,
    *,
    dto: OrganizationCreateDTO,
) -> OrganizationReadDTO:
    """Create an organization through the operator boundary."""
    _require_actor(actor_ctx)
    try:
        async with db_session.begin_nested():
            row = (
                await db_session.execute(
                    insert(OrganizationDB)
                    .values(**dto.model_dump())
                    .returning(OrganizationDB)
                )
            ).scalar_one()
            await db_session.flush()
    except IntegrityError as exc:
        raise map_integrity_error(exc) from exc
    return OrganizationReadDTO.model_validate(row)


async def get_organization(
    db_session: AsyncSession, actor_ctx: UserPrincipalContext, *, organization_id: UUID
) -> OrganizationReadDTO:
    """Retrieve an organization by public ID."""
    _require_actor(actor_ctx)
    row = await _get_row(db_session, organization_id=organization_id)
    return OrganizationReadDTO.model_validate(row)


async def update_organization(
    db_session: AsyncSession,
    actor_ctx: UserPrincipalContext,
    *,
    organization_id: UUID,
    dto: OrganizationUpdateDTO,
) -> OrganizationReadDTO:
    """Update an organization through the operator boundary."""
    _require_actor(actor_ctx)
    row = await _get_row(db_session, organization_id=organization_id)
    try:
        async with db_session.begin_nested():
            row.name = dto.name
            await db_session.flush()
        await db_session.refresh(row)
    except IntegrityError as exc:
        raise map_integrity_error(exc) from exc
    return OrganizationReadDTO.model_validate(row)


async def _get_row(
    db_session: AsyncSession, *, organization_id: UUID
) -> OrganizationDB:
    """Resolve an organization by public ID."""
    row = await db_session.scalar(
        select(OrganizationDB).where(OrganizationDB.public_id == organization_id)
    )
    if row is None:
        raise ObjectNotFoundError
    return row
