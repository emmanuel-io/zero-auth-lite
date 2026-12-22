"""Organization-scoped metadata service."""

from logging import getLogger

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors.common import ForbiddenOperationError, ObjectNotFoundError
from app.db.helpers import map_integrity_error
from app.db.models.organization import OrganizationDB
from app.identity.organizations.dtos import OrganizationReadDTO, OrganizationUpdateDTO
from app.security.principals import UserPrincipalContext
from app.security.roles import Role


logger = getLogger(__name__)


def _require_actor(actor_ctx: UserPrincipalContext) -> None:
    """Require an organization administrator at the service boundary."""
    if Role.ORGANIZATION_ADMIN not in actor_ctx.roles:
        raise ForbiddenOperationError


async def get_organization_metadata(
    db_session: AsyncSession, actor_ctx: UserPrincipalContext
) -> OrganizationReadDTO:
    """Read the authenticated user's organization metadata."""
    _require_actor(actor_ctx)
    row = await _get_row(db_session, actor_ctx)
    return OrganizationReadDTO.model_validate(row)


async def update_organization_metadata(
    db_session: AsyncSession,
    actor_ctx: UserPrincipalContext,
    *,
    dto: OrganizationUpdateDTO,
) -> OrganizationReadDTO:
    """Update the authenticated user's organization metadata."""
    _require_actor(actor_ctx)
    row = await _get_row(db_session, actor_ctx)
    try:
        async with db_session.begin_nested():
            row.name = dto.name
            await db_session.flush()
        await db_session.refresh(row)
    except IntegrityError as exc:
        raise map_integrity_error(exc) from exc
    return OrganizationReadDTO.model_validate(row)


async def _get_row(
    db_session: AsyncSession, actor_ctx: UserPrincipalContext
) -> OrganizationDB:
    """Resolve the organization selected by the authenticated principal."""
    row = await db_session.scalar(
        select(OrganizationDB).where(OrganizationDB.id == actor_ctx.organization_id)
    )
    if row is None:
        logger.error(
            "%s with id %s not found.",
            OrganizationDB.__name__,
            actor_ctx.organization_id,
        )
        raise ObjectNotFoundError
    return row
