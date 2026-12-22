"""Current-user profile and account self-service."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors.common import ObjectNotFoundError
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.identity.organizations.dtos import OrganizationSelfReadDTO
from app.identity.services.lifecycle import UserLifecycleService
from app.identity.users.commands import UserUpdateCommand
from app.identity.users.dtos import (
    to_user_self_read_dto,
    UserPasswordChangeDTO,
    UserSelfPatchDTO,
    UserSelfReadDTO,
)
from app.identity.users.emails import active_email_loader
from app.identity.users.enums import EmailUpdatePolicy
from app.security.principals import UserPrincipalContext


async def _read_target(
    db_session: AsyncSession, user_ctx: UserPrincipalContext
) -> tuple[UserDB, OrganizationMembershipDB]:
    """Read the current user by its internal identifier."""
    row = (
        await db_session.execute(
            select(UserDB, OrganizationMembershipDB)
            .options(active_email_loader())
            .join(
                OrganizationMembershipDB,
                OrganizationMembershipDB.user_id == UserDB.id,
            )
            .where(UserDB.id == user_ctx.user_id)
        )
    ).one_or_none()
    if row is None:
        raise ObjectNotFoundError
    return row[0], row[1]


async def _read_with_organization(
    db_session: AsyncSession, user_ctx: UserPrincipalContext
) -> tuple[UserDB, OrganizationMembershipDB, OrganizationSelfReadDTO]:
    """Read the current user and its public organization data."""
    row = (
        await db_session.execute(
            select(UserDB, OrganizationMembershipDB, OrganizationDB)
            .options(active_email_loader())
            .join(
                OrganizationMembershipDB,
                OrganizationMembershipDB.user_id == UserDB.id,
            )
            .join(
                OrganizationDB,
                OrganizationDB.id == OrganizationMembershipDB.organization_id,
            )
            .where(UserDB.id == user_ctx.user_id)
        )
    ).one_or_none()
    if row is None:
        raise ObjectNotFoundError
    user, membership, organization = row
    return (
        user,
        membership,
        OrganizationSelfReadDTO.model_validate(organization),
    )


async def read_own_profile(
    db_session: AsyncSession, user_ctx: UserPrincipalContext
) -> UserSelfReadDTO:
    """Read the current user's profile and organization."""
    user, membership, organization = await _read_with_organization(db_session, user_ctx)
    return to_user_self_read_dto(user, organization, membership.role)


async def update_own_profile(
    db_session: AsyncSession,
    user_ctx: UserPrincipalContext,
    lifecycle: UserLifecycleService,
    *,
    data: UserSelfPatchDTO,
) -> UserSelfReadDTO:
    """Patch fields managed directly by the current user."""
    command = UserUpdateCommand.model_validate(data.model_dump(exclude_unset=True))
    if not command.changes():
        return await read_own_profile(db_session, user_ctx)
    target, membership, organization = await _read_with_organization(
        db_session, user_ctx
    )
    row, membership = await lifecycle.update(
        target=target,
        membership=membership,
        command=command,
        email_policy=EmailUpdatePolicy.PENDING_VERIFICATION_ONLY,
    )
    return to_user_self_read_dto(row, organization, membership.role)


async def change_own_password(
    db_session: AsyncSession,
    user_ctx: UserPrincipalContext,
    lifecycle: UserLifecycleService,
    *,
    data: UserPasswordChangeDTO,
) -> None:
    """Change the current user's password."""
    target, _membership = await _read_target(db_session, user_ctx)
    await lifecycle.change_password_autonomously(target=target, data=data)


async def delete_own_account(
    db_session: AsyncSession,
    user_ctx: UserPrincipalContext,
    lifecycle: UserLifecycleService,
) -> None:
    """Delete the current user's account."""
    target, membership = await _read_target(db_session, user_ctx)
    await lifecycle.delete(targets=((target, membership),))
