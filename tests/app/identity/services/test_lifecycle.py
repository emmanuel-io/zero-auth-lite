"""Tests for actor-neutral user lifecycle behavior."""

import pytest
from app.db.models.organization_membership import OrganizationMembershipDB
from app.identity.services.access_invariants import UserAccessInvariantService
from app.identity.users.commands import (
    UserCreateCommand,
    UserOnboardingMode,
    UserUpdateCommand,
)
from app.identity.users.enums import EmailUpdatePolicy, OrganizationMembershipRole
from app.identity.users.errors import (
    InactiveUserInvitationError,
    LastActiveOperatorError,
    LastActiveOrganizationAdminError,
)
from app.notifications.events import AccountVerificationRequested, InviteCreated
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from .helpers import (
    build_lifecycle,
    create_organization,
    create_user,
    FakeNotificationPublisher,
    load_user,
)


pytestmark = pytest.mark.integration


@pytest.mark.asyncio
async def test_lifecycle_creates_invited_user_and_publishes_event(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Hash generated credentials before persisting an invited user."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Invite"
    )
    publisher = FakeNotificationPublisher()
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(
            isolated_session_factory, db_session, publisher=publisher
        )
        created, membership = await lifecycle.create(
            hashed_password=await lifecycle.prepare_creation_password_autonomously(),
            command=UserCreateCommand(
                organization_id=organization.id,
                email="lifecycle-invite@example.com",
                onboarding=UserOnboardingMode.INVITATION,
            ),
        )

    assert created.hashed_password
    assert created.invitation_pending is True
    assert membership.role is OrganizationMembershipRole.MEMBER
    assert any(isinstance(event, InviteCreated) for event in publisher.events)


@pytest.mark.asyncio
async def test_lifecycle_requests_verification_for_user_with_password(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Make administrator-created credentials usable after email verification."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Password"
    )
    publisher = FakeNotificationPublisher()
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(
            isolated_session_factory, db_session, publisher=publisher
        )
        created, _membership = await lifecycle.create(
            hashed_password=await lifecycle.prepare_creation_password_autonomously(
                password="S3cretPass1!"  # noqa: S106
            ),
            command=UserCreateCommand(
                organization_id=organization.id,
                email="lifecycle-password@example.com",
                password="S3cretPass1!",  # noqa: S106
                onboarding=UserOnboardingMode.PASSWORD_VERIFICATION,
            ),
        )

    event = publisher.events[0]
    assert created.invitation_pending is False
    assert isinstance(event, AccountVerificationRequested)
    assert event.user_public_id == created.public_id
    assert event.user_email_id == created.current_email.id


@pytest.mark.asyncio
async def test_lifecycle_uses_explicit_email_update_policy(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Distinguish pending self-service changes from administrator corrections."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Email"
    )
    verified = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-verified@example.com",
    )
    unverified = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-unverified@example.com",
        email_verified=False,
    )
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(isolated_session_factory, db_session)
        verified_row = await load_user(db_session, verified.id)
        verified_role = await db_session.get(OrganizationMembershipDB, verified.id)
        unverified_row = await load_user(db_session, unverified.id)
        unverified_role = await db_session.get(OrganizationMembershipDB, unverified.id)
        assert verified_role is not None
        assert unverified_role is not None
        pending, _pending_role = await lifecycle.update(
            target=verified_row,
            membership=verified_role,
            command=UserUpdateCommand(email="lifecycle-pending@example.com"),
            email_policy=EmailUpdatePolicy.PENDING_VERIFICATION_ONLY,
        )
        direct, _direct_role = await lifecycle.update(
            target=unverified_row,
            membership=unverified_role,
            command=UserUpdateCommand(email="lifecycle-direct@example.com"),
            email_policy=EmailUpdatePolicy.DIRECT_IF_UNVERIFIED,
        )

    assert pending.pending_email == "lifecycle-pending@example.com"
    assert direct.email == "lifecycle-direct@example.com"


@pytest.mark.asyncio
async def test_lifecycle_protects_last_organization_admin(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Apply the final-administrator invariant independently of the caller."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Last Admin"
    )
    admin = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-admin@example.com",
        role=OrganizationMembershipRole.ADMIN,
    )
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(isolated_session_factory, db_session)
        target = await load_user(db_session, admin.id)
        membership = await db_session.get(OrganizationMembershipDB, admin.id)
        assert membership is not None
        with pytest.raises(LastActiveOrganizationAdminError):
            await lifecycle.delete(targets=((target, membership),))


@pytest.mark.asyncio
async def test_lifecycle_protects_last_operator(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Preserve at least one active, verified server operator."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Last Operator"
    )
    operator = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-operator@example.com",
        is_operator=True,
    )
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(isolated_session_factory, db_session)
        target = await load_user(db_session, operator.id)
        membership = await db_session.get(OrganizationMembershipDB, operator.id)
        assert membership is not None
        with pytest.raises(LastActiveOperatorError):
            await lifecycle.delete(targets=((target, membership),))


@pytest.mark.asyncio
async def test_lifecycle_rejects_invitation_for_inactive_user(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Do not publish invitations for deactivated identities."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Inactive Invite"
    )
    user = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-inactive@example.com",
        is_active=False,
        email_verified=False,
    )
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(isolated_session_factory, db_session)
        target = await load_user(db_session, user.id)
        with pytest.raises(InactiveUserInvitationError):
            await lifecycle.resend_invitation(target=target)


@pytest.mark.asyncio
async def test_lifecycle_does_not_invite_user_with_established_password(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Do not turn an unverified password account into an invited account."""
    organization = await create_organization(
        isolated_session_factory, name="Lifecycle Password Invite"
    )
    user = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="lifecycle-password-invite@example.com",
        email_verified=False,
    )
    publisher = FakeNotificationPublisher()
    async with isolated_session_factory() as db_session:
        lifecycle = build_lifecycle(
            isolated_session_factory, db_session, publisher=publisher
        )
        target = await load_user(db_session, user.id)
        await lifecycle.resend_invitation(target=target)

    assert publisher.events == []


@pytest.mark.asyncio
async def test_empty_lifecycle_operations_have_no_security_side_effects(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """No-op updates and empty deletion requests do not revoke user authority."""
    organization = await create_organization(
        isolated_session_factory, name="No-op lifecycle"
    )
    created = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="noop@example.com",
    )
    publisher = FakeNotificationPublisher()
    async with isolated_session_factory() as session:
        target = await load_user(session, created.id)
        membership = await session.get(OrganizationMembershipDB, created.id)
        assert membership is not None
        lifecycle = build_lifecycle(
            isolated_session_factory, session, publisher=publisher
        )
        result, result_membership = await lifecycle.update(
            target=target,
            membership=membership,
            command=UserUpdateCommand(),
            email_policy=EmailUpdatePolicy.PENDING_VERIFICATION_ONLY,
        )
        assert result is target
        assert result_membership is membership
        assert target.sessions_invalid_before is None
        assert await lifecycle.delete(targets=()) == 0
        await UserAccessInvariantService(session).protect_delete(targets=())
    assert publisher.events == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes",
    [
        {"role": OrganizationMembershipRole.MEMBER},
        {"is_active": False},
        {"email_verified": False},
    ],
)
async def test_update_preserves_the_final_accessible_organization_admin(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    changes: dict[str, object],
) -> None:
    """Protect administrator access before applying email or membership changes."""
    organization = await create_organization(
        isolated_session_factory, name="Final accessible admin"
    )
    created = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="last-admin@example.com",
        role=OrganizationMembershipRole.ADMIN,
    )
    async with isolated_session_factory() as session:
        target = await load_user(session, created.id)
        membership = await session.get(OrganizationMembershipDB, created.id)
        assert membership is not None
        with pytest.raises(LastActiveOrganizationAdminError):
            await build_lifecycle(isolated_session_factory, session).update(
                target=target,
                membership=membership,
                command=UserUpdateCommand(**changes),
                email_policy=EmailUpdatePolicy.PENDING_VERIFICATION_ONLY,
            )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes", [{"is_operator": False}, {"is_active": False}, {"email_verified": False}]
)
async def test_update_preserves_the_final_accessible_operator(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    changes: dict[str, object],
) -> None:
    """Protect the operator before any security-sensitive fields are modified."""
    organization = await create_organization(
        isolated_session_factory, name="Final accessible operator"
    )
    created = await create_user(
        isolated_session_factory,
        organization_id=organization.id,
        email="last-operator@example.com",
        is_operator=True,
    )
    async with isolated_session_factory() as session:
        target = await load_user(session, created.id)
        membership = await session.get(OrganizationMembershipDB, created.id)
        assert membership is not None
        with pytest.raises(LastActiveOperatorError):
            await build_lifecycle(isolated_session_factory, session).update(
                target=target,
                membership=membership,
                command=UserUpdateCommand(**changes),
                email_policy=EmailUpdatePolicy.PENDING_VERIFICATION_ONLY,
            )
