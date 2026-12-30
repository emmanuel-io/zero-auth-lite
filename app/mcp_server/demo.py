"""Provision the disposable MCP installation under the standalone bootstrap lock."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.oauth2_client import (
    OAuth2ClientDB,
    OAuth2ClientMachineOrganizationDB,
    OAuth2ClientUserOrganizationDB,
)
from app.db.models.oauth2_resource import OAuth2ResourceDB
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.identity.organizations.dtos import OrganizationCreateDTO
from app.identity.services.server_organizations import create_organization
from app.identity.users.enums import OrganizationMembershipRole
from app.mcp_server.registration import (
    MAX_PROFILE_CLIENTS,
    profile_policy,
    PROFILE_SCOPES,
    public_registration,
    RegistrationRequest,
)
from app.oauth2.clients.access import (
    OAuth2ClientResourcePolicy,
    OAuth2ClientUserOrganizationAccess,
)
from app.oauth2.clients.dtos import OAuth2ClientReadDTO, OAuth2ClientRegistrationDTO
from app.oauth2.clients.management.policy import OAuth2ClientPolicy
from app.oauth2.clients.management.registration import OAuth2ClientRegistrationService
from app.oauth2.errors import OAuth2ProtocolError
from app.oauth2.grants.types import OAuth2GrantType
from app.oauth2.resources.dtos import (
    ClientResourceAccess,
    ResourceAssignment,
    ResourceRegistration,
)
from app.oauth2.resources.management import ResourceManagement
from app.password.async_hashing import hash_password, verify_password
from app.password.protocols import PasswordHasherProtocol
from app.settings.root import Settings


ORGANIZATION_NAME = "MCP Demo"
CLIENT_COUNT = 2
SCOPES = list(PROFILE_SCOPES)


class DemoConflictError(RuntimeError):
    """Refuse to take over an existing installation or repair changed permissions."""

    def __init__(self) -> None:
        """Keep credentials and database contents out of startup errors."""
        super().__init__("MCP demo configuration conflicts with the existing database.")


async def bootstrap_demo(
    db: AsyncSession,
    settings: Settings,
    resource_uri: str,
    hasher: PasswordHasherProtocol,
) -> UUID:
    """Create the complete demo once, or verify its exact policy without writing."""
    config = settings.mcp_server
    inspector_id = config.inspector_client_id
    public_id = config.demo_client_id
    secret = config.inspector_client_secret
    if (
        not config.demo_enabled
        or inspector_id is None
        or public_id is None
        or secret is None
    ):
        msg = "MCP demo provisioning requires explicit configuration."
        raise ValueError(msg)

    resources = ResourceManagement(db, settings.oauth2)
    registrations = OAuth2ClientRegistrationService(
        db_session=db,
        policy=OAuth2ClientPolicy(settings.oauth2),
        password_hasher=hasher,
    )
    async with db.begin():
        existing = await _existing_demo(
            db,
            settings,
            resources,
            resource_uri,
            inspector_id=inspector_id,
            public_id=public_id,
        )
    if existing is not None:
        organization_id, stored_hash = existing
        if not await verify_password(
            hasher, password=secret.get_secret_value(), password_hash=stored_hash
        ):
            raise DemoConflictError
        return organization_id

    # Argon2 runs outside the SQLite transaction, with bootstrap still locked.
    hashed_secret = await hash_password(hasher, secret.get_secret_value())
    async with db.begin():
        organization = await create_organization(
            db, OrganizationCreateDTO(name=ORGANIZATION_NAME)
        )
        resource = await resources.register_resource(
            ResourceRegistration(uri=resource_uri, scopes=SCOPES)
        )
        for client_id, registration, policy in _clients(
            inspector_id,
            public_id,
            config.demo_redirect_uris,
            organization.public_id,
            resource.id,
        ):
            await registrations.register_client(
                registration,
                client_id=client_id,
                hashed_secret=hashed_secret if registration.is_confidential else None,
            )
            await resources.initialize_policy(client_id, policy)
    return organization.public_id


async def _existing_demo(  # noqa: PLR0913
    db: AsyncSession,
    settings: Settings,
    resources: ResourceManagement,
    resource_uri: str,
    *,
    inspector_id: UUID,
    public_id: UUID,
) -> tuple[UUID, str] | None:
    """Accept an empty installation or an exact match, including all assignments."""
    organizations = list(await db.scalars(select(OrganizationDB).limit(2)))
    resources_found = list(await db.scalars(select(OAuth2ResourceDB).limit(2)))
    max_clients = (
        MAX_PROFILE_CLIENTS + 1 if settings.mcp_server.dcr_enabled else CLIENT_COUNT
    )
    clients = list(await db.scalars(select(OAuth2ClientDB).limit(max_clients + 1)))
    if not organizations and not resources_found and not clients:
        if await db.scalar(select(UserDB.id).limit(1)) is not None:
            raise DemoConflictError
        return None

    if (
        len(organizations) != 1
        or len(resources_found) != 1
        or not CLIENT_COUNT <= len(clients) <= max_clients
    ):
        raise DemoConflictError
    organization = organizations[0]
    resource = resources_found[0]
    if (
        organization.name != ORGANIZATION_NAME
        or resource.uri != resource_uri
        or resource.scopes != SCOPES
        or not resource.is_active
        or await db.scalar(select(UserDB.id).where(UserDB.is_operator).limit(1))
        or await db.scalar(
            select(OrganizationMembershipDB.user_id)
            .where(OrganizationMembershipDB.role != OrganizationMembershipRole.MEMBER)
            .limit(1)
        )
        or await db.scalar(select(OAuth2ClientMachineOrganizationDB.client_id).limit(1))
    ):
        raise DemoConflictError

    by_id = {client.client_id: client for client in clients}
    expected_clients = _clients(
        inspector_id,
        public_id,
        settings.mcp_server.demo_redirect_uris,
        organization.public_id,
        resource.public_id,
    )
    for client_id, registration, policy in expected_clients:
        row = by_id.pop(client_id, None)
        if row is None:
            raise DemoConflictError
        await _verify_client(db, resources, row, registration, policy)
    for row in by_id.values():
        # A restart must reject foreign clients and drift in dynamic grants.
        try:
            registration = public_registration(
                RegistrationRequest(
                    redirect_uris=row.redirect_uris or [],
                    grant_types=row.grant_types,
                    scope=" ".join(row.scopes),
                ),
                settings.mcp_server,
                organization.public_id,
            )
        except (OAuth2ProtocolError, ValueError) as exc:
            raise DemoConflictError from exc
        if any(
            not settings.oauth2.is_grant_enabled(grant) for grant in row.grant_types
        ):
            raise DemoConflictError
        await _verify_client(
            db,
            resources,
            row,
            registration,
            profile_policy(resource.public_id, row.scopes),
        )
    stored_hash = next(
        row.client_secret for row in clients if row.client_id == inspector_id
    )
    if not stored_hash:
        raise DemoConflictError
    return organization.public_id, stored_hash


async def _verify_client(
    db: AsyncSession,
    resources: ResourceManagement,
    row: OAuth2ClientDB,
    registration: OAuth2ClientRegistrationDTO,
    policy: ClientResourceAccess,
) -> None:
    """Compare every persisted registration and assignment with its policy."""
    client_id = row.client_id
    actual = OAuth2ClientReadDTO.model_validate(row)
    expected = OAuth2ClientReadDTO(
        client_id=client_id,
        client_secret=actual.client_secret if registration.is_confidential else None,
        resource_policy=policy.resource_policy,
        **registration.model_dump(exclude={"user_organization_ids"}),
    )
    assigned = list(
        await db.scalars(
            select(OrganizationDB.public_id)
            .join(OAuth2ClientUserOrganizationDB)
            .where(OAuth2ClientUserOrganizationDB.client_id == row.id)
        )
    )
    if (
        actual != expected
        or assigned != registration.user_organization_ids
        or await resources.client_policy(client_id) != policy
    ):
        raise DemoConflictError


def _clients(
    inspector_id: UUID,
    public_id: UUID,
    redirect_uris: tuple[str, ...],
    organization_id: UUID,
    resource_id: UUID,
) -> list[tuple[UUID, OAuth2ClientRegistrationDTO, ClientResourceAccess]]:
    """Describe the two independent authorities for the same protected resource."""
    return [
        (
            inspector_id,
            OAuth2ClientRegistrationDTO(
                name="MCP Demo Inspector",
                grant_types=[OAuth2GrantType.CLIENT_CREDENTIALS],
                scopes=[],
                redirect_uris=[],
                is_confidential=True,
                requires_consent=False,
            ),
            ClientResourceAccess(
                resource_policy=OAuth2ClientResourcePolicy.RESOURCE_BOUND,
                assignments=[
                    ResourceAssignment(resource_id=resource_id, can_introspect=True)
                ],
            ),
        ),
        (
            public_id,
            OAuth2ClientRegistrationDTO(
                name="MCP Demo",
                grant_types=[OAuth2GrantType.AUTHORIZATION_CODE],
                scopes=SCOPES,
                redirect_uris=list(redirect_uris),
                user_organization_access=OAuth2ClientUserOrganizationAccess.SINGLE,
                user_organization_ids=[organization_id],
            ),
            profile_policy(resource_id, SCOPES),
        ),
    ]
