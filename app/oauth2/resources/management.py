"""Operator-only management of protected resources and client permissions."""

from typing import Annotated
from uuid import UUID

from fastapi import Depends, status
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors.base import AppError
from app.core.errors.common import ObjectAlreadyExistsError, ObjectNotFoundError
from app.db.dependencies import DbSessionDep
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_resource import OAuth2ClientResourceDB, OAuth2ResourceDB
from app.oauth2.clients.access import OAuth2ClientResourcePolicy
from app.oauth2.clients.management.authorization import require_operator
from app.oauth2.clients.session_revocation import OAuth2ClientSessionRevocationService
from app.oauth2.resources.dtos import (
    ClientResourceAccess,
    ResourceAssignment,
    ResourceRegistration,
    ResourceSettings,
    ResourceView,
)
from app.oauth2.resources.revocation import (
    invalidate_client_mode,
    remove_assignment_scopes,
    revoke_resource_grants,
)
from app.oauth2.resources.uris import canonical_resource_uri
from app.oauth2.settings import OAuth2Settings
from app.security.principals import UserPrincipalContext
from app.settings.dependencies import OAuth2SettingsDep


class InvalidResourcePolicyError(AppError):
    """The requested resource policy conflicts with the client or resource."""

    code = "INVALID_OAUTH2_RESOURCE_POLICY"
    message = (
        "Check the resource URI, client mode, scopes and introspection permissions."
    )
    status = status.HTTP_400_BAD_REQUEST


class ResourceManagement:
    """Apply operator changes inside the request's SQLite transaction."""

    def __init__(self, db: AsyncSession, settings: OAuth2Settings) -> None:
        """Store the request session and the reserved default audience."""
        self.db = db
        self.settings = settings

    async def list_resources(
        self, operator: UserPrincipalContext, *, offset: int, limit: int
    ) -> list[ResourceView]:
        """Return one page in stable registration order."""
        require_operator(operator)
        rows = await self.db.scalars(
            select(OAuth2ResourceDB)
            .order_by(OAuth2ResourceDB.id)
            .offset(offset)
            .limit(limit)
        )
        return [ResourceView.model_validate(row) for row in rows]

    async def count_resources(self, operator: UserPrincipalContext) -> int:
        """Count registered resources for pagination."""
        require_operator(operator)
        return int(
            await self.db.scalar(select(func.count()).select_from(OAuth2ResourceDB))
            or 0
        )

    async def register(
        self, operator: UserPrincipalContext, data: ResourceRegistration
    ) -> ResourceView:
        """Register a unique audience without contacting the resource."""
        require_operator(operator)
        return await self.register_resource(data)

    async def register_resource(self, data: ResourceRegistration) -> ResourceView:
        """Insert a resource for an authorized operator or offline bootstrap."""
        try:
            uri = canonical_resource_uri(data.uri)
        except ValueError as exc:
            raise InvalidResourcePolicyError from exc
        if uri == self.settings.access_token_audience:
            raise InvalidResourcePolicyError
        row = OAuth2ResourceDB(uri=uri, scopes=data.scopes, is_active=data.is_active)
        self.db.add(row)
        try:
            await self.db.flush()
        except IntegrityError as exc:
            raise ObjectAlreadyExistsError from exc
        return ResourceView.model_validate(row)

    async def _resource(self, resource_id: UUID) -> OAuth2ResourceDB:
        """Resolve the public resource identifier."""
        row = await self.db.scalar(
            select(OAuth2ResourceDB).where(OAuth2ResourceDB.public_id == resource_id)
        )
        if row is None:
            raise ObjectNotFoundError
        return row

    async def read_resource(
        self, operator: UserPrincipalContext, resource_id: UUID
    ) -> ResourceView:
        """Read a single registered resource."""
        require_operator(operator)
        return ResourceView.model_validate(await self._resource(resource_id))

    async def replace_resource(
        self, operator: UserPrincipalContext, resource_id: UUID, data: ResourceSettings
    ) -> ResourceView:
        """Revoke affected families before committing a narrower resource policy."""
        require_operator(operator)
        row = await self._resource(resource_id)
        removed = set(row.scopes) - set(data.scopes)
        if removed or (row.is_active and not data.is_active):
            await revoke_resource_grants(self.db, row.id)
        if removed:
            await remove_assignment_scopes(self.db, removed, resource_id=row.id)
        row.scopes = data.scopes
        row.is_active = data.is_active
        await self.db.flush()
        return ResourceView.model_validate(row)

    async def _client(self, client_id: UUID) -> OAuth2ClientDB:
        """Resolve an operator-selected OAuth client."""
        row = await self.db.scalar(
            select(OAuth2ClientDB).where(OAuth2ClientDB.client_id == client_id)
        )
        if row is None:
            raise ObjectNotFoundError
        return row

    async def _assignments(self, client: OAuth2ClientDB) -> list[ResourceAssignment]:
        """Load both permission types without exposing internal keys."""
        rows = await self.db.execute(
            select(OAuth2ResourceDB.public_id, OAuth2ClientResourceDB)
            .join(OAuth2ClientResourceDB)
            .where(OAuth2ClientResourceDB.client_id == client.id)
            .order_by(OAuth2ResourceDB.id)
        )
        return [
            ResourceAssignment(
                resource_id=public_id,
                scopes=row.scopes,
                can_introspect=row.can_introspect,
            )
            for public_id, row in rows
        ]

    async def read_policy(
        self, operator: UserPrincipalContext, client_id: UUID
    ) -> ClientResourceAccess:
        """Return the explicit mode even when no resources are assigned."""
        require_operator(operator)
        return await self.client_policy(client_id)

    async def client_policy(self, client_id: UUID) -> ClientResourceAccess:
        """Read the complete policy for management or startup verification."""
        client = await self._client(client_id)
        return ClientResourceAccess(
            resource_policy=OAuth2ClientResourcePolicy(client.resource_policy),
            assignments=await self._assignments(client),
        )

    async def replace_policy(
        self,
        operator: UserPrincipalContext,
        client_id: UUID,
        data: ClientResourceAccess,
    ) -> ClientResourceAccess:
        """Validate all assignments before changing any grants or permissions."""
        require_operator(operator)
        return await self._apply_policy(client_id, data)

    async def initialize_policy(
        self, client_id: UUID, data: ClientResourceAccess
    ) -> None:
        """Assign an initial resource policy only to a newly registered client."""
        current = await self.client_policy(client_id)
        if (
            current.assignments
            or current.resource_policy != OAuth2ClientResourcePolicy.DEFAULT
        ):
            raise InvalidResourcePolicyError
        await self._apply_policy(client_id, data)

    async def _apply_policy(
        self, client_id: UUID, data: ClientResourceAccess
    ) -> ClientResourceAccess:
        """Apply validated assignments after authorization or during bootstrap."""
        client = await self._client(client_id)
        previous = await self._assignments(client)
        requested = {item.resource_id: item for item in data.assignments}
        if len(requested) != len(data.assignments):
            raise InvalidResourcePolicyError
        ids = set(requested) | {item.resource_id for item in previous}
        resources = {
            row.public_id: row
            for row in await self.db.scalars(
                select(OAuth2ResourceDB).where(OAuth2ResourceDB.public_id.in_(ids))
            )
        }
        for item in data.assignments:
            resource = resources.get(item.resource_id)
            if resource is None:
                raise ObjectNotFoundError
            _validate_assignment(client, data.resource_policy, resource, item)

        if client.resource_policy != data.resource_policy:
            await invalidate_client_mode(self.db, client_id)
            await OAuth2ClientSessionRevocationService(db_session=self.db).persist(
                client_id=client_id
            )
        else:
            for old in previous:
                new = requested.get(old.resource_id)
                if old.scopes is not None and (
                    new is None
                    or new.scopes is None
                    or set(old.scopes) - set(new.scopes)
                ):
                    await revoke_resource_grants(
                        self.db, resources[old.resource_id].id, client_id=client_id
                    )
        await self.db.execute(
            delete(OAuth2ClientResourceDB).where(
                OAuth2ClientResourceDB.client_id == client.id
            )
        )
        client.resource_policy = data.resource_policy.value
        self.db.add_all(
            [
                OAuth2ClientResourceDB(
                    client_id=client.id,
                    resource_id=resources[item.resource_id].id,
                    scopes=item.scopes,
                    can_introspect=item.can_introspect,
                )
                for item in data.assignments
            ]
        )
        await self.db.flush()
        return data


def _validate_assignment(
    client: OAuth2ClientDB,
    mode: OAuth2ClientResourcePolicy,
    resource: OAuth2ResourceDB,
    item: ResourceAssignment,
) -> None:
    """Grant and inspection rights are independent and explicitly assigned."""
    if item.can_introspect and not client.is_confidential:
        raise InvalidResourcePolicyError
    if item.scopes is None:
        if not item.can_introspect:
            raise InvalidResourcePolicyError
        return
    scopes = set(item.scopes)
    if (
        mode != OAuth2ClientResourcePolicy.RESOURCE_BOUND
        or "authorization_code" not in client.grant_types
        or len(scopes) != len(item.scopes)
        or not scopes.issubset(client.scopes)
        or not scopes.issubset(resource.scopes)
    ):
        raise InvalidResourcePolicyError


def get_resource_management(
    db: DbSessionDep, settings: OAuth2SettingsDep
) -> ResourceManagement:
    """Provide one operator service per request."""
    return ResourceManagement(db, settings)


ResourceManagementDep = Annotated[ResourceManagement, Depends(get_resource_management)]
