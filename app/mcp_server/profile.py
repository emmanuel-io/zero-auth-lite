"""Translate an introspected resource grant into profile-only self-service."""

import asyncio
from dataclasses import dataclass
from typing import Any, override
from uuid import UUID

from fastapi import FastAPI
from mcp.server.mcpserver import Context, MCPServer
from mcp.types import CallToolResult, InputRequiredResult, Tool, ToolAnnotations
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.identity.dependencies import get_user_lifecycle_service
from app.identity.services.self import UserSelfService
from app.identity.users.dtos import UserSelfPatchDTO
from app.identity.users.types import UserFirstName, UserLastName
from app.mcp_server.authorization import current
from app.notifications.dependencies import get_notification_publisher
from app.oauth2.user_identity import load_eligible_oauth2_user_identity
from app.security.authorization import require_permission
from app.security.permissions import Permission, permissions_for_roles
from app.security.principals import AuthenticationMechanism
from app.security.roles import Role
from app.security.session_revocation_dependencies import (
    get_security_session_revocation_service,
)


READ = Permission.PROFILE_READ
WRITE = Permission.PROFILE_WRITE
PERMISSIONS = {"get_my_profile": READ.value, "update_my_profile": WRITE.value}


@dataclass(frozen=True)
class ProfileActor:
    """A verified member with only the requested self-service permission."""

    user_id: int
    organization_id: int
    user_public_id: UUID
    organization_public_id: UUID
    client_id: UUID
    scopes: frozenset[str]
    permissions: frozenset[Permission]
    authentication_mechanism = AuthenticationMechanism.OAUTH2_BEARER
    roles: frozenset[Role] = frozenset()
    has_administrative_role = False
    is_operator = False


class Profile(BaseModel):
    """The entire readable projection of the account."""

    first_name: UserFirstName
    last_name: UserLastName


class ProfileServer(MCPServer[None]):
    """Reject extra arguments before the SDK's default model can discard them."""

    @override
    async def list_tools(self) -> list[Tool]:
        """Advertise closed input schemas for both operations."""
        tools = await super().list_tools()
        for tool in tools:
            tool.input_schema["additionalProperties"] = False
        return tools

    @override
    async def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        context: Context[None, Any] | None = None,
    ) -> CallToolResult | InputRequiredResult:
        """Reject undeclared inputs and redact application errors."""
        if name == "get_my_profile" and arguments:
            msg = "Reading a profile takes no arguments"
            raise ValueError(msg)
        if name == "update_my_profile" and arguments.keys() != {"first_name"}:
            msg = "Only first_name may be updated"
            raise ValueError(msg)
        try:
            return await super().call_tool(name, arguments, context)
        except Exception:  # noqa: BLE001
            # The SDK returns exception messages to callers, including SQL
            # errors. Expose a fixed failure without values or identity details.
            msg = "Profile operation failed"
            raise RuntimeError(msg) from None


async def self_service(
    app: FastAPI, session: AsyncSession, permission: Permission
) -> UserSelfService:
    """Resolve the public pair and recheck eligibility in the tool transaction."""
    grant = current.get()
    ids = await session.execute(
        select(UserDB.id, OrganizationDB.id)
        .join(OrganizationMembershipDB, OrganizationMembershipDB.user_id == UserDB.id)
        .join(
            OrganizationDB,
            OrganizationDB.id == OrganizationMembershipDB.organization_id,
        )
        .where(
            UserDB.public_id == grant.subject,
            OrganizationDB.public_id == grant.organization,
        )
    )
    user_id, organization_id = ids.one()
    identity = await load_eligible_oauth2_user_identity(
        db_session=session, user_id=user_id, organization_id=organization_id
    )
    if identity is None:
        msg = "Account unavailable"
        raise PermissionError(msg)

    # Every eligible member has the baseline profile permissions. Drop any
    # administrative roles and grant only the operation requested on this call.
    scopes = grant.scopes & {permission.value}
    actor = ProfileActor(
        user_id=user_id,
        organization_id=organization_id,
        user_public_id=identity.user.public_id,
        organization_public_id=identity.organization.public_id,
        client_id=grant.client_id,
        scopes=scopes,
        permissions=frozenset(
            allowed
            for allowed in permissions_for_roles(frozenset())
            if allowed.value in scopes
        ),
    )
    await require_permission(permission)(actor)
    lifecycle = get_user_lifecycle_service(
        session,
        get_notification_publisher(session),
        app.state.password_hasher,
        get_security_session_revocation_service(session),
        app.state.core_session_factory,
    )
    return UserSelfService(db_session=session, user_ctx=actor, lifecycle=lifecycle)


def profile_server(app: FastAPI) -> MCPServer[None]:
    """Expose two operations with independent read and write authority."""
    # SQLite cannot upgrade a stale read snapshot to a write transaction.
    # Serialize MCP writers before their first read in this single web process.
    writes = asyncio.Lock()
    server = ProfileServer(
        "Zero Auth Lite profiles",
        version="0.1.0",
        log_level="WARNING",
        subscriptions=False,
    )

    @server.tool(
        annotations=ToolAnnotations(read_only_hint=True, open_world_hint=False),
        meta={"securitySchemes": [{"type": "oauth2", "scopes": [READ.value]}]},
    )
    async def get_my_profile() -> Profile:
        """Read your first and last names."""
        async with app.state.core_session_factory.begin() as session:
            service = await self_service(app, session, READ)
            profile = await service.read()
            return Profile(first_name=profile.first_name, last_name=profile.last_name)

    @server.tool(
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=True,
            open_world_hint=False,
        ),
        meta={"securitySchemes": [{"type": "oauth2", "scopes": [WRITE.value]}]},
    )
    async def update_my_profile(first_name: UserFirstName) -> bool:
        """Replace your first name. Confirm the new name before calling."""
        async with writes, app.state.core_session_factory.begin() as session:
            service = await self_service(app, session, WRITE)
            await service.patch(data=UserSelfPatchDTO(first_name=first_name))

        return True

    return server
