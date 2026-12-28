"""Invalidate affected grants in the same transaction as a policy reduction."""

from datetime import datetime, UTC
from uuid import UUID

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.oauth2_authorization_code import OAuth2AuthorizationCodeDB
from app.db.models.oauth2_authorization_transaction import (
    OAuth2AuthorizationTransactionDB,
)
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_device_authorization import OAuth2DeviceAuthorizationDB
from app.db.models.oauth2_resource import OAuth2ClientResourceDB
from app.db.models.oauth2_session import OAuth2SessionDB
from app.db.models.oauth2_token_state import OAuth2TokenStateDB


async def invalidate_client_requests(db: AsyncSession, client_id: UUID) -> None:
    """Discard unfinished authorizations before a client policy can be restored."""
    for model in (OAuth2AuthorizationTransactionDB, OAuth2AuthorizationCodeDB):
        await db.execute(delete(model).where(model.client_id == client_id))


async def invalidate_client_mode(db: AsyncSession, client_id: UUID) -> None:
    """End all grants when changing the client's audience policy."""
    await invalidate_client_requests(db, client_id)
    await db.execute(
        delete(OAuth2DeviceAuthorizationDB).where(
            OAuth2DeviceAuthorizationDB.client_id == client_id
        )
    )


async def revoke_resource_grants(
    db: AsyncSession, resource_id: int, *, client_id: UUID | None = None
) -> None:
    """Revoke one resource, optionally restricted to one client."""
    for model in (OAuth2AuthorizationTransactionDB, OAuth2AuthorizationCodeDB):
        statement = delete(model).where(model.resource_id == resource_id)
        if client_id is not None:
            statement = statement.where(model.client_id == client_id)
        await db.execute(statement)
    sessions = select(OAuth2SessionDB.id).where(
        OAuth2SessionDB.resource_id == resource_id, OAuth2SessionDB.ended_at.is_(None)
    )
    if client_id is not None:
        sessions = sessions.where(OAuth2SessionDB.client_id == client_id)
    await db.execute(
        delete(OAuth2TokenStateDB).where(OAuth2TokenStateDB.session_id.in_(sessions))
    )
    await db.execute(
        update(OAuth2SessionDB)
        .where(OAuth2SessionDB.id.in_(sessions))
        .values(ended_at=datetime.now(UTC))
    )


async def remove_assignment_scopes(
    db: AsyncSession,
    removed: set[str],
    *,
    resource_id: int | None = None,
    client_id: UUID | None = None,
) -> None:
    """Prevent restoring a scope ceiling from restoring an old permission."""
    query = select(OAuth2ClientResourceDB).where(
        OAuth2ClientResourceDB.scopes.is_not(None)
    )
    if resource_id is not None:
        query = query.where(OAuth2ClientResourceDB.resource_id == resource_id)
    if client_id is not None:
        query = query.join(OAuth2ClientDB).where(OAuth2ClientDB.client_id == client_id)
    for assignment in await db.scalars(query):
        if assignment.scopes is not None:
            assignment.scopes = [
                scope for scope in assignment.scopes if scope not in removed
            ]
