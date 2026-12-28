"""Resolve one resource from server-owned client and grant policy."""

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_resource import OAuth2ClientResourceDB, OAuth2ResourceDB
from app.oauth2.clients.access import OAuth2ClientResourcePolicy
from app.oauth2.clients.dtos import OAuth2ClientReadDTO
from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import OAuth2ProtocolError
from app.oauth2.resources.uris import canonical_resource_uri
from app.oauth2.settings import OAuth2Settings


def _target_uri(value: str) -> str:
    """Map malformed resource indicators to the OAuth extension error."""
    try:
        return canonical_resource_uri(value)
    except ValueError as exc:
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET) from exc


async def authorize_resource(
    db: AsyncSession,
    settings: OAuth2Settings,
    client: OAuth2ClientReadDTO,
    *,
    target: str | int | None,
    scope: str,
) -> OAuth2ResourceDB | None:
    """Resolve a new URI or a stored resource ID under the current policy."""
    if client.resource_policy == OAuth2ClientResourcePolicy.DEFAULT and target is None:
        return None
    if (
        client.resource_policy != OAuth2ClientResourcePolicy.RESOURCE_BOUND
        or target is None
    ):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
    selector = (
        OAuth2ResourceDB.uri == _target_uri(target)
        if isinstance(target, str)
        else OAuth2ResourceDB.id == target
    )
    row = (
        await db.execute(
            select(OAuth2ResourceDB, OAuth2ClientResourceDB.scopes)
            .join(OAuth2ClientResourceDB)
            .join(OAuth2ClientDB)
            .where(
                OAuth2ClientDB.client_id == client.client_id,
                OAuth2ResourceDB.is_active.is_(True),
                OAuth2ResourceDB.uri != settings.access_token_audience,
                OAuth2ClientResourceDB.scopes.is_not(None),
                selector,
            )
        )
    ).one_or_none()
    if row is None:
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
    resource, assigned_scopes = row
    if assigned_scopes is None:
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
    allowed = set(client.scopes).intersection(resource.scopes, assigned_scopes)
    if not set(scope.split()).issubset(allowed):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_SCOPE)
    return resource


async def redeem_resource(  # noqa: PLR0913
    db: AsyncSession,
    settings: OAuth2Settings,
    client: OAuth2ClientReadDTO,
    *,
    resource_id: int | None,
    requested: str | None,
    scope: str,
) -> OAuth2ResourceDB | None:
    """Inherit the original target and reject any conflicting indicator."""
    resource = await authorize_resource(
        db, settings, client, target=resource_id, scope=scope
    )
    if requested is not None and (
        resource is None or resource.uri != _target_uri(requested)
    ):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
    return resource


def require_default_audience(client: OAuth2ClientReadDTO, resource: str | None) -> None:
    """Device and machine grants support only the original audience."""
    if (
        resource is not None
        or client.resource_policy != OAuth2ClientResourcePolicy.DEFAULT
    ):
        raise OAuth2ProtocolError(error=OAuth2ErrorCode.INVALID_TARGET)
