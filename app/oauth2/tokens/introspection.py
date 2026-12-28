"""TokenIntrospectionService OAuth2 flow implementation."""

from dataclasses import dataclass
from datetime import datetime, UTC
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_resource import OAuth2ClientResourceDB, OAuth2ResourceDB
from app.db.models.oauth2_session import OAuth2SessionDB
from app.db.models.oauth2_token_state import OAuth2TokenStateDB
from app.identity.dtos import IdentityDTO
from app.oauth2.clients.access import OAuth2ClientResourcePolicy
from app.oauth2.clients.dtos import OAuth2ClientReadDTO
from app.oauth2.clients.user_organization_authorization import (
    ensure_client_allows_user_organization,
    OAuth2ClientNotAllowedForUserOrganizationError,
)
from app.oauth2.errors import OAuth2AccessTokenInvalidError, OAuth2ProtocolError
from app.oauth2.grants.types import OAuth2SessionGrantType
from app.oauth2.principal_types import PrincipalType, session_principal_type
from app.oauth2.resources.policy import authorize_resource
from app.oauth2.schemas import TokenIntrospectionResponse
from app.oauth2.sessions.mapping import to_oauth2_token_family_dto
from app.oauth2.settings import OAuth2Settings
from app.oauth2.signing.keys import OAuth2VerifyKey
from app.oauth2.tokens.access import AccessTokenPayload
from app.oauth2.tokens.dtos import OAuth2TokenFamilyReadDTO
from app.oauth2.tokens.hash import hash_oauth2_token
from app.oauth2.tokens.verification import verify_access_token
from app.oauth2.user_identity import load_eligible_oauth2_user_identity


@dataclass(frozen=True, slots=True)
class ActiveAuthority:
    """Live grant state resolved independently of the submitted JWT."""

    principal: IdentityDTO | PrincipalType
    resource: OAuth2ResourceDB | None = None


class TokenIntrospectionService:
    """Implement the introspection OAuth2 flow."""

    def __init__(
        self,
        *,
        db_session: AsyncSession,
        settings: OAuth2Settings,
    ) -> None:
        """Store the dependencies required for token introspection."""
        self.db_session = db_session
        self.settings = settings

    async def introspect_token(  # noqa: PLR0911
        self,
        *,
        token: str,
        client_id: UUID,
        key: ed25519.Ed25519PublicKey | str | tuple[OAuth2VerifyKey, ...],
    ) -> TokenIntrospectionResponse:
        """Return an RFC 7662 view for the authenticated OAuth2 client."""
        now = datetime.now(UTC)
        token_hash = hash_oauth2_token(
            token=token, secret=self.settings.token_hash_secret.get_secret_value()
        )
        access_row = (
            await self.db_session.execute(
                select(OAuth2SessionDB, OAuth2TokenStateDB)
                .join(
                    OAuth2TokenStateDB,
                    OAuth2TokenStateDB.session_id == OAuth2SessionDB.id,
                )
                .where(OAuth2TokenStateDB.access_token_hash == token_hash)
            )
        ).one_or_none()
        access_family = (
            to_oauth2_token_family_dto(*access_row) if access_row is not None else None
        )
        if access_family is not None:
            access_state = access_family.token_state
            session = access_family.session
            if session.client_id != client_id and not await self._may_inspect(
                client_id, session.resource_id
            ):
                return TokenIntrospectionResponse(active=False)
            authority = await self._load_active_token_family_principal(access_family)
            if authority is None:
                return TokenIntrospectionResponse(active=False)
            resource = authority.resource
            try:
                token_payload = verify_access_token(
                    token=token,
                    issuer=self.settings.issuer,
                    access_token_audience=resource.uri
                    if resource
                    else self.settings.access_token_audience,
                    resource_bound=resource is not None,
                    key=key,
                )
            except OAuth2AccessTokenInvalidError:
                return TokenIntrospectionResponse(active=False)

            if access_state.access_expires_at <= now:
                return TokenIntrospectionResponse(active=False)
            if access_state.access_jti != token_payload.access_jti:
                return TokenIntrospectionResponse(active=False)
            if not self._access_token_matches_session(
                family=access_family,
                token_payload=token_payload,
                principal=authority.principal,
            ):
                return TokenIntrospectionResponse(active=False)

            return TokenIntrospectionResponse(
                active=True,
                scope=token_payload.scope,
                client_id=str(token_payload.client_id),
                token_type="bearer",  # noqa: S106
                exp=int(access_state.access_expires_at.timestamp()),
                sub=token_payload.subject,
                aud=token_payload.audience,
                resource=resource.uri if resource else None,
                organization=token_payload.organization if resource else None,
                iss=self.settings.issuer,
                jti=token_payload.access_jti,
            )

        refresh_row = (
            await self.db_session.execute(
                select(OAuth2SessionDB, OAuth2TokenStateDB)
                .join(
                    OAuth2TokenStateDB,
                    OAuth2TokenStateDB.session_id == OAuth2SessionDB.id,
                )
                .where(OAuth2TokenStateDB.refresh_token_hash == token_hash)
            )
        ).one_or_none()
        refresh_family = (
            to_oauth2_token_family_dto(*refresh_row)
            if refresh_row is not None
            else None
        )
        if refresh_family is None or refresh_family.session.client_id != client_id:
            return TokenIntrospectionResponse(active=False)
        refresh_state = refresh_family.token_state
        authority = await self._load_active_token_family_principal(refresh_family)
        if authority is None:
            return TokenIntrospectionResponse(active=False)
        if refresh_state.refresh_expires_at is None:
            return TokenIntrospectionResponse(active=False)
        if refresh_state.refresh_expires_at <= now:
            return TokenIntrospectionResponse(active=False)
        return TokenIntrospectionResponse(
            active=True,
            scope=refresh_family.session.scope,
            resource=authority.resource.uri if authority.resource else None,
            client_id=str(refresh_family.session.client_id),
            token_type="bearer",  # noqa: S106
            exp=int(refresh_state.refresh_expires_at.timestamp()),
        )

    async def _may_inspect(self, caller: UUID, resource_id: int | None) -> bool:
        """A separate confidential client may inspect only assigned access tokens."""
        if resource_id is None:
            return False
        permission = await self.db_session.scalar(
            select(OAuth2ClientResourceDB.can_introspect)
            .join(OAuth2ClientDB)
            .where(
                OAuth2ClientDB.client_id == caller,
                OAuth2ClientDB.is_active.is_(True),
                OAuth2ClientDB.is_confidential.is_(True),
                OAuth2ClientResourceDB.resource_id == resource_id,
                OAuth2ClientResourceDB.can_introspect.is_(True),
            )
        )
        return permission is True

    async def _load_active_token_family_principal(  # noqa: PLR0911
        self, family: OAuth2TokenFamilyReadDTO
    ) -> ActiveAuthority | None:
        """Resolve the live principal behind a stored token family."""
        session = family.session
        if not session.is_active():
            return None
        try:
            principal_type = session_principal_type(
                grant_type=session.grant_type,
                user_id=session.user_id,
                organization_id=session.organization_id,
            )
        except ValueError:
            return None
        client_row = await self.db_session.scalar(
            select(OAuth2ClientDB).where(OAuth2ClientDB.client_id == session.client_id)
        )
        client = (
            OAuth2ClientReadDTO.model_validate(client_row)
            if client_row is not None
            else None
        )
        if client is None or not client.is_active:
            return None
        if (
            session.resource_id is None
            and client.resource_policy != OAuth2ClientResourcePolicy.DEFAULT
        ):
            return None
        if principal_type is PrincipalType.CLIENT and session.resource_id is None:
            return ActiveAuthority(principal_type)

        identity = await load_eligible_oauth2_user_identity(
            db_session=self.db_session,
            user_id=session.user_id,
            organization_id=session.organization_id,
        )
        if identity is None:
            return None
        if session.resource_id is None:
            return ActiveAuthority(identity)
        if (
            session.grant_type != OAuth2SessionGrantType.AUTHORIZATION_CODE
            or "authorization_code" not in client.grant_types
        ):
            return None
        try:
            resource = await authorize_resource(
                self.db_session,
                self.settings,
                client,
                target=session.resource_id,
                scope=session.scope,
            )
            await ensure_client_allows_user_organization(
                client=client,
                organization_id=identity.organization.id,
                db_session=self.db_session,
            )
        except (OAuth2ProtocolError, OAuth2ClientNotAllowedForUserOrganizationError):
            return None
        return ActiveAuthority(identity, resource)

    @staticmethod
    def _access_token_matches_session(
        *,
        family: OAuth2TokenFamilyReadDTO,
        token_payload: AccessTokenPayload,
        principal: IdentityDTO | PrincipalType,
    ) -> bool:
        """Return whether verified JWT claims match the persisted principal."""
        session = family.session
        if (
            token_payload.client_id != session.client_id
            or token_payload.scope != session.scope
        ):
            return False
        if isinstance(principal, PrincipalType):
            return (
                principal is PrincipalType.CLIENT
                and token_payload.principal_type is PrincipalType.CLIENT
                and token_payload.subject == str(session.client_id)
                and token_payload.organization is None
            )
        return (
            token_payload.principal_type in {None, PrincipalType.USER}
            and token_payload.subject == str(principal.user.public_id)
            and token_payload.organization == str(principal.organization.public_id)
        )
