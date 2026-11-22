"""Typed OAuth2 snapshots for focused validation and failure-path tests."""

from datetime import datetime, timedelta, UTC

from app.identity.dtos import IdentityDTO, IdentityOrganizationDTO, IdentityUserDTO
from app.oauth2.clients.dtos import OAuth2ClientReadDTO
from app.oauth2.grants.types import OAuth2GrantType, OAuth2SessionGrantType
from app.oauth2.sessions.dtos import OAuth2SessionReadDTO
from app.oauth2.tokens.access import AccessTokenPayload, create_access_token_payload
from app.oauth2.tokens.dtos import OAuth2TokenFamilyReadDTO, OAuth2TokenStateReadDTO
from app.security.principals import BrowserUserPrincipalContext

from tests.identifiers import deterministic_uuid


def oauth2_client() -> OAuth2ClientReadDTO:
    """Return a public client supporting every user-backed grant."""
    return OAuth2ClientReadDTO(
        client_id=deterministic_uuid("validation-client"),
        client_secret=None,
        name="Validation client",
        grant_types=[
            OAuth2GrantType.AUTHORIZATION_CODE.value,
            OAuth2GrantType.REFRESH_TOKEN.value,
            OAuth2GrantType.DEVICE_CODE.value,
        ],
        scopes=["read", "openid", "email", "profile"],
        redirect_uris=["https://client.example/callback"],
        is_confidential=False,
        requires_consent=True,
        is_active=True,
    )


def user_identity() -> IdentityDTO:
    """Return an active verified identity with explicit organization authority."""
    organization = IdentityOrganizationDTO(
        id=2, public_id=deterministic_uuid("validation-organization"), name="Example"
    )
    return IdentityDTO(
        user=IdentityUserDTO(
            id=1,
            public_id=deterministic_uuid("validation-user"),
            organization_id=organization.id,
            organization_public_id=organization.public_id,
            email="user@example.com",
            hashed_password=deterministic_uuid("unused-test-hash").hex,
            email_verified=True,
        ),
        organization=organization,
    )


def user_access_payload() -> AccessTokenPayload:
    """Return claims matching the user and session fixture."""
    identity = user_identity()
    return create_access_token_payload(
        user_public_id=identity.user.public_id,
        organization_public_id=identity.organization.public_id,
        audience="test-audience",
        client_id=oauth2_client().client_id,
        scope="read",
    )


def browser_principal() -> BrowserUserPrincipalContext:
    """Return an authenticated browser actor matching the identity fixture."""
    identity = user_identity()
    return BrowserUserPrincipalContext(
        user_id=identity.user.id,
        organization_id=identity.organization.id,
        user_public_id=identity.user.public_id,
        organization_public_id=identity.organization.public_id,
        raw_session_id=deterministic_uuid("browser-session").hex,
    )


def token_family() -> OAuth2TokenFamilyReadDTO:
    """Return a live persisted user grant with current access and refresh state."""
    now = datetime.now(UTC)
    return OAuth2TokenFamilyReadDTO(
        session=OAuth2SessionReadDTO(
            id=3,
            public_id=deterministic_uuid("validation-session"),
            client_id=oauth2_client().client_id,
            grant_type=OAuth2SessionGrantType.AUTHORIZATION_CODE,
            scope="read",
            user_id=1,
            organization_id=2,
            created_at=now,
            updated_at=now,
        ),
        token_state=OAuth2TokenStateReadDTO(
            session_id=3,
            access_jti="access-jti",
            access_token_hash=deterministic_uuid("unused-access-digest").hex,
            refresh_token_hash=deterministic_uuid("unused-refresh-digest").hex,
            access_expires_at=now + timedelta(minutes=5),
            refresh_expires_at=now + timedelta(hours=1),
            created_at=now,
            updated_at=now,
        ),
    )
