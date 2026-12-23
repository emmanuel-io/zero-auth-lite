"""Tests for shared OAuth2 token issuance and persistence."""

from datetime import datetime, timedelta, UTC

import pytest
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_session import OAuth2SessionDB
from app.db.models.oauth2_token_state import OAuth2TokenStateDB
from app.oauth2.grants.types import OAuth2GrantType, OAuth2SessionGrantType
from app.oauth2.signing.keys import get_signing_key
from app.oauth2.tokens.access import create_client_access_token_payload
from app.oauth2.tokens.dtos import NewTokenSessionDTO
from app.oauth2.tokens.hash import hash_oauth2_token
from app.oauth2.tokens.issuance import TokenIssuanceService
from app.settings.root import Settings
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.identifiers import deterministic_uuid


pytestmark = pytest.mark.integration
ROTATED_ACCESS_LIFETIME_SECONDS = 299


@pytest.mark.asyncio
async def test_issuance_persists_one_hashed_machine_token_session(
    test_settings: Settings, db_session: AsyncSession
) -> None:
    """Persist new-session authority without storing bearer material."""

    settings = test_settings.oauth2
    service = TokenIssuanceService(
        db_session=db_session,
        settings=settings,
        signing_key=get_signing_key(settings.signing_private_key_b64),
    )
    db_session.add(
        OAuth2ClientDB(
            client_id=deterministic_uuid("machine-client"),
            client_secret="hashed-secret",  # noqa: S106
            name="Machine Client",
            grant_types=[OAuth2GrantType.CLIENT_CREDENTIALS],
            scopes=["read"],
            redirect_uris=[],
            is_confidential=True,
            requires_consent=False,
            is_active=True,
        )
    )
    await db_session.flush()

    issued = await service.issue_new_session(
        NewTokenSessionDTO(
            access_payload=create_client_access_token_payload(
                client_id=deterministic_uuid("machine-client"),
                audience=settings.access_token_audience,
                scope="read",
            ),
            grant_type=OAuth2SessionGrantType.CLIENT_CREDENTIALS,
            client_id=deterministic_uuid("machine-client"),
            scope="read",
            user_id=None,
            organization_id=None,
            include_refresh_token=False,
        )
    )

    session = await db_session.get(OAuth2SessionDB, issued.session_id)
    stored_state = await db_session.scalar(
        select(OAuth2TokenStateDB).where(
            OAuth2TokenStateDB.session_id == issued.session_id
        )
    )
    response = service.build_response(issued.tokens)
    secret = settings.token_hash_secret.get_secret_value()

    assert session is not None
    assert session.user_id is None
    assert session.client_id == deterministic_uuid("machine-client")
    assert session.grant_type == OAuth2SessionGrantType.CLIENT_CREDENTIALS
    assert session.scope == "read"
    assert session.organization_id is None
    assert stored_state is not None
    assert stored_state.access_token_hash == hash_oauth2_token(
        token=issued.tokens.access_token,
        secret=secret,
    )
    assert stored_state.refresh_token_hash is None
    assert response.access_token == issued.tokens.access_token
    assert response.refresh_token is None


@pytest.mark.asyncio
async def test_rotation_creation_preserves_the_existing_family_deadline(
    test_settings: Settings, db_session: AsyncSession
) -> None:
    """Create replacement material without extending refresh-family lifetime."""
    settings = test_settings.oauth2
    service = TokenIssuanceService(
        db_session=db_session,
        settings=settings,
        signing_key=get_signing_key(settings.signing_private_key_b64),
    )
    deadline = datetime.now(UTC) + timedelta(minutes=5)

    tokens = service.create_rotation_tokens(
        access_payload=create_client_access_token_payload(
            client_id=deterministic_uuid("machine-client"),
            audience=settings.access_token_audience,
        ),
        refresh_deadline=deadline,
    )

    assert tokens.refresh_token is not None
    assert tokens.refresh_expires_at == deadline
    assert tokens.access_expires_at == deadline
    assert tokens.access_token_lifetime_seconds == ROTATED_ACCESS_LIFETIME_SECONDS
    assert service.build_response(tokens).expires_in == ROTATED_ACCESS_LIFETIME_SECONDS
