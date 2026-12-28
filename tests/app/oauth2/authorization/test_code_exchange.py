"""Validation failures at the authorization-code service boundary."""

from datetime import datetime, timedelta, UTC

import pytest
from app.db.models.oauth2_authorization_code import OAuth2AuthorizationCodeDB
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.oauth2.authorization.code import (
    create_s256_code_challenge,
    hash_authorization_code,
)
from app.oauth2.authorization.code_exchange import (
    _consume_authorization_code,
    _load_authorization_code,
    _validate_authorization_code_client,
)
from app.oauth2.clients.auth import ClientAuth
from app.oauth2.errors import OAuth2InvalidGrantError, OAuth2ProtocolError
from app.oauth2.grants.request import AuthorizationCodeGrantRequest
from app.oauth2.settings import OAuth2Settings
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2 import CODE_VERIFIER
from tests.fixtures.oauth2_state import oauth2_client
from tests.identifiers import deterministic_uuid


@pytest.mark.asyncio
@pytest.mark.integration
@pytest.mark.parametrize(
    "changes",
    [
        {"used_at": datetime.now(UTC)},
        {"expires_at": datetime.now(UTC) - timedelta(days=1)},
        {"client_id": deterministic_uuid("another-client")},
        {"redirect_uri": "https://other.example/callback"},
        {"redirect_uri": "https://client.example/callback?%69ss=legacy"},
        {"scope": "unregistered"},
        {"scope": "openid"},
        {"code_challenge": "X" * 43},
    ],
)
async def test_invalid_code_snapshot_never_reaches_consumption(
    db_session: AsyncSession,
    verified_user_credentials: UserCredentials,
    changes: dict[str, object],
) -> None:
    """Reject each stored code binding before mutating its single-use state."""
    del verified_user_credentials
    client = oauth2_client()
    if changes.get("redirect_uri") == "https://client.example/callback?%69ss=legacy":
        client = client.model_copy(update={"redirect_uris": [changes["redirect_uri"]]})
    other_client = client.model_copy(
        update={"client_id": deterministic_uuid("another-client")}
    )
    db_session.add_all(
        [OAuth2ClientDB(**item.model_dump()) for item in (client, other_client)]
    )
    await db_session.flush()
    user = await db_session.scalar(select(UserDB))
    assert user is not None
    membership = await db_session.get(OrganizationMembershipDB, user.id)
    assert membership is not None
    settings = OAuth2Settings(oidc_enabled=False)
    code_hash = hash_authorization_code(
        code="raw-code",
        secret=settings.authorization_code_hash_secret.get_secret_value(),
    )
    row = OAuth2AuthorizationCodeDB(
        code_hash=code_hash,
        client_id=client.client_id,
        redirect_uri="https://client.example/callback",
        scope="read",
        code_challenge=create_s256_code_challenge(code_verifier=CODE_VERIFIER),
        code_challenge_method="S256",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        authenticated_at=datetime.now(UTC),
        user_id=user.id,
        organization_id=membership.organization_id,
    )
    for name, value in changes.items():
        setattr(row, name, value)
    db_session.add(row)
    await db_session.flush()
    await db_session.refresh(row)
    used_at = row.used_at
    request = AuthorizationCodeGrantRequest(
        grant_type="authorization_code",
        code="raw-code",
        redirect_uri=row.redirect_uri,
        code_verifier=CODE_VERIFIER,
    )
    with pytest.raises((OAuth2InvalidGrantError, OAuth2ProtocolError)):
        await _load_authorization_code(
            request,
            db_session=db_session,
            settings=settings,
            client=client,
        )
    await db_session.refresh(row)
    assert row.used_at == used_at


@pytest.mark.parametrize("invalid", ["missing", "inactive", "grant", "disabled"])
@pytest.mark.unit
def test_client_validation_rejects_ineligible_code_exchange(invalid: str) -> None:
    """Keep code exchange unavailable without current client and server policy."""
    client = oauth2_client()
    settings = OAuth2Settings()
    if invalid == "inactive":
        client = client.model_copy(update={"is_active": False})
    if invalid == "grant":
        client = client.model_copy(
            update={"grant_types": ["urn:ietf:params:oauth:grant-type:device_code"]}
        )
    if invalid == "disabled":
        settings = OAuth2Settings(authorization_code_enabled=False, oidc_enabled=False)
    auth = None if invalid == "missing" else ClientAuth(client=client, method="public")
    with pytest.raises(OAuth2ProtocolError):
        _validate_authorization_code_client(client_auth=auth, settings=settings)


@pytest.mark.asyncio
@pytest.mark.integration
async def test_code_consumption_rejects_an_unavailable_code(
    db_session: AsyncSession,
) -> None:
    """An unavailable code cannot be marked consumed by a direct service caller."""
    with pytest.raises(OAuth2InvalidGrantError):
        await _consume_authorization_code(db_session=db_session, code_hash="digest")
