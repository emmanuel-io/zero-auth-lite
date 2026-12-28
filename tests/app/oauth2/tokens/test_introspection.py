"""Introspection privacy and persisted-principal validation boundaries."""

from dataclasses import replace
from datetime import datetime, timedelta, UTC
from unittest.mock import AsyncMock, MagicMock

import pytest
from app.oauth2.errors import OAuth2AccessTokenInvalidError
from app.oauth2.grants.types import OAuth2SessionGrantType
from app.oauth2.principal_types import PrincipalType
from app.oauth2.settings import OAuth2Settings
from app.oauth2.tokens.introspection import ActiveAuthority, TokenIntrospectionService
from sqlalchemy.ext.asyncio import AsyncSession

from app.oauth2.tokens import introspection
from tests.fixtures.oauth2_state import (
    oauth2_client,
    token_family,
    user_access_payload,
    user_identity,
)
from tests.identifiers import deterministic_uuid


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid", ["client", "identity", "signature", "expired", "jti", "subject", "valid"]
)
async def test_access_introspection_never_discloses_invalid_authority(
    monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    """Only a live, client-owned, fully matching token is reported active."""
    family = token_family()
    payload = replace(user_access_payload(), access_jti=family.token_state.access_jti)
    client_id = family.session.client_id
    if invalid == "client":
        client_id = deterministic_uuid("unrelated-client")
    if invalid == "expired":
        family = replace(
            family,
            token_state=family.token_state.model_copy(
                update={"access_expires_at": datetime.now(UTC) - timedelta(days=1)}
            ),
        )
    if invalid == "jti":
        payload = replace(payload, access_jti="other-jti")
    if invalid == "subject":
        payload = replace(payload, subject="other-user")
    result = MagicMock()
    result.one_or_none.return_value = (family.session, family.token_state)
    session = AsyncMock(spec=AsyncSession)
    session.execute.return_value = result
    service = TokenIntrospectionService(db_session=session, settings=OAuth2Settings())
    monkeypatch.setattr(
        service,
        "_load_active_token_family_principal",
        AsyncMock(
            return_value=None
            if invalid == "identity"
            else ActiveAuthority(user_identity())
        ),
    )
    verification = MagicMock(return_value=payload)
    if invalid == "signature":
        verification.side_effect = OAuth2AccessTokenInvalidError
    monkeypatch.setattr(introspection, "verify_access_token", verification)
    response = await service.introspect_token(
        token=deterministic_uuid("opaque").hex, client_id=client_id, key="unused"
    )
    assert response.active is (invalid == "valid")
    if invalid != "valid":
        assert response.model_dump(exclude_none=True) == {"active": False}


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["identity", "expired", "valid"])
async def test_refresh_introspection_requires_live_identity_and_deadline(
    monkeypatch: pytest.MonkeyPatch, invalid: str
) -> None:
    """Do not describe refresh material that no longer carries user authority."""
    family = token_family()
    if invalid == "expired":
        family = replace(
            family,
            token_state=family.token_state.model_copy(
                update={"refresh_expires_at": datetime.now(UTC) - timedelta(days=1)}
            ),
        )
    access_result = MagicMock()
    access_result.one_or_none.return_value = None
    refresh_result = MagicMock()
    refresh_result.one_or_none.return_value = (family.session, family.token_state)
    session = AsyncMock(spec=AsyncSession)
    session.execute.side_effect = [access_result, refresh_result]
    service = TokenIntrospectionService(db_session=session, settings=OAuth2Settings())
    monkeypatch.setattr(
        service,
        "_load_active_token_family_principal",
        AsyncMock(
            return_value=None
            if invalid == "identity"
            else ActiveAuthority(user_identity())
        ),
    )
    response = await service.introspect_token(
        token=deterministic_uuid("opaque").hex,
        client_id=family.session.client_id,
        key="unused",
    )
    assert response.active is (invalid == "valid")


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["ended", "missing-client", "inactive-client"])
async def test_introspection_checks_current_principal_eligibility(invalid: str) -> None:
    """Reject inconsistent session bindings and unavailable client registrations."""
    family = token_family()
    if invalid == "ended":
        family = replace(
            family, session=replace(family.session, ended_at=datetime.now(UTC))
        )
    session = AsyncMock(spec=AsyncSession)
    session.scalar.return_value = (
        None
        if invalid == "missing-client"
        else oauth2_client().model_copy(update={"is_active": False})
    )
    service = TokenIntrospectionService(db_session=session, settings=OAuth2Settings())
    assert await service._load_active_token_family_principal(family) is None  # noqa: SLF001


@pytest.mark.parametrize("machine", [False, True])
@pytest.mark.parametrize(
    "mismatch", ["client", "subject", "organization", "principal", "scope", "valid"]
)
def test_introspection_claim_binding_for_both_principal_kinds(
    mismatch: str, *, machine: bool
) -> None:
    """Match subject, client, organization, and principal kind independently."""
    family = token_family()
    payload = user_access_payload()
    principal = user_identity()
    if machine:
        family = replace(
            family,
            session=replace(
                family.session,
                grant_type=OAuth2SessionGrantType.CLIENT_CREDENTIALS,
                user_id=None,
                organization_id=None,
            ),
        )
        payload = replace(
            payload,
            principal_type=PrincipalType.CLIENT,
            subject=str(family.session.client_id),
            organization=None,
        )
        principal = PrincipalType.CLIENT
    if mismatch == "client":
        payload = replace(payload, client_id=deterministic_uuid("other-client"))
    if mismatch == "subject":
        payload = replace(payload, subject="wrong-subject")
    if mismatch == "scope":
        payload = replace(payload, scope="write")
    if mismatch == "organization":
        payload = replace(payload, organization="wrong-organization")
    if mismatch == "principal":
        payload = replace(
            payload,
            principal_type=PrincipalType.USER if machine else PrincipalType.CLIENT,
        )
    assert TokenIntrospectionService._access_token_matches_session(  # noqa: SLF001
        family=family, token_payload=payload, principal=principal
    ) is (mismatch == "valid")
