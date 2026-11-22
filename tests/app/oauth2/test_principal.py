"""Bearer resolution rejects claims that disagree with current authority."""

from dataclasses import replace
from datetime import datetime, UTC
from unittest.mock import AsyncMock

import pytest
from app.oauth2.errors import (
    OAuth2AccessTokenInvalidError,
    OAuth2TokenSessionInvalidError,
)
from app.oauth2.principal import OAuth2BearerPrincipalService
from app.oauth2.principal_types import PrincipalType
from app.oauth2.settings import OAuth2Settings
from sqlalchemy.ext.asyncio import AsyncSession

from app.oauth2 import principal as principal_module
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
    "mismatch",
    ["client", "subject", "organization", "principal", "ended", "identity"],
)
async def test_user_bearer_claims_must_match_current_authority(
    monkeypatch: pytest.MonkeyPatch, mismatch: str
) -> None:
    """Reject every independent claim or identity mismatch after JWT validation."""
    family = token_family()
    payload = user_access_payload()
    if mismatch == "client":
        payload = replace(payload, client_id=deterministic_uuid("other-client"))
    if mismatch == "subject":
        payload = replace(payload, subject=str(deterministic_uuid("other-user")))
    if mismatch == "organization":
        payload = replace(payload, organization=str(deterministic_uuid("other-org")))
    if mismatch == "principal":
        payload = replace(payload, principal_type=PrincipalType.CLIENT)
    if mismatch == "ended":
        family = replace(
            family, session=replace(family.session, ended_at=datetime.now(UTC))
        )
    service = OAuth2BearerPrincipalService(
        db_session=AsyncMock(spec=AsyncSession), settings=OAuth2Settings()
    )
    monkeypatch.setattr(
        principal_module, "verify_access_token", lambda **_kwargs: payload
    )
    monkeypatch.setattr(
        principal_module,
        "load_eligible_oauth2_user_identity",
        AsyncMock(return_value=None if mismatch == "identity" else user_identity()),
    )
    monkeypatch.setattr(
        service, "_read_valid_token_family", AsyncMock(return_value=family)
    )
    monkeypatch.setattr(
        service, "_read_active_client", AsyncMock(return_value=oauth2_client())
    )
    with pytest.raises(OAuth2TokenSessionInvalidError):
        await service.get_current_user_context(
            access_token=deterministic_uuid("opaque").hex, key="unused"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("inactive", [False, True])
async def test_bearer_requires_a_registered_active_client(*, inactive: bool) -> None:
    """A deleted or disabled client cannot retain bearer authority."""
    session = AsyncMock(spec=AsyncSession)
    session.scalar.return_value = (
        oauth2_client().model_copy(update={"is_active": False}) if inactive else None
    )
    service = OAuth2BearerPrincipalService(
        db_session=session, settings=OAuth2Settings()
    )
    with pytest.raises(OAuth2AccessTokenInvalidError):
        await service._read_active_client(client_id=oauth2_client().client_id)  # noqa: SLF001
