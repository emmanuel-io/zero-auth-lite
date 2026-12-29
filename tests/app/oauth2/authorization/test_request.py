"""Consent results and redirect state at the authorization service boundary."""

from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlsplit

import pytest
from app.db.models.oauth2_authorization_code import OAuth2AuthorizationCodeDB
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB
from app.oauth2.authorization.code import create_s256_code_challenge
from app.oauth2.authorization.request import (
    AuthorizationRequestInput,
    AuthorizationRequestService,
)
from app.oauth2.authorization.result import (
    AuthorizationConsentPage,
    AuthorizationRedirect,
)
from app.oauth2.settings import OAuth2Settings
from app.security.principals import BrowserUserPrincipalContext
from app.settings.root import Settings
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from tests.fixtures.auth import UserCredentials
from tests.fixtures.oauth2 import CODE_VERIFIER
from tests.fixtures.oauth2_state import browser_principal, oauth2_client


pytestmark = pytest.mark.integration


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", [None, "deny", "approve"])
@pytest.mark.parametrize("state", [None, "opaque-state"])
async def test_consent_decisions_preserve_callback_and_optional_state(
    test_settings: Settings,
    db_session: AsyncSession,
    verified_user_credentials: UserCredentials,
    decision: str | None,
    state: str | None,
) -> None:
    """Only approval persists a code; callback query parameters remain intact."""
    del verified_user_credentials
    callback = "https://client.example/callback?source=example"
    client = oauth2_client().model_copy(update={"redirect_uris": [callback]})
    db_session.add(OAuth2ClientDB(**client.model_dump()))
    await db_session.flush()
    user = await db_session.scalar(select(UserDB))
    assert user is not None
    membership = await db_session.get(OrganizationMembershipDB, user.id)
    assert membership is not None
    organization = await db_session.get(OrganizationDB, membership.organization_id)
    assert organization is not None
    request = AuthorizationRequestInput(
        response_type="code",
        client_id=str(client.client_id),
        redirect_uri=callback,
        code_challenge=create_s256_code_challenge(code_verifier=CODE_VERIFIER),
        code_challenge_method="S256",
        scope="read",
        state=state,
    )
    service = AuthorizationRequestService(
        settings=test_settings.oauth2, db_session=db_session
    )
    validated = await service.validate_request(request)
    assert not isinstance(validated, AuthorizationRedirect)
    context = BrowserUserPrincipalContext(
        user_id=user.id,
        organization_id=membership.organization_id,
        user_public_id=user.public_id,
        organization_public_id=organization.public_id,
        raw_session_id="unused",
        authenticated_at=None,
    )
    result = await service.authorize_validated(
        user_ctx=context, validated=validated, consent=decision
    )
    count = await db_session.scalar(
        select(func.count()).select_from(OAuth2AuthorizationCodeDB)
    )
    assert count == int(decision == "approve")
    if decision is None:
        assert isinstance(result, AuthorizationConsentPage)
        assert result.requested_scope == "read"
        assert result.redirect_uri == callback
    else:
        assert isinstance(result, AuthorizationRedirect)
        query = parse_qs(urlsplit(result.url).query)
        assert query["source"] == ["example"]
        assert query["iss"] == [test_settings.oauth2.issuer]
        assert query.get("state") == ([state] if state is not None else None)
        assert ("code" in query) is (decision == "approve")
        if decision == "deny":
            assert query["error"] == ["access_denied"]


@pytest.mark.asyncio
async def test_disabled_code_grant_does_not_advertise_response_issuer(
    db_session: AsyncSession,
) -> None:
    """A previously registered client cannot use a disabled grant after restart."""
    client = oauth2_client()
    db_session.add(OAuth2ClientDB(**client.model_dump()))
    await db_session.flush()
    service = AuthorizationRequestService(
        settings=OAuth2Settings(authorization_code_enabled=False, oidc_enabled=False),
        db_session=db_session,
    )
    result = await service.authorize_code(
        user_ctx=browser_principal(),
        response_type="code",
        client_id=str(client.client_id),
        redirect_uri="https://client.example/callback",
        code_challenge=create_s256_code_challenge(code_verifier=CODE_VERIFIER),
        code_challenge_method="S256",
        scope="read",
        state="original",
    )
    assert isinstance(result, AuthorizationRedirect)
    assert parse_qs(urlsplit(result.url).query) == {
        "error": ["unsupported_response_type"],
        "state": ["original"],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["redirect_uri", "code_challenge"])
async def test_direct_authorization_requires_callback_and_pkce(missing: str) -> None:
    """Direct service callers receive validation rather than incomplete codes."""
    service = AuthorizationRequestService(
        settings=OAuth2Settings(), db_session=AsyncMock(spec=AsyncSession)
    )
    with pytest.raises(ValueError, match="invalid_request"):
        await service.authorize_code(
            user_ctx=browser_principal(),
            response_type="code",
            client_id=str(oauth2_client().client_id),
            redirect_uri=None
            if missing == "redirect_uri"
            else "https://client.example/callback",
            code_challenge=None if missing == "code_challenge" else "A" * 43,
            code_challenge_method="S256",
            scope=None,
            state=None,
        )
