"""Interaction transports preserve result types, failures, and cache policy."""

from unittest.mock import AsyncMock

import pytest
from app.api.v1.oauth2_interactions.errors import OAuth2InteractionInvalidError
from app.api.v1.oauth2_interactions.router import (
    continue_authorization_interaction,
    decide_authorization_interaction,
    decide_device_interaction,
    get_device_interaction,
)
from app.api.v1.oauth2_interactions.schemas import OAuth2InteractionDecisionRequest
from app.oauth2.authorization.result import (
    AuthorizationConsentPage,
    AuthorizationRedirect,
)
from app.oauth2.devices.dtos import DeviceInteractionDTO
from app.oauth2.settings import OAuth2Settings
from app.route_registration import register_oauth2_interactions
from fastapi import FastAPI, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.oauth2_interactions import router
from tests.fixtures.oauth2_state import browser_principal


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "result",
    [
        None,
        AuthorizationConsentPage(
            client_name="Example",
            requested_scope="read profile",
            redirect_uri="https://client.example/callback",
        ),
        AuthorizationRedirect(url="https://client.example/callback?code=opaque"),
    ],
)
async def test_continue_interaction_serializes_each_domain_outcome(
    result: object,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Return consent or navigation, and translate unavailable interactions safely."""
    monkeypatch.setattr(router, "continue_interaction", AsyncMock(return_value=result))
    response = Response()
    if result is None:
        with pytest.raises(OAuth2InteractionInvalidError):
            await continue_authorization_interaction(
                transaction_id="opaque",
                response=response,
                settings=OAuth2Settings(),
                db_session=AsyncMock(spec=AsyncSession),
                user_ctx=browser_principal(),
            )
    else:
        payload = await continue_authorization_interaction(
            transaction_id="opaque",
            response=response,
            settings=OAuth2Settings(),
            db_session=AsyncMock(spec=AsyncSession),
            user_ctx=browser_principal(),
        )
        if isinstance(result, AuthorizationConsentPage):
            assert payload.scopes == ["read", "profile"]
        else:
            assert payload.redirect_url == result.url
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [False, True])
async def test_authorization_decision_requires_an_available_transaction(
    monkeypatch: pytest.MonkeyPatch, *, available: bool
) -> None:
    """Unavailable or consumed transactions cannot produce a browser redirect."""
    redirect = AuthorizationRedirect(
        url="https://client.example/callback?error=access_denied"
    )
    monkeypatch.setattr(
        router,
        "apply_authorization_decision",
        AsyncMock(return_value=redirect if available else None),
    )
    response = Response()
    decision = OAuth2InteractionDecisionRequest(decision="deny")
    if available:
        result = await decide_authorization_interaction(
            transaction_id="opaque",
            payload=decision,
            response=response,
            settings=OAuth2Settings(),
            db_session=AsyncMock(spec=AsyncSession),
            user_ctx=browser_principal(),
        )
        assert result.redirect_url == redirect.url
    else:
        with pytest.raises(OAuth2InteractionInvalidError):
            await decide_authorization_interaction(
                transaction_id="opaque",
                payload=decision,
                response=response,
                settings=OAuth2Settings(),
                db_session=AsyncMock(spec=AsyncSession),
                user_ctx=browser_principal(),
            )
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [False, True])
async def test_device_details_require_a_live_interaction(
    monkeypatch: pytest.MonkeyPatch, *, available: bool
) -> None:
    """Only live interactions expose a client name and requested scopes."""
    interaction = (
        DeviceInteractionDTO(client_name="Example", scopes=("read",))
        if available
        else None
    )
    monkeypatch.setattr(
        router, "read_device_interaction", AsyncMock(return_value=interaction)
    )
    response = Response()
    if available:
        result = await get_device_interaction(
            user_code="ABCD-EFGH",
            response=response,
            settings=OAuth2Settings(),
            db_session=AsyncMock(spec=AsyncSession),
            user_ctx=browser_principal(),
        )
        assert result.client_name == "Example"
        assert result.scopes == ["read"]
    else:
        with pytest.raises(OAuth2InteractionInvalidError):
            await get_device_interaction(
                user_code="ABCD-EFGH",
                response=response,
                settings=OAuth2Settings(),
                db_session=AsyncMock(spec=AsyncSession),
                user_ctx=browser_principal(),
            )
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [False, True])
async def test_device_decision_reports_consumption_failure(
    monkeypatch: pytest.MonkeyPatch, *, available: bool
) -> None:
    """Translate failed decisions without returning a misleading success."""
    monkeypatch.setattr(
        router, "decide_device_authorization", AsyncMock(return_value=available)
    )
    response = Response()
    decision = OAuth2InteractionDecisionRequest(decision="approve")
    if available:
        assert (
            await decide_device_interaction(
                user_code="ABCD-EFGH",
                payload=decision,
                response=response,
                settings=OAuth2Settings(),
                db_session=AsyncMock(spec=AsyncSession),
                user_ctx=browser_principal(),
            )
            is None
        )
    else:
        with pytest.raises(OAuth2InteractionInvalidError):
            await decide_device_interaction(
                user_code="ABCD-EFGH",
                payload=decision,
                response=response,
                settings=OAuth2Settings(),
                db_session=AsyncMock(spec=AsyncSession),
                user_ctx=browser_principal(),
            )
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("authorization", [False, True])
@pytest.mark.parametrize("device", [False, True])
def test_interaction_mounts_and_typed_openapi_follow_grant_flags(
    *, authorization: bool, device: bool
) -> None:
    """Expose typed request bodies exactly when the backing flow is mounted."""
    app = FastAPI()
    register_oauth2_interactions(
        app.router,
        {},
        authorization_code_enabled=authorization,
        device_code_enabled=device,
    )
    paths = app.openapi()["paths"]
    authorization_path = (
        "/api/v1/oauth2/authorization-interactions/{transaction_id}/decision"
    )
    device_path = "/api/v1/oauth2/device-interactions/{user_code}/decision"
    assert (authorization_path in paths) is authorization
    assert (device_path in paths) is device
    for path in (authorization_path, device_path):
        if path in paths:
            assert "application/json" in paths[path]["post"]["requestBody"]["content"]
