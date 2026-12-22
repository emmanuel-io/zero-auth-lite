"""External-frontend JSON adapters for OAuth2 user interactions."""

from typing import Annotated

from fastapi import Path, Response

from app.api.error_responses import app_error_responses
from app.api.v1.oauth2_interactions.errors import OAuth2InteractionInvalidError
from app.api.v1.oauth2_interactions.schemas import (
    AuthorizationConsentRequiredResponse,
    AuthorizationInteractionResponse,
    AuthorizationRedirectResponse,
    DeviceInteractionResponse,
    OAuth2InteractionDecisionRequest,
)
from app.browser_sessions.dependencies import CurrentBrowserUserContextDep
from app.browser_sessions.errors import (
    BrowserSessionInvalidError,
    CSRF_ERRORS,
)
from app.db.dependencies import DbSessionDep
from app.oauth2.authorization.interaction import (
    apply_authorization_decision,
    continue_interaction,
)
from app.oauth2.authorization.result import AuthorizationConsentPage
from app.oauth2.devices.authorization import (
    decide_device_authorization,
    read_device_interaction,
)
from app.oauth2.specs import OAuth2Specs
from app.settings.dependencies import OAuth2SettingsDep


INTERACTION_ERROR_RESPONSES = app_error_responses(
    OAuth2InteractionInvalidError,
    BrowserSessionInvalidError,
    descriptions={400: "Invalid, expired, consumed, or foreign OAuth2 interaction."},
)
INTERACTION_MUTATION_ERROR_RESPONSES = app_error_responses(
    OAuth2InteractionInvalidError,
    BrowserSessionInvalidError,
    *CSRF_ERRORS,
    descriptions={
        400: "Invalid, expired, consumed, or foreign OAuth2 interaction.",
        403: "Missing or invalid browser-session CSRF proof.",
    },
)


def _no_store(response: Response) -> None:
    """Prevent browsers and intermediaries from retaining interaction state."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


async def continue_authorization_interaction(
    transaction_id: Annotated[
        str, Path(min_length=1, max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ],
    response: Response,
    settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
) -> AuthorizationInteractionResponse:
    """CSRF-protect, bind, and continue one external authorization transaction."""
    _no_store(response)
    result = await continue_interaction(
        settings,
        db_session,
        transaction_id=transaction_id,
        user_ctx=user_ctx,
    )
    if result is None:
        raise OAuth2InteractionInvalidError
    if isinstance(result, AuthorizationConsentPage):
        return AuthorizationConsentRequiredResponse(
            client_name=result.client_name,
            scopes=result.requested_scope.split(),
        )
    return AuthorizationRedirectResponse(redirect_url=result.url)


async def decide_authorization_interaction(  # noqa: PLR0913, PLR0917
    transaction_id: Annotated[
        str, Path(min_length=1, max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ],
    payload: OAuth2InteractionDecisionRequest,
    response: Response,
    settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
) -> AuthorizationRedirectResponse:
    """Consume an authorization transaction through a CSRF-protected decision."""
    _no_store(response)
    result = await apply_authorization_decision(
        settings,
        db_session,
        transaction_id=transaction_id,
        decision=payload.decision,
        user_ctx=user_ctx,
    )
    if result is None:
        raise OAuth2InteractionInvalidError
    return AuthorizationRedirectResponse(redirect_url=result.url)


async def get_device_interaction(
    user_code: Annotated[
        str, Path(min_length=1, max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ],
    response: Response,
    settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
) -> DeviceInteractionResponse:
    """Return one live device interaction for an authenticated external UI."""
    _no_store(response)
    interaction = await read_device_interaction(
        settings,
        db_session,
        user_ctx=user_ctx,
        user_code=user_code,
    )
    if interaction is None:
        raise OAuth2InteractionInvalidError
    return DeviceInteractionResponse(
        client_name=interaction.client_name,
        scopes=list(interaction.scopes),
    )


async def decide_device_interaction(  # noqa: PLR0913, PLR0917
    user_code: Annotated[
        str, Path(min_length=1, max_length=OAuth2Specs.PROTOCOL_VALUE_LENGTH_MAX)
    ],
    payload: OAuth2InteractionDecisionRequest,
    response: Response,
    settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
) -> None:
    """Apply a CSRF-protected external device authorization decision."""
    _no_store(response)
    decided = await decide_device_authorization(
        settings,
        db_session,
        user_ctx=user_ctx,
        user_code=user_code,
        approve=payload.decision == "approve",
    )
    if not decided:
        raise OAuth2InteractionInvalidError
