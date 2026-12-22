"""OAuth2 authorization-code protocol router."""

from datetime import datetime, UTC
from typing import Annotated
from urllib.parse import urlencode

from fastapi import Form, Query, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.browser_sessions.dependencies import (
    CurrentBrowserFormUserContextDep,
    CurrentBrowserUserContextDep,
    PublicOptionalBrowserUserContextDep,
)
from app.db.dependencies import DbSessionDep
from app.oauth2.authorization.dtos import (
    AuthorizationTransactionCreateDTO,
)
from app.oauth2.authorization.forms import (
    AuthorizationDecisionForm,
    AuthorizationRequestFields,
)
from app.oauth2.authorization.http import (
    authorization_interaction_entry_url,
    authorization_response,
    map_authorization_error,
)
from app.oauth2.authorization.request import (
    AuthorizationRequestInput,
    authorize_code,
    authorize_validated,
    deny_interaction,
    validate_authorization_request,
)
from app.oauth2.authorization.result import (
    AuthorizationConsentPage,
    AuthorizationRedirect,
)
from app.oauth2.authorization.transaction import (
    consume_authorization_transaction,
    create_authorization_transaction,
    create_authorization_transaction_id,
    hash_authorization_transaction_id,
)
from app.oauth2.error_codes import OAuth2ErrorCode
from app.oauth2.errors import OAuth2ProtocolError
from app.oauth2.settings import OAuth2Settings
from app.settings.dependencies import OAuth2SettingsDep, SettingsDep
from app.settings.root import Settings


def _authorization_request_input(
    params: AuthorizationRequestFields,
) -> AuthorizationRequestInput:
    """Build client-controlled input from typed query or form parameters."""
    return AuthorizationRequestInput(
        response_type=params.response_type,
        client_id=params.client_id,
        redirect_uri=params.redirect_uri,
        code_challenge=params.code_challenge,
        code_challenge_method=params.code_challenge_method,
        scope=params.scope,
        state=params.state,
        nonce=params.nonce,
    )


async def authorize(
    params: Annotated[AuthorizationRequestFields, Query()],
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: PublicOptionalBrowserUserContextDep,
    settings: SettingsDep,
) -> Response:
    """Start Authorization Code (+ PKCE) flow."""
    result = await _handle_authorization_request(
        request_input=_authorization_request_input(params),
        oauth2_settings=oauth2_settings,
        db_session=db_session,
        user_ctx=user_ctx,
        settings=settings,
    )
    return authorization_response(result)


async def authorize_form_post(
    params: Annotated[AuthorizationRequestFields, Form()],
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: PublicOptionalBrowserUserContextDep,
    settings: SettingsDep,
) -> Response:
    """Process an authorization request submitted as form-urlencoded data."""
    result = await _handle_authorization_request(
        request_input=_authorization_request_input(params),
        oauth2_settings=oauth2_settings,
        db_session=db_session,
        user_ctx=user_ctx,
        settings=settings,
    )
    return authorization_response(result)


async def _handle_authorization_request(
    *,
    request_input: AuthorizationRequestInput,
    oauth2_settings: OAuth2Settings,
    db_session: AsyncSession,
    user_ctx: CurrentBrowserUserContextDep | None,
    settings: Settings,
) -> AuthorizationRedirect:
    """Run one typed authorization request through the shared service."""
    try:
        validated = await validate_authorization_request(
            oauth2_settings, db_session, request_input
        )
    except ValueError as exc:
        raise map_authorization_error(exc) from exc
    if isinstance(validated, AuthorizationRedirect):
        return validated
    if user_ctx is None:
        if settings.ui.oauth2_interaction_is_disabled:
            return deny_interaction(validated)
        transaction_id = await _create_authorization_transaction(
            request_input=request_input,
            oauth2_settings=oauth2_settings,
            db_session=db_session,
            user_ctx=None,
        )
        return AuthorizationRedirect(
            url=authorization_interaction_entry_url(
                settings, transaction_id=transaction_id
            ),
            status_code=303,
        )
    try:
        result = await authorize_validated(
            oauth2_settings,
            db_session,
            user_ctx=user_ctx,
            validated=validated,
        )
    except ValueError as exc:
        raise map_authorization_error(exc) from exc
    if isinstance(result, AuthorizationConsentPage):
        if settings.ui.oauth2_interaction_is_disabled:
            return deny_interaction(validated)
        transaction_id = await _create_authorization_transaction(
            request_input=request_input,
            oauth2_settings=oauth2_settings,
            db_session=db_session,
            user_ctx=user_ctx,
        )
        interaction_url = (
            f"{settings.ui.urls.authorization_consent}?"
            f"{urlencode({'transaction_id': transaction_id})}"
            if settings.ui.oauth2_interaction_is_builtin
            else authorization_interaction_entry_url(
                settings, transaction_id=transaction_id
            )
        )
        return AuthorizationRedirect(url=interaction_url, status_code=303)
    return result


async def _create_authorization_transaction(
    *,
    request_input: AuthorizationRequestInput,
    oauth2_settings: OAuth2Settings,
    db_session: AsyncSession,
    user_ctx: CurrentBrowserUserContextDep | None,
) -> str:
    """Persist trusted browser interaction state behind an opaque handle."""
    transaction_id = create_authorization_transaction_id()
    await create_authorization_transaction(
        db_session,
        data=AuthorizationTransactionCreateDTO(
            transaction_hash=hash_authorization_transaction_id(
                transaction_id=transaction_id,
                secret=(
                    oauth2_settings.authorization_code_hash_secret.get_secret_value()
                ),
            ),
            response_type=request_input.response_type,
            client_id=request_input.client_id,
            redirect_uri=request_input.redirect_uri,
            scope=request_input.scope,
            state=request_input.state,
            nonce=request_input.nonce,
            code_challenge=request_input.code_challenge,
            code_challenge_method=request_input.code_challenge_method,
            user_id=user_ctx.user_id if user_ctx is not None else None,
            organization_id=user_ctx.organization_id if user_ctx is not None else None,
            expires_at=datetime.now(UTC) + oauth2_settings.authorization_code_ttl_delta,
        ),
    )
    return transaction_id


async def authorize_decision(
    decision: Annotated[AuthorizationDecisionForm, Form()],
    oauth2_settings: OAuth2SettingsDep,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserFormUserContextDep,
) -> Response:
    """Approve or deny a server-bound authorization transaction."""
    transaction = await consume_authorization_transaction(
        db_session,
        transaction_hash=hash_authorization_transaction_id(
            transaction_id=decision.transaction_id,
            secret=(oauth2_settings.authorization_code_hash_secret.get_secret_value()),
        ),
        user_id=user_ctx.user_id,
        organization_id=user_ctx.organization_id,
    )
    if transaction is None:
        raise OAuth2ProtocolError(
            error=OAuth2ErrorCode.INVALID_REQUEST,
            error_description="Invalid or expired authorization transaction.",
        )
    request_input = AuthorizationRequestInput(
        response_type=transaction.response_type,
        client_id=str(transaction.client_id),
        redirect_uri=transaction.redirect_uri,
        code_challenge=transaction.code_challenge,
        code_challenge_method=transaction.code_challenge_method,
        scope=transaction.scope,
        state=transaction.state,
        nonce=transaction.nonce,
    )
    try:
        result = await authorize_code(
            oauth2_settings,
            db_session,
            user_ctx=user_ctx,
            response_type=request_input.response_type,
            client_id=request_input.client_id,
            redirect_uri=request_input.redirect_uri,
            scope=request_input.scope,
            state=request_input.state,
            nonce=request_input.nonce,
            code_challenge=request_input.code_challenge,
            code_challenge_method=request_input.code_challenge_method,
            consent=decision.decision,
        )
    except ValueError as exc:
        raise map_authorization_error(exc) from exc
    return authorization_response(result)
