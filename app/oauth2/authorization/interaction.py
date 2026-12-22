"""User-bound continuation of external OAuth2 authorization interactions."""

from sqlalchemy.ext.asyncio import AsyncSession

from app.oauth2.authorization.dtos import AuthorizationTransactionReadDTO
from app.oauth2.authorization.request import (
    AuthorizationRequestInput,
    authorize_code,
    authorize_validated,
    validate_authorization_request,
)
from app.oauth2.authorization.result import (
    AuthorizationRedirect,
    AuthorizationResult,
)
from app.oauth2.authorization.transaction import (
    bind_authorization_transaction,
    consume_authorization_transaction,
    hash_authorization_transaction_id,
)
from app.oauth2.settings import OAuth2Settings
from app.security.principals import InteractiveUserPrincipalContext


def _transaction_hash(settings: OAuth2Settings, transaction_id: str) -> str:
    """Hash one opaque interaction handle with the protocol secret."""
    secret = (settings.authorization_code_hash_secret).get_secret_value()
    return hash_authorization_transaction_id(
        transaction_id=transaction_id,
        secret=secret,
    )


def _request_input(
    transaction: AuthorizationTransactionReadDTO,
) -> AuthorizationRequestInput:
    """Rebuild protocol input from trusted persisted transaction state."""
    return AuthorizationRequestInput(
        response_type=transaction.response_type,
        client_id=str(transaction.client_id),
        redirect_uri=transaction.redirect_uri,
        scope=transaction.scope,
        state=transaction.state,
        nonce=transaction.nonce,
        code_challenge=transaction.code_challenge,
        code_challenge_method=transaction.code_challenge_method,
    )


async def continue_interaction(
    settings: OAuth2Settings,
    db_session: AsyncSession,
    *,
    transaction_id: str,
    user_ctx: InteractiveUserPrincipalContext,
) -> AuthorizationResult | None:
    """Bind an interaction and return consent data or a client redirect."""
    transaction_hash = _transaction_hash(settings, transaction_id)
    transaction = await bind_authorization_transaction(
        db_session,
        transaction_hash=transaction_hash,
        user_id=user_ctx.user_id,
        organization_id=user_ctx.organization_id,
    )
    if transaction is None:
        return None
    try:
        validated = await validate_authorization_request(
            settings, db_session, _request_input(transaction)
        )
    except ValueError:
        return None
    if isinstance(validated, AuthorizationRedirect):
        consumed = await consume_authorization_transaction(
            db_session,
            transaction_hash=transaction_hash,
            user_id=user_ctx.user_id,
            organization_id=user_ctx.organization_id,
        )
        return validated if consumed is not None else None
    if not validated.client.requires_consent:
        consumed = await consume_authorization_transaction(
            db_session,
            transaction_hash=transaction_hash,
            user_id=user_ctx.user_id,
            organization_id=user_ctx.organization_id,
        )
        if consumed is None:
            return None
    result = await authorize_validated(
        settings,
        db_session,
        user_ctx=user_ctx,
        validated=validated,
    )
    if isinstance(result, AuthorizationRedirect) and validated.client.requires_consent:
        consumed = await consume_authorization_transaction(
            db_session,
            transaction_hash=transaction_hash,
            user_id=user_ctx.user_id,
            organization_id=user_ctx.organization_id,
        )
        if consumed is None:
            return None
    return result


async def apply_authorization_decision(
    settings: OAuth2Settings,
    db_session: AsyncSession,
    *,
    transaction_id: str,
    decision: str,
    user_ctx: InteractiveUserPrincipalContext,
) -> AuthorizationRedirect | None:
    """Consume a bound interaction and apply its explicit user decision."""
    transaction = await consume_authorization_transaction(
        db_session,
        transaction_hash=_transaction_hash(settings, transaction_id),
        user_id=user_ctx.user_id,
        organization_id=user_ctx.organization_id,
    )
    if transaction is None:
        return None
    try:
        result = await authorize_code(
            settings,
            db_session,
            user_ctx=user_ctx,
            response_type=transaction.response_type,
            client_id=str(transaction.client_id),
            redirect_uri=transaction.redirect_uri,
            scope=transaction.scope,
            state=transaction.state,
            nonce=transaction.nonce,
            code_challenge=transaction.code_challenge,
            code_challenge_method=transaction.code_challenge_method,
            consent=decision,
        )
    except ValueError:
        return None
    return result if isinstance(result, AuthorizationRedirect) else None
