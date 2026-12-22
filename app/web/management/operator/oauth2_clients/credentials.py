"""OAuth2 client credential management actions."""

from fastapi import Request, Response

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep, DbSessionFactoryDep
from app.oauth2.clients.management.credential_rotation import (
    rotate_client_secret_autonomously,
)
from app.oauth2.clients.management.errors import OAuth2ClientServiceError
from app.password.dependencies import PasswordHasherDep
from app.web.management.dependencies import OperatorFormDep
from app.web.management.errors import raise_management_oauth2_client_error
from app.web.management.forms import ConfirmedFormDep
from app.web.management.ids import OAuth2ClientIdPath
from app.web.management.responses import render_management_page


async def rotate_secret(  # noqa: PLR0913, PLR0917
    client_id: OAuth2ClientIdPath,
    request: Request,
    db_session: DbSessionDep,
    session_factory: DbSessionFactoryDep,
    password_hasher: PasswordHasherDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    user_ctx: OperatorFormDep,
    _confirmation: ConfirmedFormDep,
) -> Response:
    """Rotate the selected OAuth2 client secret."""
    try:
        result = await rotate_client_secret_autonomously(
            db_session,
            session_factory,
            password_hasher,
            client_id=client_id,
            operator_ctx=user_ctx,
        )
    except OAuth2ClientServiceError as exc:
        raise_management_oauth2_client_error(exc)
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "management/operator/client_secret.html",
        client=result,
        client_secret=result.client_secret,
        notice=None,
    )
