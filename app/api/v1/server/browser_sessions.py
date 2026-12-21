"""Server-operator browser-session maintenance API routes."""

from typing import Annotated, Literal

from fastapi import Query, Request, Security

from app.browser_sessions.response_transport import (
    request_session_cookie_clear_on_success,
)
from app.browser_sessions.service_dependencies import BrowserSessionRevocationServiceDep
from app.security.authorization import require_operator_permission
from app.security.permissions import Permission
from app.security.principals import AuthenticationMechanism, UserPrincipalContext


SessionDeletionScope = Literal["inactive", "all"]
OperatorSessionsWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_operator_permission(Permission.SESSIONS_WRITE),
        scopes=[Permission.SESSIONS_WRITE.value],
    ),
]


async def delete_sessions(
    request: Request,
    revocation_service: BrowserSessionRevocationServiceDep,
    operator_ctx: OperatorSessionsWriteDep,
    scope: Annotated[
        SessionDeletionScope,
        Query(description="Subset of browser sessions to delete"),
    ],
) -> int:
    """Delete browser sessions through the server control plane."""
    if scope == "inactive":
        deleted = await revocation_service.cleanup_terminal_sessions()
    else:
        deleted = await revocation_service.delete_all_sessions()
        if (
            operator_ctx.authentication_mechanism
            is AuthenticationMechanism.BROWSER_SESSION
        ):
            request_session_cookie_clear_on_success(request)
    return deleted
