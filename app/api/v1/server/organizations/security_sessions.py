"""Explicit-organization security-session revocation API routes."""

from typing import Annotated

from fastapi import Request, Response, Security, status

from app.api.dependencies.ids import OrganizationIdPath
from app.browser_sessions.enums import BrowserSessionRevocationReason
from app.browser_sessions.response_transport import (
    request_session_cookie_clear_on_success,
)
from app.security.authentication import CurrentActorContextDep
from app.security.organization_security_session_authorization import (
    AuthorizedOrganizationSecuritySessionRevocation,
)
from app.security.organization_security_session_dependencies import (
    OrganizationSecuritySessionAuthorizationServiceDep,
)
from app.security.permissions import Permission
from app.security.principals import AuthenticationMechanism
from app.security.session_revocation_dependencies import SecuritySessionRevocationDep


async def authorize_organization_session_revocation(
    organization_id: OrganizationIdPath,
    principal: CurrentActorContextDep,
    authorization_service: OrganizationSecuritySessionAuthorizationServiceDep,
) -> AuthorizedOrganizationSecuritySessionRevocation:
    """Authorize one operator or machine client for a target organization."""
    return await authorization_service.authorize(
        organization_public_id=organization_id,
        principal=principal,
    )


AuthorizedOrganizationSessionRevocationDep = Annotated[
    AuthorizedOrganizationSecuritySessionRevocation,
    Security(
        authorize_organization_session_revocation,
        scopes=[Permission.SESSIONS_WRITE.value],
    ),
]


async def revoke_organization_sessions(
    request: Request,
    organization_id: OrganizationIdPath,
    authorization: AuthorizedOrganizationSessionRevocationDep,
    revocation_service: SecuritySessionRevocationDep,
) -> Response:
    """Revoke all persisted session authority for one organization."""
    _ = organization_id
    await revocation_service.revoke_organization_security_sessions(
        organization_id=authorization.organization_id,
        browser_reason=BrowserSessionRevocationReason.ORGANIZATION_SESSIONS_REVOKED,
    )
    if (
        authorization.principal.authentication_mechanism
        is AuthenticationMechanism.BROWSER_SESSION
        and authorization.principal.organization_id == authorization.organization_id
    ):
        request_session_cookie_clear_on_success(request)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
