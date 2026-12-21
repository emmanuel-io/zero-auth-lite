"""Machine-organization access administration for OAuth2 clients."""

from app.api.v1.server.oauth2_clients.dependencies import (
    OperatorOAuth2ClientsReadDep,
    OperatorOAuth2ClientsWriteDep,
)
from app.api.v1.server.oauth2_clients.mapping import machine_organizations_response
from app.api.v1.server.oauth2_clients.paths import (
    OAuth2ClientIdPath,
)
from app.api.v1.server.oauth2_clients.schemas import (
    OAuth2ClientMachineOrganizationAccessRequest,
    OAuth2ClientMachineOrganizationAccessResponse,
)
from app.oauth2.clients.dtos import OAuth2ClientMachineOrganizationUpdateDTO
from app.oauth2.clients.management.app_errors import (
    raise_oauth2_client_management_error,
)
from app.oauth2.clients.management.dependencies import (
    OAuth2ClientMachineOrganizationAccessServiceDep,
)
from app.oauth2.clients.management.errors import OAuth2ClientServiceError


async def list_oauth2_client_machine_organizations(
    client_id: OAuth2ClientIdPath,
    service: OAuth2ClientMachineOrganizationAccessServiceDep,
    operator_ctx: OperatorOAuth2ClientsReadDep,
) -> OAuth2ClientMachineOrganizationAccessResponse:
    """List the stateful organization policy used by machine principals."""
    try:
        result = await service.list_machine_organizations(
            client_id=client_id, operator_ctx=operator_ctx
        )
        return machine_organizations_response(result)
    except OAuth2ClientServiceError as exc:
        raise_oauth2_client_management_error(exc)


async def replace_oauth2_client_machine_organizations(
    client_id: OAuth2ClientIdPath,
    payload: OAuth2ClientMachineOrganizationAccessRequest,
    service: OAuth2ClientMachineOrganizationAccessServiceDep,
    operator_ctx: OperatorOAuth2ClientsWriteDep,
) -> OAuth2ClientMachineOrganizationAccessResponse:
    """Atomically replace machine access mode and organization assignments."""
    dto = OAuth2ClientMachineOrganizationUpdateDTO(**payload.model_dump())
    try:
        result = await service.replace_machine_organization_access(
            client_id=client_id,
            dto=dto,
            operator_ctx=operator_ctx,
        )
        return machine_organizations_response(result)
    except OAuth2ClientServiceError as exc:
        raise_oauth2_client_management_error(exc)
