"""Versioned operator endpoints for resource registration and client access."""

from pydantic import UUID4

from app.api.schemas import PaginatedResponse
from app.api.v1.server.oauth2_clients.dependencies import (
    OperatorOAuth2ClientsReadDep,
    OperatorOAuth2ClientsWriteDep,
)
from app.api.v1.server.oauth2_clients.paths import OAuth2ClientIdPath
from app.api.v1.server.oauth2_clients.schemas import OAuth2ClientListQueryDep
from app.oauth2.resources.dtos import (
    ClientResourceAccess,
    ResourceRegistration,
    ResourceSettings,
    ResourceView,
)
from app.oauth2.resources.management import ResourceManagementDep


async def list_resources(
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsReadDep,
    pagination: OAuth2ClientListQueryDep,
) -> PaginatedResponse[ResourceView]:
    """List protected resources available for client assignment."""
    return PaginatedResponse(
        items=await service.list_resources(
            operator, offset=pagination.offset, limit=pagination.limit
        ),
        total=await service.count_resources(operator),
        offset=pagination.offset,
        limit=pagination.limit,
    )


async def register_resource(
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsWriteDep,
    payload: ResourceRegistration,
) -> ResourceView:
    """Register one immutable resource URI."""
    return await service.register(operator, payload)


async def read_resource(
    resource_id: UUID4,
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsReadDep,
) -> ResourceView:
    """Read one resource by public identifier."""
    return await service.read_resource(operator, resource_id)


async def replace_resource(
    resource_id: UUID4,
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsWriteDep,
    payload: ResourceSettings,
) -> ResourceView:
    """Replace the scope ceiling and active status."""
    return await service.replace_resource(operator, resource_id, payload)


async def read_policy(
    client_id: OAuth2ClientIdPath,
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsReadDep,
) -> ClientResourceAccess:
    """Read the client audience mode and independent permissions."""
    return await service.read_policy(operator, client_id)


async def replace_policy(
    client_id: OAuth2ClientIdPath,
    service: ResourceManagementDep,
    operator: OperatorOAuth2ClientsWriteDep,
    payload: ClientResourceAccess,
) -> ClientResourceAccess:
    """Replace all resource permissions for a client atomically."""
    return await service.replace_policy(operator, client_id, payload)
