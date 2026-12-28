"""HTMX management of protected resources and client permissions."""

from typing import Annotated

from fastapi import Form, Query, Request, Response
from pydantic import Field, UUID4

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.oauth2.clients.access import OAuth2ClientResourcePolicy
from app.oauth2.resources.dtos import (
    ClientResourceAccess,
    ResourceRegistration,
    ResourceSettings,
)
from app.oauth2.resources.management import (
    InvalidResourcePolicyError,
    ResourceManagementDep,
)
from app.web.management.dependencies import OperatorFormDep, OperatorUIDep
from app.web.management.forms import ManagementForm, split_non_empty_lines
from app.web.management.ids import OAuth2ClientIdPath
from app.web.management.pagination import pagination_links
from app.web.management.queries import ManagementPagination
from app.web.management.responses import mutation_success, render_management_page
from app.web.validation import validated_model


_RESOURCE_PATH = "/management/operator/oauth2/resources"


class ResourceForm(ManagementForm):
    """Editable fields shared by new and existing resources."""

    scopes: str = ""
    is_active: bool = False


class RegistrationForm(ResourceForm):
    """A new resource also requires an immutable URI."""

    uri: str


class ClientResourceForm(ManagementForm):
    """Grant and inspection permissions are entered independently."""

    resource_policy: OAuth2ClientResourcePolicy
    grants: str = Field(default="", max_length=65536)
    inspectors: str = Field(default="", max_length=65536)


async def resources(
    request: Request,
    service: ResourceManagementDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    operator: OperatorUIDep,
    pagination: Annotated[ManagementPagination, Query()],
) -> Response:
    """Render the resource registry and its registration form."""
    items = await service.list_resources(
        operator, offset=pagination.offset, limit=pagination.limit
    )
    links = pagination_links(
        _RESOURCE_PATH,
        filters={},
        offset=pagination.offset,
        limit=pagination.limit,
        total=await service.count_resources(operator),
    )
    return await render_management_page(
        request,
        lifecycle_service,
        operator,
        "management/operator/resources.html",
        resources=items,
        previous_url=links.previous_url,
        next_url=links.next_url,
    )


async def register(
    request: Request,
    service: ResourceManagementDep,
    operator: OperatorFormDep,
    form: Annotated[RegistrationForm, Form()],
) -> Response:
    """Register a resource from the operator form."""
    data = validated_model(
        ResourceRegistration,
        uri=form.uri,
        scopes=form.scopes.split(),
        is_active=form.is_active,
    )
    await service.register(operator, data)
    return mutation_success(request, _RESOURCE_PATH)


async def replace(
    resource_id: UUID4,
    request: Request,
    service: ResourceManagementDep,
    operator: OperatorFormDep,
    form: Annotated[ResourceForm, Form()],
) -> Response:
    """Update an existing resource without changing its URI."""
    data = validated_model(
        ResourceSettings, scopes=form.scopes.split(), is_active=form.is_active
    )
    await service.replace_resource(operator, resource_id, data)
    return mutation_success(request, _RESOURCE_PATH)


async def client_resources(
    client_id: OAuth2ClientIdPath,
    request: Request,
    service: ResourceManagementDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    operator: OperatorUIDep,
) -> Response:
    """Render current resource permissions, including empty restricted policies."""
    policy = await service.read_policy(operator, client_id)
    return await render_management_page(
        request,
        lifecycle_service,
        operator,
        "management/operator/client_resources.html",
        client_id=client_id,
        policy=policy,
        grants="\n".join(
            " ".join([str(item.resource_id), *item.scopes])
            for item in policy.assignments
            if item.scopes is not None
        ),
        inspectors="\n".join(
            str(item.resource_id) for item in policy.assignments if item.can_introspect
        ),
    )


async def set_client_resources(
    client_id: OAuth2ClientIdPath,
    request: Request,
    service: ResourceManagementDep,
    operator: OperatorFormDep,
    form: Annotated[ClientResourceForm, Form()],
) -> Response:
    """Merge each resource's grant scopes and inspection permission."""
    assignments: dict[str, dict[str, object]] = {}
    for line in split_non_empty_lines(form.grants):
        resource_id, *scopes = line.split()
        if resource_id in assignments:
            raise InvalidResourcePolicyError
        assignments[resource_id] = {"resource_id": resource_id, "scopes": scopes}
    for resource_id in split_non_empty_lines(form.inspectors):
        item = assignments.setdefault(resource_id, {"resource_id": resource_id})
        if item.get("can_introspect"):
            raise InvalidResourcePolicyError
        item["can_introspect"] = True
    data = validated_model(
        ClientResourceAccess,
        resource_policy=form.resource_policy,
        assignments=list(assignments.values()),
    )
    await service.replace_policy(operator, client_id, data)
    return mutation_success(
        request, f"/management/operator/oauth2/clients/{client_id}/resources"
    )
