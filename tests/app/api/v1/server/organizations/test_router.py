"""Tests for operator organization API route handlers."""

from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

import pytest
from app.api.v1.server.organizations.router import (
    create_organization,
    get_organization,
    list_organizations,
    patch_organization,
)
from app.api.v1.server.organizations.schemas import (
    ServerOrganizationCreateRequest,
    ServerOrganizationListQuery,
    ServerOrganizationPatchRequest,
)
from app.identity.organizations.dtos import (
    OrganizationCreateDTO,
    OrganizationReadDTO,
    OrganizationUpdateDTO,
)
from app.security.principals import UserPrincipalContext
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.server.organizations import router
from tests.fixtures.api import (
    TEST_LIST_LIMIT,
    TEST_LIST_OFFSET,
    TEST_ORGANIZATION_PUBLIC_ID,
)
from tests.identifiers import (
    PublicId,
)
from tests.mocks.api import FakeServerOrganizationsService


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_operator_organization_routes_call_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assert operator organization handlers return direct response models."""
    service = FakeServerOrganizationsService()
    path_id = PublicId(TEST_ORGANIZATION_PUBLIC_ID)
    session = AsyncMock(spec=AsyncSession)
    actor = MagicMock(spec=UserPrincipalContext)
    monkeypatch.setattr(
        router,
        "list_organizations_operation",
        AsyncMock(
            return_value=await service.list(
                offset=TEST_LIST_OFFSET, limit=TEST_LIST_LIMIT
            )
        ),
    )
    monkeypatch.setattr(
        router, "count_organizations", AsyncMock(return_value=await service.count())
    )
    monkeypatch.setattr(
        router,
        "get_organization_operation",
        AsyncMock(return_value=await service.get(organization_id=path_id)),
    )

    async def create(
        _session: AsyncSession,
        _actor: UserPrincipalContext,
        *,
        dto: OrganizationCreateDTO,
    ) -> OrganizationReadDTO:
        return await service.create(dto=dto)

    async def update(
        _session: AsyncSession,
        _actor: UserPrincipalContext,
        *,
        organization_id: UUID,
        dto: OrganizationUpdateDTO,
    ) -> OrganizationReadDTO:
        return await service.update(organization_id=organization_id, dto=dto)

    monkeypatch.setattr(router, "create_organization_operation", create)
    monkeypatch.setattr(router, "update_organization", update)

    list_response = await list_organizations(
        db_session=session,
        actor=actor,
        query=ServerOrganizationListQuery(
            offset=TEST_LIST_OFFSET,
            limit=TEST_LIST_LIMIT,
        ),
    )
    create_response = await create_organization(
        payload=ServerOrganizationCreateRequest(name="Created Organization"),
        db_session=session,
        actor=actor,
    )
    get_response = await get_organization(
        organization_id=path_id,
        db_session=session,
        actor=actor,
    )
    patch_response = await patch_organization(
        organization_id=path_id,
        payload=ServerOrganizationPatchRequest(name="Updated Organization"),
        db_session=session,
        actor=actor,
    )

    assert list_response.total == 1
    assert list_response.limit == TEST_LIST_LIMIT
    assert list_response.offset == TEST_LIST_OFFSET
    assert str(create_response.name) == "Created Organization"
    assert get_response.public_id == TEST_ORGANIZATION_PUBLIC_ID
    assert str(patch_response.name) == "Updated Organization"
