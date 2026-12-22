"""Tests for organization API route handlers."""

from unittest.mock import AsyncMock, MagicMock

import pytest
from app.api.v1.organization.metadata import get_current_organization
from app.security.principals import UserPrincipalContext
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.organization import metadata
from tests.fixtures.api import TEST_ORGANIZATION_PUBLIC_ID
from tests.mocks.api import FakeOrganizationMetadataService


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
async def test_organization_route_returns_current_organization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Assert the current organization route returns the service result."""
    result = await FakeOrganizationMetadataService().get()
    operation = AsyncMock(return_value=result)
    monkeypatch.setattr(metadata, "get_organization_metadata", operation)
    session = AsyncMock(spec=AsyncSession)
    actor = MagicMock(spec=UserPrincipalContext)
    response = await get_current_organization(
        db_session=session,
        actor=actor,
    )

    assert response.public_id == TEST_ORGANIZATION_PUBLIC_ID
    assert response.name == "Organization"
