"""Private SQLite resources for service and feature integration tests."""
# ruff: noqa: PLC0415

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import cast, TYPE_CHECKING

import pytest
import pytest_asyncio
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncEngine, AsyncSession


if TYPE_CHECKING:
    from app.settings.root import Settings
    from sqlalchemy import Table


@asynccontextmanager
async def _initialized_database(settings: "Settings") -> AsyncIterator[AsyncEngine]:
    """Create the test schema on a private SQLite engine."""
    from app.db.base import Base
    from app.db.engine import create_engine
    from app.db.models.browser_session import BrowserSessionDB
    from app.db.models.captured_email import CapturedEmailDB
    from app.db.models.notification_outbox import NotificationOutboxDB
    from app.db.models.oauth2_authorization_code import (
        OAuth2AuthorizationCodeDB,
    )
    from app.db.models.oauth2_authorization_transaction import (
        OAuth2AuthorizationTransactionDB,
    )
    from app.db.models.oauth2_client import (
        OAuth2ClientMachineOrganizationDB,
        OAuth2ClientUserOrganizationDB,
    )
    from app.db.models.oauth2_device_authorization import (
        OAuth2DeviceAuthorizationDB,
    )
    from app.db.models.oauth2_session import OAuth2SessionDB
    from app.db.models.oauth2_token_state import (
        OAuth2RefreshTokenHistoryDB,
        OAuth2TokenStateDB,
    )
    from app.db.models.workflow_token import UserWorkflowTokenDB

    engine = create_engine(settings.db_path, echo=settings.db_echo)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                Base.metadata.create_all,
                tables=cast(
                    "list[Table]",
                    [
                        OrganizationDB.__table__,
                        UserDB.__table__,
                        OrganizationMembershipDB.__table__,
                        UserEmailDB.__table__,
                        BrowserSessionDB.__table__,
                        OAuth2ClientDB.__table__,
                        OAuth2ClientUserOrganizationDB.__table__,
                        OAuth2ClientMachineOrganizationDB.__table__,
                        OAuth2AuthorizationCodeDB.__table__,
                        OAuth2AuthorizationTransactionDB.__table__,
                        OAuth2DeviceAuthorizationDB.__table__,
                        OAuth2SessionDB.__table__,
                        OAuth2TokenStateDB.__table__,
                        OAuth2RefreshTokenHistoryDB.__table__,
                        UserWorkflowTokenDB.__table__,
                        NotificationOutboxDB.__table__,
                        CapturedEmailDB.__table__,
                    ],
                ),
            )
        yield engine
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def service_engine(test_settings: "Settings") -> AsyncIterator[AsyncEngine]:
    """Own the private file-backed engine for one feature test."""
    async with _initialized_database(test_settings) as engine:
        yield engine


@pytest.fixture
def isolated_session_factory(
    service_engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Open independent sessions against this test's SQLite database."""
    from app.db.engine import create_session_factory

    return create_session_factory(service_engine)


@pytest_asyncio.fixture
async def db_session(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Open one session and close it before the private engine is disposed."""
    async with isolated_session_factory() as session:
        yield session
