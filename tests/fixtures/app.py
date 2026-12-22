"""Shared application fixtures for tests."""
# ruff: noqa: PLC0415

import os
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import datetime, UTC
from typing import TYPE_CHECKING

import httpx
import pytest
import pytest_asyncio
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from app.identity.users.enums import OrganizationMembershipRole, UserEmailStatus
from app.password.pwdlib_hasher import PwdlibPasswordHasher
from fastapi import FastAPI
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncEngine, AsyncSession

from tests.fixtures.auth import UserCredentials, VERIFIED_USER_CREDENTIALS
from tests.identifiers import TEST_USER_CLIENT_ID


if TYPE_CHECKING:
    from app.settings.root import Settings


os.environ.setdefault(
    "ZA_BROWSER_SESSION__HASH_SECRET",
    "test-session-id-hash-secret-with-more-than-32-bytes",
)
os.environ.setdefault(
    "ZA_OAUTH2__AUTHORIZATION_CODE_HASH_SECRET",
    "test-authorization-code-hash-secret-with-more-than-32-bytes",
)


@pytest.fixture
def app(
    test_settings: "Settings",
    service_engine: AsyncEngine,
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> Iterator[FastAPI]:
    """Create a FastAPI app with isolated test settings and a private database."""
    from app.main import create_app
    from app.oauth2.signing.keys import get_signing_key, get_verify_key

    get_signing_key.cache_clear()
    get_verify_key.cache_clear()
    try:
        test_app = create_app(test_settings)
        test_app.state.core_engine = service_engine
        test_app.state.core_session_factory = isolated_session_factory
        yield test_app
    finally:
        get_signing_key.cache_clear()
        get_verify_key.cache_clear()


@asynccontextmanager
async def open_test_client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """Open one cookie-preserving HTTPX client bound to the app."""
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as async_client:
        yield async_client


@pytest_asyncio.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """Supply a fresh ASGI client for the application selected by the test."""
    async with open_test_client(app) as test_client:
        yield test_client


@pytest.fixture
def password_hasher() -> PwdlibPasswordHasher:
    """Supply the canonical password hasher for direct service tests."""
    return PwdlibPasswordHasher()


@pytest.fixture(scope="session")
def verified_user_password_hash() -> str:
    """Hash the fixed seed password once per worker with the real hasher."""
    return PwdlibPasswordHasher().hash(VERIFIED_USER_CREDENTIALS.password)


@pytest_asyncio.fixture
async def verified_user_credentials(
    isolated_session_factory: async_sessionmaker[AsyncSession],
    verified_user_password_hash: str,
) -> UserCredentials:
    """Create a verified active user and return its login credentials."""
    credentials = VERIFIED_USER_CREDENTIALS

    async with isolated_session_factory() as session:
        organization = (
            await session.execute(
                insert(OrganizationDB)
                .values(name="Test Organization")
                .returning(OrganizationDB)
            )
        ).scalar_one()
        user = (
            await session.execute(
                insert(UserDB)
                .values(
                    first_name="Admin",
                    last_name="User",
                    hashed_password=verified_user_password_hash,
                    is_active=True,
                    is_operator=True,
                )
                .returning(UserDB)
            )
        ).scalar_one()
        session.add(
            UserEmailDB(
                user_id=user.id,
                email=credentials.email,
                normalized_email=credentials.email,
                status=UserEmailStatus.CURRENT,
                verified_at=datetime.now(UTC),
            )
        )
        session.add(
            OrganizationMembershipDB(
                user_id=user.id,
                organization_id=organization.id,
                role=OrganizationMembershipRole.ADMIN,
            )
        )
        session.add(
            OAuth2ClientDB(
                client_id=TEST_USER_CLIENT_ID,
                client_secret=None,
                name="Test User Client",
                grant_types=["authorization_code", "refresh_token"],
                scopes=["read"],
                redirect_uris=["https://test-client.example/callback"],
                is_confidential=False,
                requires_consent=True,
                is_active=True,
            )
        )
        await session.commit()

    return credentials
