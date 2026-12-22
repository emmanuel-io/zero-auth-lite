"""Route-level black-box HTTP test fixtures."""

import shutil
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from datetime import datetime, UTC
from functools import partial
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from app.identity.users.enums import OrganizationMembershipRole, UserEmailStatus
from app.main import create_app
from app.oauth2.signing.keys import get_signing_key, get_verify_key
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from sqlalchemy import insert

from tests.fixtures.app import open_test_client
from tests.fixtures.auth import UserCredentials
from tests.fixtures.database import require_closed_template
from tests.fixtures.settings import build_test_settings, configure_test_environment


PROJECT_ROOT = Path(__file__).parents[2]
BrowserClientFactory = Callable[
    [],
    AbstractAsyncContextManager[httpx.AsyncClient],
]
"""Factory that opens a fresh cookie-isolated browser client."""


@pytest.fixture(scope="session")
def migrated_database_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Create one migrated SQLite database to copy for each route test."""
    template_directory = tmp_path_factory.mktemp("route-database-template")
    template_path = template_directory / "zero_auth.db"
    alembic_config = Config(str(PROJECT_ROOT / "alembic.ini"))
    alembic_config.set_main_option(
        "script_location",
        str(PROJECT_ROOT / "alembic"),
    )

    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.chdir(template_directory)
        monkeypatch.delenv("ZA_CONFIG_FILE", raising=False)
        monkeypatch.setenv(
            "ZA_DB_PATH",
            str(template_path),
        )
        command.upgrade(alembic_config, "head")

    require_closed_template(template_path)
    return template_path


@pytest_asyncio.fixture
async def app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    settings_overrides: dict[str, object],
    migrated_database_template: Path,
) -> AsyncIterator[FastAPI]:
    """Create the canonical app and enter the real FastAPI lifespan."""
    shutil.copyfile(migrated_database_template, tmp_path / "zero_auth.db")
    configure_test_environment(monkeypatch, tmp_path / "zero_auth.db")
    monkeypatch.setenv("ZA_RUNTIME_DIR", str(tmp_path))
    monkeypatch.delenv("ZA_DEFAULT_REDIRECT_URL", raising=False)
    get_signing_key.cache_clear()
    get_verify_key.cache_clear()
    settings = build_test_settings(settings_overrides)
    test_app = create_app(settings)
    try:
        async with LifespanManager(test_app):
            yield test_app
    finally:
        get_signing_key.cache_clear()
        get_verify_key.cache_clear()


@pytest.fixture
def browser_client_factory(app: FastAPI) -> BrowserClientFactory:
    """Open additional browsers with independent cookies on the same app."""
    return partial(open_test_client, app)


@pytest_asyncio.fixture
async def verified_user_credentials(app: FastAPI) -> UserCredentials:
    """Create a verified active user and return its login credentials."""
    credentials = UserCredentials(
        email="admin@example.com",
        password="S3cretPass1",  # noqa: S106
    )

    async with app.state.core_session_factory() as session:
        organization = (
            await session.execute(
                insert(OrganizationDB)
                .values(name="Test Organization")
                .returning(OrganizationDB)
            )
        ).scalar_one()
        user = UserDB(
            first_name="Admin",
            last_name="User",
            hashed_password=app.state.password_hasher.hash(credentials.password),
            is_active=True,
            is_operator=True,
        )
        session.add(user)
        await session.flush()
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
        await session.commit()

    return credentials
