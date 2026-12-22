"""Private SQLite resources for service and feature integration tests."""

import shutil
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from app.db.base import Base
from app.db.engine import create_engine, create_session_factory
from app.settings.root import Settings
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncEngine, AsyncSession

from app.db import alembic as _server_alembic


_ = _server_alembic  # Register the canonical schema before building the template.


def require_closed_template(path: Path) -> None:
    """Verify that a template can be copied without SQLite sidecar files."""
    if not path.is_file() or any(
        path.with_name(path.name + suffix).exists()
        for suffix in ("-wal", "-shm", "-journal")
    ):
        msg = f"SQLite test template must be a closed standalone file: {path}"
        raise RuntimeError(msg)


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def service_database_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Build the empty ORM schema once per pytest process."""
    path = tmp_path_factory.mktemp("service-database-template") / "zero_auth.db"
    engine = create_engine(path)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    finally:
        await engine.dispose()
    require_closed_template(path)
    return path


@pytest_asyncio.fixture
async def service_engine(
    test_settings: Settings, service_database_template: Path
) -> AsyncIterator[AsyncEngine]:
    """Copy the empty schema and own a file-backed engine for one test."""
    with (
        service_database_template.open("rb") as source,
        test_settings.db_path.open("xb") as destination,
    ):
        shutil.copyfileobj(source, destination)
    engine = create_engine(test_settings.db_path, echo=test_settings.db_echo)
    try:
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
def isolated_session_factory(
    service_engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Open independent sessions against this test's SQLite database."""
    return create_session_factory(service_engine)


@pytest_asyncio.fixture
async def db_session(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Open one session and close it before the private engine is disposed."""
    async with isolated_session_factory() as session:
        yield session
