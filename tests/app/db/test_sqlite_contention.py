"""Verify HTTP behavior during real SQLite writer contention."""

from typing import cast, TYPE_CHECKING

import pytest
from app.core.errors.handlers import app_error_handler
from app.db.dependencies import DbSessionDep
from app.db.engine import create_engine, create_session_factory
from app.db.errors import DatabaseBusyError
from app.settings.root import Settings
from app.settings.state import set_settings_snapshot
from fastapi import FastAPI, status
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text


if TYPE_CHECKING:
    from pathlib import Path

    from starlette.types import ExceptionHandler


pytestmark = pytest.mark.integration


@pytest.mark.asyncio
async def test_sqlite_writer_contention_returns_503_and_allows_retry(
    tmp_path: "Path",
) -> None:
    """Translate a real busy error and commit the retry after the lock is released."""
    engine = create_engine(tmp_path / "contention.db")
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("CREATE TABLE items (id INTEGER PRIMARY KEY)")
            )
        session_factory = create_session_factory(engine)
        app = FastAPI()
        app.state.core_session_factory = session_factory
        set_settings_snapshot(app, Settings())
        app.add_exception_handler(
            DatabaseBusyError,
            cast("ExceptionHandler", app_error_handler),
        )

        @app.post("/items", status_code=status.HTTP_201_CREATED)
        async def create_item(session: DbSessionDep) -> dict[str, bool]:
            # The first writer keeps its transaction open until the response arrives.
            await session.execute(text("PRAGMA busy_timeout=0"))
            await session.execute(text("INSERT INTO items (id) VALUES (1)"))
            return {"created": True}

        async with AsyncClient(
            transport=ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://testserver",
        ) as client:
            async with session_factory() as writer:
                await writer.execute(text("INSERT INTO items (id) VALUES (1)"))
                blocked = await client.post("/items")

            assert blocked.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
            assert blocked.headers["retry-after"] == "1"
            assert blocked.json()["code"] == "DATABASE_BUSY"

            retried = await client.post("/items")
            assert retried.status_code == status.HTTP_201_CREATED
            assert retried.json() == {"created": True}

        async with session_factory() as session:
            assert list(await session.scalars(text("SELECT id FROM items"))) == [1]
    finally:
        await engine.dispose()
