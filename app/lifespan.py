"""Lifespan context manager for the canonical FastAPI application."""

from contextlib import asynccontextmanager
from logging import getLogger
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from fastapi import FastAPI

from app.bootstrap.lock import serialized_bootstrap
from app.bootstrap.operator import bootstrap_operator_user
from app.db.engine import create_engine, create_session_factory
from app.db.migrations import ensure_database_is_migrated
from app.settings.state import get_settings_snapshot


@asynccontextmanager
async def lifespan(app: "FastAPI") -> "AsyncGenerator[None]":
    """Prepare the database and bootstrap the operator or the disposable demo."""
    logger = getLogger(__name__)
    logger.info("FastAPI application %s starting.", app.title)

    settings = get_settings_snapshot(app)
    try:
        app.state.core_engine = create_engine(
            settings.db_path,
            echo=settings.db_echo,
        )
        app.state.core_session_factory = create_session_factory(app.state.core_engine)

        await ensure_database_is_migrated(app.state.core_engine)

        with serialized_bootstrap(settings.runtime_dir / "bootstrap"):
            async with app.state.core_session_factory() as db_session:
                if settings.mcp_server.demo_enabled:
                    from app.mcp_server.demo import bootstrap_demo  # noqa: PLC0415

                    app.state.demo_organization_id = await bootstrap_demo(
                        db_session,
                        settings,
                        app.state.mcp_resource,
                        app.state.password_hasher,
                    )
                else:
                    await bootstrap_operator_user(
                        db_session=db_session,
                        settings=settings.bootstrap,
                        password_hasher=app.state.password_hasher,
                    )

        logger.info("FastAPI application %s started.", app.title)
        if settings.mcp_server_enabled:
            sdk = app.state.mcp_server
            async with sdk.router.lifespan_context(sdk):
                yield
        else:
            yield
    finally:
        logger.info("FastAPI application %s stopping.", app.title)
        if hasattr(app.state, "core_engine"):
            await app.state.core_engine.dispose()
    logger.info("FastAPI application %s stopped.", app.title)
