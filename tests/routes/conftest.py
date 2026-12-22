"""Pytest entrypoint for black-box route tests."""

from tests.fixtures.routes import (  # noqa: F401
    app,
    browser_client_factory,
    migrated_database_template,
    verified_user_credentials,
)
