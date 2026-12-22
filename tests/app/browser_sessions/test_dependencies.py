"""Tests for focused browser-session service dependencies."""

from typing import cast, TYPE_CHECKING

import pytest
from app.browser_sessions.lifecycle import BrowserSessionLifecycleService
from app.browser_sessions.revocation import BrowserSessionRevocationService
from app.browser_sessions.service_dependencies import (
    get_session_lifecycle_service,
    get_session_revocation_service,
)
from app.browser_sessions.settings import BrowserSessionSettings


pytestmark = pytest.mark.unit

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

DB_SESSION = cast("AsyncSession", object())
SESSION_SETTINGS = BrowserSessionSettings()


def test_session_dependencies_build_focused_services() -> None:
    """Assert each FastAPI dependency constructs one focused service."""
    lifecycle = get_session_lifecycle_service(
        DB_SESSION,
        SESSION_SETTINGS,
    )
    revocation = get_session_revocation_service(
        DB_SESSION,
        SESSION_SETTINGS,
    )

    assert isinstance(lifecycle, BrowserSessionLifecycleService)
    assert isinstance(revocation, BrowserSessionRevocationService)
