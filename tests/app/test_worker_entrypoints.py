"""Worker command entrypoints load settings without starting services in tests."""

import asyncio
import importlib
import runpy
import sys
from collections.abc import Coroutine
from typing import Any
from unittest.mock import Mock

import pytest
from app.settings.root import Settings


pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("module_name", "arguments", "process_name"),
    [
        ("app.browser_sessions.cleanup_worker", ["--once"], "run_cleanup_process"),
        ("app.oauth2.cleanup_worker", ["--once"], "run_cleanup_process"),
        ("app.notifications.worker", [], "run_outbox_process"),
    ],
)
def test_module_entrypoint_selects_its_process(
    monkeypatch: pytest.MonkeyPatch,
    module_name: str,
    arguments: list[str],
    process_name: str,
) -> None:
    """Honor module execution, command arguments, and canonical logging settings."""
    module = importlib.import_module(module_name)
    settings = Settings()
    configured_logging = Mock()
    selected = []

    def record_process(coroutine: Coroutine[Any, Any, None]) -> None:
        selected.append(coroutine.cr_code.co_name)
        coroutine.close()

    monkeypatch.setattr(sys, "argv", [module_name, *arguments])
    monkeypatch.setattr("app.settings.root.load_settings", lambda: settings)
    monkeypatch.setattr("app.core.logs.config.configure_logging", configured_logging)
    monkeypatch.setattr(asyncio, "run", record_process)
    runpy.run_path(module.__file__, run_name="__main__")
    assert selected == [process_name]
    configured_logging.assert_called_once_with(settings.app.log_level)
