"""Worker command entrypoints load settings without starting services in tests."""

import asyncio
import importlib
import os
import runpy
import subprocess
import sys
from collections.abc import Coroutine
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from alembic import command
from alembic.config import Config
from app.settings.root import Settings


PROJECT_ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("module_name", "arguments", "process_name"),
    [
        ("app.browser_sessions.cleanup_worker", ["--once"], "run_cleanup_process"),
        ("app.oauth2.cleanup_worker", ["--once"], "run_cleanup_process"),
        ("app.notifications.worker", [], "run_outbox_process"),
        ("app.workers", [], "run_workers_process"),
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
    settings_loader = Mock(return_value=settings)
    configured_logging = Mock()
    selected = []

    def record_process(coroutine: Coroutine[Any, Any, None]) -> None:
        selected.append(coroutine.cr_code.co_name)
        coroutine.close()

    monkeypatch.setattr(sys, "argv", [module_name, *arguments])
    monkeypatch.setattr("app.settings.root.load_settings", settings_loader)
    monkeypatch.setattr("app.core.logs.config.configure_logging", configured_logging)
    monkeypatch.setattr(asyncio, "run", record_process)
    runpy.run_path(module.__file__, run_name="__main__")
    assert selected == [process_name]
    settings_loader.assert_called_once_with()
    configured_logging.assert_called_once_with(settings.app.log_level)


@pytest.mark.unit
@pytest.mark.parametrize("module_name", ["app.notifications.worker", "app.workers"])
def test_worker_imports_without_fastapi(module_name: str) -> None:
    """Keep the worker's shared application errors independent of FastAPI."""
    script = (
        "import importlib, sys\n"
        "importlib.import_module(sys.argv[1])\n"
        "if 'fastapi' in sys.modules:\n"
        "    raise SystemExit('Worker imported FastAPI')\n"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", script, module_name],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.integration
def test_standalone_browser_session_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Complete a real cleanup in a process without the web app's model imports."""
    config_file = tmp_path / "settings.toml"
    config_file.write_text("", encoding="utf-8")
    monkeypatch.setenv("ZA_CONFIG_FILE", str(config_file))
    monkeypatch.setenv("ZA_DB_PATH", str(tmp_path / "sessions.db"))
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PROJECT_ROOT / "alembic"))
    command.upgrade(config, "head")

    result = subprocess.run(
        [sys.executable, "-m", "app.browser_sessions.cleanup_worker", "--once"],
        cwd=PROJECT_ROOT,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
