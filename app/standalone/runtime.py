"""Run migrations, the canonical web server, and the combined worker."""

from __future__ import annotations

import argparse
import math
import os
import signal
import sys
from pathlib import Path
from tempfile import TemporaryFile
from typing import TYPE_CHECKING

from app.core.logs.config import configure_logging
from app.settings.root import CONFIG_FILE_ENVIRONMENT_VARIABLE
from app.standalone.configuration import InitializationError, load_standalone_settings
from app.standalone.supervision import Supervisor


if TYPE_CHECKING:
    from collections.abc import Sequence

    from app.settings.root import Settings


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SHUTDOWN_MARGIN_SECONDS = 5
MAX_PORT = 65535


def _port(value: str) -> int:
    """Validate the listening port independently of application URL settings."""
    try:
        port = int(value)
    except ValueError as exc:
        msg = "port must be an integer between 1 and 65535"
        raise argparse.ArgumentTypeError(msg) from exc
    if not 1 <= port <= MAX_PORT:
        msg = "port must be between 1 and 65535"
        raise argparse.ArgumentTypeError(msg)
    return port


def _prepare_directories(settings: Settings) -> None:
    """Probe actual write access, including existing SQLite and runtime files."""
    for directory in (
        settings.db_path.parent,
        settings.runtime_dir,
        settings.runtime_dir / "bootstrap",
    ):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with TemporaryFile(dir=directory) as probe:
            probe.write(b"runtime write probe")
            probe.flush()
    for path in (
        settings.db_path,
        Path(f"{settings.db_path}-wal"),
        Path(f"{settings.db_path}-shm"),
        settings.runtime_dir / "bootstrap" / "initial-operator.lock",
    ):
        if path.exists():
            with path.open("r+b"):
                pass


def _run(supervisor: Supervisor, *, port: int, web_module: str) -> int:
    """Validate before migration, then reuse the existing application commands."""
    settings, generated_path = load_standalone_settings()
    configure_logging(settings.app.log_level)
    _prepare_directories(settings)
    worker_budget = math.ceil(settings.notification_outbox.shutdown_timeout_seconds)
    supervisor.shutdown_seconds = worker_budget + SHUTDOWN_MARGIN_SECONDS
    # All children inherit the same config selection/environment and working
    # directory. Resolve storage once so migrations and both processes agree.
    env = os.environ.copy()
    if generated_path is not None:
        env[CONFIG_FILE_ENVIRONMENT_VARIABLE] = str(generated_path)
    env["ZA_DB_PATH"] = str(settings.db_path.resolve())
    env["ZA_RUNTIME_DIR"] = str(settings.runtime_dir.resolve())
    supervisor.start(
        "migration",
        [
            sys.executable,
            "-m",
            "alembic",
            "-c",
            str(PROJECT_ROOT / "alembic.ini"),
            "upgrade",
            "head",
        ],
        env=env,
    )
    if supervisor.stop_signal is not None:
        return 0
    result = supervisor.wait_for_migration()
    if result or supervisor.stop_signal is not None:
        return result
    supervisor.start(
        "web",
        [
            sys.executable,
            "-m",
            web_module,
            "--port",
            str(port),
            "--shutdown-seconds",
            str(worker_budget),
        ],
        env=env,
    )
    supervisor.start("worker", [sys.executable, "-m", "app.workers"], env=env)
    return supervisor.wait_for_application()


def main(
    argv: Sequence[str] | None = None, *, web_module: str = "app.standalone.web"
) -> int:
    """Validate settings and own process signals throughout initialization."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=_port, default=os.environ.get("PORT", "8000"))
    args = parser.parse_args(argv)
    supervisor = Supervisor(shutdown_seconds=SHUTDOWN_MARGIN_SECONDS)
    previous = {
        signum: signal.signal(signum, supervisor.request_stop)
        for signum in (signal.SIGTERM, signal.SIGINT)
    }
    result = 1
    try:
        result = _run(supervisor, port=args.port, web_module=web_module)
    except InitializationError as exc:
        sys.stderr.write(f"Standalone startup failed. {exc}\n")
    except Exception as exc:  # noqa: BLE001
        # Validation errors can contain secret input values. Do not dump them.
        sys.stderr.write(f"Standalone startup failed ({type(exc).__name__}).\n")
    finally:
        if not supervisor.shutdown() and result == 0:
            result = 1
        for signum, handler in previous.items():
            signal.signal(signum, handler)
    return result
