"""Run the real standalone entry point against isolated configuration/storage."""

import signal
import socket
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from app.db.migrations import _expected_migration_heads


pytestmark = pytest.mark.integration
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _prepare_previous_schema(runtime_env: dict[str, str]) -> None:
    """Leave the resource migration pending on an existing database."""
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "20261201_0002"],
        cwd=PROJECT_ROOT,
        env=runtime_env,
        check=True,
        timeout=30,
    )


@pytest.mark.parametrize(
    ("signum", "pending_upgrade"),
    [(signal.SIGTERM, False), (signal.SIGINT, False), (signal.SIGTERM, True)],
)
@pytest.mark.timeout(120)
def test_migrate_start_serve_and_stop(
    runtime_env: dict[str, str],
    tmp_path: Path,
    signum: signal.Signals,
    *,
    pending_upgrade: bool,
) -> None:
    """Require the current schema before the first HTTP response."""
    runtime_env["ZA_APP__LOG_LEVEL"] = "INFO"
    if pending_upgrade:
        _prepare_previous_schema(runtime_env)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    runtime_env["PORT"] = str(port)
    with (tmp_path / "process.log").open("w+b") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "app.standalone"],
            cwd=PROJECT_ROOT,
            env=runtime_env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=1, trust_env=False
            ) as client:
                deadline = time.monotonic() + 60
                while True:
                    assert process.poll() is None
                    try:
                        response = client.get("/health/ready")
                        break
                    except httpx.TransportError:
                        pass
                    assert time.monotonic() < deadline
                    time.sleep(0.05)
            assert response.status_code == 200  # noqa: PLR2004
            assert response.json() == {"status": "ok"}
            with closing(sqlite3.connect(runtime_env["ZA_DB_PATH"])) as db:
                revisions = db.execute("SELECT version_num FROM alembic_version")
                assert {row[0] for row in revisions} == _expected_migration_heads()
            process.send_signal(signum)
            assert process.wait(timeout=10) == 0
            # The middleware writes the summary after sending the response.
            output.seek(0)
            log = output.read()
            completed = log.index(b"Migration exited status=0")
            if pending_upgrade:
                assert (
                    log.index(b"Running upgrade 20261201_0002 -> 20261228_0003")
                    < completed
                )
            assert completed < log.index(b"Started web process")
            assert completed < log.index(b"Started worker process")
            assert completed < log.index(b"GET /health/ready -> 200")
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


@pytest.mark.parametrize(
    "failure", ["configuration", "directory", "migration", "pending-upgrade", "port"]
)
def test_invalid_startup_never_launches_application(
    runtime_env: dict[str, str], failure: str
) -> None:
    """Reject unsafe configuration and unusable storage before serving requests."""
    runtime_env["ZA_APP__LOG_LEVEL"] = "INFO"
    if failure == "configuration":
        runtime_env["ZA_APP__ENVIRONMENT"] = "deployment"
    elif failure == "directory":
        Path(runtime_env["ZA_RUNTIME_DIR"]).write_text("not a directory")
    elif failure == "migration":
        path = Path(runtime_env["ZA_DB_PATH"])
        path.parent.mkdir()
        path.write_text("not a SQLite database")
    elif failure == "pending-upgrade":
        _prepare_previous_schema(runtime_env)
        with closing(sqlite3.connect(runtime_env["ZA_DB_PATH"])) as db:
            db.execute("CREATE TABLE oauth2_resource (id INTEGER PRIMARY KEY)")
    else:
        runtime_env["PORT"] = "65536"
    result = subprocess.run(
        [sys.executable, "-m", "app.standalone"],
        cwd=PROJECT_ROOT,
        env=runtime_env,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert result.returncode != 0
    assert b"Started web" not in result.stdout
    assert b"Started worker" not in result.stdout
    if failure == "pending-upgrade":
        assert b"Migration exited status=1" in result.stdout
        assert b"table oauth2_resource already exists" in result.stderr
        with closing(sqlite3.connect(runtime_env["ZA_DB_PATH"])) as db:
            assert db.execute("SELECT version_num FROM alembic_version").fetchall() == [
                ("20261201_0002",)
            ]
    if failure in {"configuration", "directory", "port"}:
        assert not Path(runtime_env["ZA_DB_PATH"]).exists()
