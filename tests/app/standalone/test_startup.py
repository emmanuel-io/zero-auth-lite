"""Run the real standalone entry point against isolated configuration/storage."""

import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest


pytestmark = pytest.mark.integration
PROJECT_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGINT])
@pytest.mark.timeout(120)
def test_migrate_start_serve_and_stop(
    runtime_env: dict[str, str], tmp_path: Path, signum: signal.Signals
) -> None:
    """An empty database becomes ready; PORT and real signal shutdown work."""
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
                        if response.status_code == 200:  # noqa: PLR2004
                            break
                    except httpx.TransportError:
                        pass
                    assert time.monotonic() < deadline
                    time.sleep(0.05)
            assert Path(runtime_env["ZA_DB_PATH"]).is_file()
            process.send_signal(signum)
            assert process.wait(timeout=10) == 0
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=10)


@pytest.mark.parametrize("failure", ["configuration", "directory", "migration", "port"])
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
    if failure in {"configuration", "directory", "port"}:
        assert not Path(runtime_env["ZA_DB_PATH"]).exists()
