"""Exercise real process exits, signal forwarding, deadlines, and reaping."""

import os
import signal
import sys
import time
from pathlib import Path

import pytest
from app.standalone.supervision import Supervisor


pytestmark = pytest.mark.integration


def _wait_for_file(path: Path) -> None:
    """Wait for a child to install its handlers before sending signals."""
    deadline = time.monotonic() + 5
    while not path.exists():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@pytest.mark.parametrize("name", ["web", "worker"])
@pytest.mark.parametrize("exit_status", [0, 7, -signal.SIGKILL])
def test_unexpected_child_exit_stops_and_reaps_survivor(
    tmp_path: Path, name: str, exit_status: int
) -> None:
    """Neither a successful return nor a failed child leaves its sibling alive."""
    supervisor = Supervisor(shutdown_seconds=1)
    survivor = "worker" if name == "web" else "web"
    ready = tmp_path / "ready"
    code = (
        "import signal,time,pathlib\n"
        "signal.signal(signal.SIGTERM, lambda *_: exit(0))\n"
        f"pathlib.Path({str(ready)!r}).touch()\n"
        "while True: time.sleep(0.01)\n"
    )
    try:
        supervisor.start(survivor, [sys.executable, "-c", code], env=os.environ)
        _wait_for_file(ready)
        exit_code = (
            "import os,signal; os.kill(os.getpid(),signal.SIGKILL)"
            if exit_status < 0
            else f"raise SystemExit({exit_status})"
        )
        supervisor.start(name, [sys.executable, "-c", exit_code], env=os.environ)
        expected = 128 - exit_status if exit_status < 0 else max(1, exit_status)
        assert supervisor.wait_for_application() == expected
    finally:
        supervisor.shutdown()
    assert supervisor.children[survivor].returncode == 0
    assert all(
        process.returncode is not None for process in supervisor.children.values()
    )


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_requested_stop_forwards_signal_and_reaps_children(
    tmp_path: Path, signum: signal.Signals
) -> None:
    """Both application processes receive the original cooperative stop signal."""
    supervisor = Supervisor(shutdown_seconds=1)
    try:
        for name in ("web", "worker"):
            ready = tmp_path / f"{name}-ready"
            stopped = tmp_path / f"{name}-stopped"
            code = (
                "import signal,time,pathlib\n"
                "def stop(signum, frame):\n"
                f"    pathlib.Path({str(stopped)!r}).write_text(str(signum))\n"
                "    raise SystemExit(0)\n"
                f"signal.signal({int(signum)},stop)\n"
                f"pathlib.Path({str(ready)!r}).touch()\n"
                "while True: time.sleep(0.01)\n"
            )
            supervisor.start(name, [sys.executable, "-c", code], env=os.environ)
            _wait_for_file(ready)
        supervisor.request_stop(signum, None)
        assert supervisor.wait_for_application() == 0
        assert supervisor.shutdown()
        for name in ("web", "worker"):
            assert (tmp_path / f"{name}-stopped").read_text() == str(int(signum))
    finally:
        supervisor.shutdown()


def test_shutdown_deadline_kills_uncooperative_process(tmp_path: Path) -> None:
    """A stuck child cannot hold the coordinator open indefinitely."""
    supervisor = Supervisor(shutdown_seconds=0.1)
    ready = tmp_path / "ready"
    code = (
        "import signal,time,pathlib\n"
        "signal.signal(signal.SIGTERM,signal.SIG_IGN)\n"
        f"pathlib.Path({str(ready)!r}).touch()\n"
        "while True: time.sleep(0.01)\n"
    )
    try:
        supervisor.start("worker", [sys.executable, "-c", code], env=os.environ)
        _wait_for_file(ready)
        started = time.monotonic()
        assert not supervisor.shutdown()
        assert time.monotonic() - started < 2  # noqa: PLR2004
        assert supervisor.children["worker"].returncode == -signal.SIGKILL
    finally:
        supervisor.shutdown()


def test_stop_during_migration_prevents_application_launch() -> None:
    """Startup interruption terminates and reaps the in-progress migration."""
    supervisor = Supervisor(shutdown_seconds=1)
    try:
        supervisor.start(
            "migration",
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env=os.environ,
        )
        supervisor.request_stop(signal.SIGTERM, None)
        assert supervisor.wait_for_migration() == 0
        supervisor.start("web", [sys.executable, "-c", "pass"], env=os.environ)
        assert "web" not in supervisor.children
        assert supervisor.shutdown()
    finally:
        supervisor.shutdown()


def test_spawn_failure_still_reaps_started_child() -> None:
    """Failure to launch the second process does not leak the first."""
    supervisor = Supervisor(shutdown_seconds=1)
    try:
        supervisor.start(
            "web",
            [sys.executable, "-c", "import time; time.sleep(60)"],
            env=os.environ,
        )
        with pytest.raises(FileNotFoundError):
            supervisor.start("worker", ["/nonexistent/worker"], env=os.environ)
    finally:
        supervisor.shutdown()
    assert supervisor.children["web"].returncode is not None
