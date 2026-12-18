"""Supervise direct children with one bounded, cooperative shutdown period."""

from __future__ import annotations

import os
import signal
import subprocess
import time
from contextlib import suppress
from logging import getLogger
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from types import FrameType


logger = getLogger(__name__)
POLL_SECONDS = 0.05


class Supervisor:
    """Forward stop requests, detect child exits, and reap every direct child.

    Each child owns a separate process group, so escalation also reaches any
    descendants without signalling the coordinator or unrelated host processes.
    Tini owns orphan reaping when this command runs as a container's PID 1.
    """

    def __init__(self, *, shutdown_seconds: float) -> None:
        """Set the shared shutdown deadline and initially empty child set."""
        self.shutdown_seconds = shutdown_seconds
        self.stop_signal: int | None = None
        self.children: dict[str, subprocess.Popen[bytes]] = {}

    def request_stop(self, signum: int, _frame: FrameType | None) -> None:
        """Record a signal without doing blocking work in the signal handler."""
        if self.stop_signal is None:
            self.stop_signal = signum

    def start(
        self, name: str, command: Sequence[str], *, env: Mapping[str, str]
    ) -> None:
        """Launch one named child unless shutdown has already been requested."""
        if self.stop_signal is not None:
            return
        self.children[name] = subprocess.Popen(  # noqa: S603
            command, env=env, start_new_session=True
        )
        logger.info("Started %s process pid=%s", name, self.children[name].pid)

    def wait_for_migration(self) -> int:
        """Wait for schema initialization before allowing application startup."""
        process = self.children["migration"]
        while self.stop_signal is None:
            result = process.poll()
            if result is not None:
                logger.info("Migration exited status=%s", result)
                return _failure_status(result) if result else 0
            time.sleep(POLL_SECONDS)
        return 0

    def wait_for_application(self) -> int:
        """Fail the whole runtime when either application child exits."""
        while self.stop_signal is None:
            for name, process in self.children.items():
                if name == "migration":
                    continue
                result = process.poll()
                if result is not None:
                    logger.error("%s exited unexpectedly status=%s", name, result)
                    return _failure_status(result)
            time.sleep(POLL_SECONDS)
        return 0

    def shutdown(self) -> bool:
        """Signal all child groups, wait once, then kill and reap overdue groups.

        Returns:
            Whether every child stopped successfully within the shared budget.
        """
        stop_signal = self.stop_signal or signal.SIGTERM
        for process in self.children.values():
            _signal_group(process, stop_signal)
        deadline = time.monotonic() + self.shutdown_seconds
        while any(process.poll() is None for process in self.children.values()):
            if time.monotonic() >= deadline:
                break
            time.sleep(POLL_SECONDS)
        overdue = [
            name for name, process in self.children.items() if process.poll() is None
        ]
        if overdue:
            logger.error("Shutdown deadline exceeded: %s", ", ".join(overdue))
        # Also remove descendants left behind by a child that already exited.
        for process in self.children.values():
            _signal_group(process, signal.SIGKILL)
        for process in self.children.values():
            process.wait()
        successful = all(
            process.returncode in (0, -signal.SIGTERM, -signal.SIGINT)
            for process in self.children.values()
        )
        return not overdue and successful


def _signal_group(process: subprocess.Popen[bytes], signum: int) -> None:
    """Signal a child-owned group even when its original leader has exited."""
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signum)


def _failure_status(returncode: int) -> int:
    """Map unexpected success and signal deaths to nonzero shell exit codes."""
    return max(1, returncode) if returncode >= 0 else 128 - returncode
