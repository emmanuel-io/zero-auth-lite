"""Run the three dedicated worker loops together, outside the web lifespan."""

from __future__ import annotations

import argparse
import asyncio
from logging import getLogger
from typing import TYPE_CHECKING

from app.browser_sessions.maintenance import run_browser_session_cleanup_worker
from app.core.logs.config import configure_logging
from app.core.worker import worker_stop_event
from app.db.worker import open_worker_database
from app.mail.service import build_mail_service
from app.notifications.dispatcher import run_outbox_dispatcher
from app.oauth2.maintenance import run_oauth2_cleanup_worker
from app.settings.root import load_settings


if TYPE_CHECKING:
    from collections.abc import Sequence

    from app.settings.root import Settings


logger = getLogger(__name__)


async def _stop_workers(
    tasks: list[asyncio.Task[None]], *, timeout_seconds: float
) -> None:
    """Allow one cooperative drain period, then cancel and await overdue loops."""
    _done, pending = await asyncio.wait(tasks, timeout=timeout_seconds)
    for task in pending:
        logger.warning("Worker did not stop before its deadline: %s", task.get_name())
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def run_workers_process(
    settings: Settings, *, stop_event: asyncio.Event | None = None
) -> None:
    """Share process resources while keeping each operation's session independent.

    A loop failure or unexpected return stops the process. Siblings get the same
    bounded cooperative drain as a signal-triggered shutdown, allowing in-flight
    delivery to finish before cancellation. Cycle-level retries stay in the loops.
    """
    with worker_stop_event(stop_event) as worker_stop:
        async with open_worker_database(settings) as session_factory:
            mail_service = (
                await asyncio.to_thread(
                    build_mail_service, settings.mail, session_factory=session_factory
                )
                if settings.mail.enabled
                else None
            )
            tasks = [
                asyncio.create_task(
                    run_outbox_dispatcher(
                        session_factory,
                        settings,
                        worker_stop,
                        mail_service=mail_service,
                    ),
                    name="auth-event-outbox-dispatcher",
                ),
                asyncio.create_task(
                    run_oauth2_cleanup_worker(
                        session_factory,
                        interval_seconds=settings.oauth2.cleanup_interval_seconds,
                        batch_size=settings.oauth2.cleanup_batch_size,
                        stop_event=worker_stop,
                    ),
                    name="oauth2-cleanup",
                ),
            ]
            if settings.browser_session.enabled:
                tasks.append(
                    asyncio.create_task(
                        run_browser_session_cleanup_worker(
                            session_factory,
                            settings=settings.browser_session,
                            stop_event=worker_stop,
                        ),
                        name="browser-session-cleanup",
                    )
                )
            stop_wait_task = asyncio.create_task(worker_stop.wait())
            try:
                done, _pending = await asyncio.wait(
                    [*tasks, stop_wait_task], return_when=asyncio.FIRST_COMPLETED
                )
                if not worker_stop.is_set():
                    for task in tasks:
                        if task in done:
                            if not task.cancelled():
                                task.result()
                            message = f"Worker stopped unexpectedly: {task.get_name()}"
                            raise RuntimeError(message)
            finally:
                worker_stop.set()
                stop_wait_task.cancel()
                await asyncio.gather(stop_wait_task, return_exceptions=True)
                await _stop_workers(
                    tasks,
                    timeout_seconds=settings.notification_outbox.shutdown_timeout_seconds,
                )
            # Also surface failures that happened during a requested shutdown.
            for task in tasks:
                if not task.cancelled():
                    task.result()


def main(argv: Sequence[str] | None = None) -> None:
    """Load settings once and run the combined worker command."""
    parser = argparse.ArgumentParser(
        description="Run Zero Auth Lite background workers."
    )
    parser.parse_args(argv)
    settings = load_settings()
    configure_logging(settings.app.log_level)
    asyncio.run(run_workers_process(settings))


if __name__ == "__main__":
    main()
