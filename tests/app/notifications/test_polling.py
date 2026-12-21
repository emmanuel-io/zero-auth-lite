"""Outbox polling retries failures and shuts down without wall-clock waits."""

import asyncio
from collections.abc import Coroutine
from typing import Any
from unittest.mock import AsyncMock

import pytest
from app.settings.root import Settings

from app.notifications import dispatcher


pytestmark = pytest.mark.unit


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [False, True])
async def test_outbox_polling_recovers_and_cleans_up_before_shutdown(
    monkeypatch: pytest.MonkeyPatch, *, failure: bool
) -> None:
    """A failed poll is retried; successful polls perform bounded maintenance."""
    stop = asyncio.Event()
    dispatch = AsyncMock(
        side_effect=[RuntimeError("poll failed"), 0] if failure else [0, 0]
    )
    cleanup = AsyncMock(return_value=0)
    tokens = AsyncMock(return_value=0)
    captures = AsyncMock(return_value=0)
    waits = []

    async def wait_for_stop(
        waiter: Coroutine[Any, Any, object], **kwargs: float
    ) -> None:
        waiter.close()
        waits.append(kwargs["timeout"])
        if len(waits) == 1:
            raise TimeoutError
        stop.set()

    monkeypatch.setattr(dispatcher, "dispatch_pending_once", dispatch)
    monkeypatch.setattr(dispatcher, "drain_processed_events", cleanup)
    monkeypatch.setattr(dispatcher, "drain_workflow_token_cleanup", tokens)
    monkeypatch.setattr(dispatcher, "drain_capture_cleanup", captures)
    monkeypatch.setattr(asyncio, "wait_for", wait_for_stop)
    await dispatcher.run_outbox_dispatcher(
        AsyncMock(), Settings(), stop, mail_service=None
    )
    assert dispatch.await_count == len(waits)
    cleanup.assert_awaited_once()
    tokens.assert_awaited_once()
    captures.assert_awaited_once_with(
        captures.call_args.args[0], batch_size=100, stop_event=stop
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("maintenance_fails", [False, True])
@pytest.mark.parametrize(("elapsed", "expected_delay"), [(0.5, 0.125), (2.0, 0.25)])
async def test_full_batch_waits_before_polling_again(
    monkeypatch: pytest.MonkeyPatch,
    *,
    maintenance_fails: bool,
    elapsed: float,
    expected_delay: float,
) -> None:
    """Schedule the next poll and retain the regular wait on cycle errors."""
    settings = Settings()
    stop = asyncio.Event()
    waits = []

    async def dispatch_batch(*_args: object, **_kwargs: object) -> int:
        if dispatch.await_count == 1:
            return settings.notification_outbox.batch_size
        return 0

    async def wait_for_stop(
        waiter: Coroutine[Any, Any, object], **kwargs: float
    ) -> None:
        waiter.close()
        waits.append(kwargs["timeout"])
        if maintenance_fails or dispatch.await_count != 1:
            stop.set()

    clock = iter((0.0, elapsed, elapsed))
    monkeypatch.setattr(dispatcher, "monotonic", lambda: next(clock))
    dispatch = AsyncMock(side_effect=dispatch_batch)
    maintenance = AsyncMock(
        side_effect=RuntimeError("cleanup failed") if maintenance_fails else None
    )
    monkeypatch.setattr(dispatcher, "dispatch_pending_once", dispatch)
    monkeypatch.setattr(dispatcher, "drain_processed_events", maintenance)
    monkeypatch.setattr(dispatcher, "drain_workflow_token_cleanup", AsyncMock())
    monkeypatch.setattr(dispatcher, "drain_capture_cleanup", AsyncMock())
    monkeypatch.setattr(asyncio, "wait_for", wait_for_stop)

    await dispatcher.run_outbox_dispatcher(
        AsyncMock(), settings, stop, mail_service=None
    )

    assert dispatch.await_count == (1 if maintenance_fails else 2)
    poll_interval = settings.notification_outbox.poll_interval_seconds
    assert waits == (
        [poll_interval] if maintenance_fails else [expected_delay, poll_interval]
    )
    maintenance.assert_awaited_once()


@pytest.mark.asyncio
async def test_outbox_polling_does_not_dispatch_after_shutdown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stop request present before startup prevents polling entirely."""
    stop = asyncio.Event()
    stop.set()
    dispatch = AsyncMock()
    monkeypatch.setattr(dispatcher, "dispatch_pending_once", dispatch)
    await dispatcher.run_outbox_dispatcher(
        AsyncMock(), Settings(), stop, mail_service=None
    )
    dispatch.assert_not_awaited()
