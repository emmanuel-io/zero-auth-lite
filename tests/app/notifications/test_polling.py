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
async def test_two_full_batches_yield_then_wait(
    monkeypatch: pytest.MonkeyPatch, *, maintenance_fails: bool
) -> None:
    """Yield between full batches and pause before a third batch."""
    settings = Settings()
    stop = asyncio.Event()
    sibling = asyncio.Event()
    waits = []

    async def dispatch_batch(*_args: object, **_kwargs: object) -> int:
        if dispatch.await_count == 1:
            asyncio.get_running_loop().call_soon(sibling.set)
            return settings.notification_outbox.batch_size
        assert sibling.is_set()
        return settings.notification_outbox.batch_size

    async def wait_for_stop(
        waiter: Coroutine[Any, Any, object], **kwargs: float
    ) -> None:
        waiter.close()
        waits.append(kwargs["timeout"])
        stop.set()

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
    assert waits == [settings.notification_outbox.poll_interval_seconds]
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
