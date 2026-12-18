"""Focused tests for combined worker composition and resource ownership."""

import asyncio
from unittest.mock import AsyncMock, Mock

import pytest
from app.settings.root import Settings

from app import workers
from app.db import worker as database_worker


pytestmark = [pytest.mark.unit, pytest.mark.asyncio]


@pytest.fixture
def resources(monkeypatch: pytest.MonkeyPatch) -> tuple[Mock, Mock]:
    """Keep the real database context manager with observable fake resources."""
    engine = Mock(dispose=AsyncMock())
    factory = Mock()
    monkeypatch.setattr(database_worker, "create_engine", Mock(return_value=engine))
    monkeypatch.setattr(
        database_worker, "create_session_factory", Mock(return_value=factory)
    )
    monkeypatch.setattr(database_worker, "ensure_database_is_migrated", AsyncMock())
    return engine, factory


@pytest.mark.parametrize("browser_enabled", [False, True])
@pytest.mark.parametrize("mail_enabled", [False, True])
async def test_workers_share_resources_and_stop_cooperatively(
    monkeypatch: pytest.MonkeyPatch,
    resources: tuple[Mock, Mock],
    *,
    browser_enabled: bool,
    mail_enabled: bool,
) -> None:
    """Compose enabled loops once with one settings snapshot, factory and event."""
    engine, factory = resources
    settings = Settings(
        browser_session={"enabled": browser_enabled},
        mail={"enabled": mail_enabled},
        identity_workflow={"registration_enabled": False},
        oauth2={
            "authorization_code_enabled": False,
            "device_code_enabled": False,
            "oidc_enabled": False,
            "refresh_token_enabled": False,
        },
    )
    stop = asyncio.Event()
    started: list[str] = []
    finished: list[str] = []
    mail = object()
    build_mail = Mock(return_value=mail)
    monkeypatch.setattr(workers, "build_mail_service", build_mail)
    signals = Mock()
    monkeypatch.setattr("app.core.worker.install_stop_signal_handlers", signals)

    async def loop(name: str) -> None:
        started.append(name)
        if len(started) == 2 + browser_enabled:
            stop.set()
        await stop.wait()
        assert engine.dispose.await_count == 0
        finished.append(name)

    async def outbox(
        received_factory: object,
        received_settings: object,
        received_stop: asyncio.Event,
        *,
        mail_service: object,
    ) -> None:
        assert received_factory is factory
        assert received_settings is settings
        assert received_stop is stop
        assert mail_service is (mail if mail_enabled else None)
        await loop("outbox")

    async def oauth(
        received_factory: object,
        *,
        interval_seconds: int,
        batch_size: int,
        stop_event: asyncio.Event,
    ) -> None:
        assert received_factory is factory
        assert interval_seconds == settings.oauth2.cleanup_interval_seconds
        assert batch_size == settings.oauth2.cleanup_batch_size
        assert stop_event is stop
        await loop("oauth2")

    async def browser(
        received_factory: object, *, settings: object, stop_event: asyncio.Event
    ) -> None:
        assert received_factory is factory
        assert settings is not None
        assert stop_event is stop
        await loop("browser")

    monkeypatch.setattr(workers, "run_outbox_dispatcher", outbox)
    monkeypatch.setattr(workers, "run_oauth2_cleanup_worker", oauth)
    monkeypatch.setattr(workers, "run_browser_session_cleanup_worker", browser)
    original_tasks = asyncio.all_tasks()
    await workers.run_workers_process(settings, stop_event=stop)

    assert asyncio.all_tasks() == original_tasks
    assert sorted(started) == sorted(finished)
    assert set(started) == {"outbox", "oauth2"} | (
        {"browser"} if browser_enabled else set()
    )
    assert build_mail.call_count == int(mail_enabled)
    if mail_enabled:
        build_mail.assert_called_once_with(settings.mail, session_factory=factory)
    signals.assert_not_called()
    engine.dispose.assert_awaited_once()
    database_worker.create_engine.assert_called_once_with(
        settings.db_path, echo=settings.db_echo
    )
    database_worker.create_session_factory.assert_called_once_with(engine)


@pytest.mark.parametrize("failure", ["return", "exception", "cancel"])
async def test_unexpected_worker_exit_drains_siblings_then_fails(
    monkeypatch: pytest.MonkeyPatch, resources: tuple[Mock, Mock], failure: str
) -> None:
    """Fail on every unexpected exit while allowing siblings to finish work."""
    engine, _factory = resources
    stop = asyncio.Event()
    started = asyncio.Event()
    finished: list[str] = []

    async def failing(*_args: object, **_kwargs: object) -> None:
        await started.wait()
        if failure == "exception":
            message = "synthetic loop failure"
            raise LookupError(message)
        if failure == "cancel":
            raise asyncio.CancelledError

    async def sibling(*_args: object, **_kwargs: object) -> None:
        started.set()
        await stop.wait()
        await asyncio.sleep(0)
        assert engine.dispose.await_count == 0
        finished.append("drained")

    monkeypatch.setattr(workers, "run_outbox_dispatcher", failing)
    monkeypatch.setattr(workers, "run_oauth2_cleanup_worker", sibling)
    monkeypatch.setattr(workers, "run_browser_session_cleanup_worker", sibling)
    expected_error = LookupError if failure == "exception" else RuntimeError
    with pytest.raises(expected_error):
        await workers.run_workers_process(
            Settings(mail={"enabled": False}), stop_event=stop
        )
    assert finished == ["drained", "drained"]
    engine.dispose.assert_awaited_once()


async def test_shutdown_deadline_cancels_and_joins_overdue_workers(
    monkeypatch: pytest.MonkeyPatch, resources: tuple[Mock, Mock]
) -> None:
    """Dispose only after every overdue loop has completed cancellation cleanup."""
    engine, _factory = resources
    stop = asyncio.Event()
    stopped: list[str] = []

    async def stuck(*_args: object, **_kwargs: object) -> None:
        stop.set()
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(0)
            assert engine.dispose.await_count == 0
            stopped.append("cancelled")

    for name in (
        "run_outbox_dispatcher",
        "run_oauth2_cleanup_worker",
        "run_browser_session_cleanup_worker",
    ):
        monkeypatch.setattr(workers, name, stuck)
    await workers.run_workers_process(
        Settings(
            mail={"enabled": False},
            notification_outbox={"shutdown_timeout_seconds": 0.01},
        ),
        stop_event=stop,
    )
    assert stopped == ["cancelled"] * 3
    engine.dispose.assert_awaited_once()


@pytest.mark.parametrize("stage", ["schema", "mail"])
async def test_startup_failure_disposes_engine_before_starting_loops(
    monkeypatch: pytest.MonkeyPatch, resources: tuple[Mock, Mock], stage: str
) -> None:
    """Release the database and owned signals when initialization fails."""
    engine, _factory = resources
    install = Mock(return_value=())
    monkeypatch.setattr("app.core.worker.install_stop_signal_handlers", install)
    if stage == "schema":
        monkeypatch.setattr(
            database_worker,
            "ensure_database_is_migrated",
            AsyncMock(side_effect=LookupError),
        )
    else:
        monkeypatch.setattr(
            workers, "build_mail_service", Mock(side_effect=LookupError)
        )
    loops = AsyncMock()
    monkeypatch.setattr(workers, "run_outbox_dispatcher", loops)
    with pytest.raises(LookupError):
        await workers.run_workers_process(Settings())
    loops.assert_not_called()
    engine.dispose.assert_awaited_once()
    install.assert_called_once()


async def test_caller_cancellation_drains_and_releases_resources(
    monkeypatch: pytest.MonkeyPatch, resources: tuple[Mock, Mock]
) -> None:
    """Join children and propagate cancellation to an embedding caller."""
    engine, _factory = resources
    ready = asyncio.Event()
    stop = asyncio.Event()
    finished: list[str] = []

    async def loop(*_args: object, **_kwargs: object) -> None:
        ready.set()
        await stop.wait()
        finished.append("stopped")

    for name in (
        "run_outbox_dispatcher",
        "run_oauth2_cleanup_worker",
        "run_browser_session_cleanup_worker",
    ):
        monkeypatch.setattr(workers, name, loop)
    process = asyncio.create_task(
        workers.run_workers_process(Settings(mail={"enabled": False}), stop_event=stop)
    )
    await ready.wait()
    process.cancel()
    with pytest.raises(asyncio.CancelledError):
        await process
    assert stop.is_set()
    assert finished == ["stopped"] * 3
    engine.dispose.assert_awaited_once()


async def test_shutdown_failure_is_propagated(
    monkeypatch: pytest.MonkeyPatch, resources: tuple[Mock, Mock]
) -> None:
    """Do not hide a loop exception coinciding with a normal stop request."""
    stop = asyncio.Event()

    async def failing(*_args: object, **_kwargs: object) -> None:
        stop.set()
        raise LookupError

    monkeypatch.setattr(workers, "run_outbox_dispatcher", failing)
    with pytest.raises(LookupError):
        await workers.run_workers_process(
            Settings(mail={"enabled": False}), stop_event=stop
        )
    resources[0].dispose.assert_awaited_once()


async def test_preexisting_stop_skips_work(resources: tuple[Mock, Mock]) -> None:
    """Allow a caller to request shutdown before the loops are started."""
    stop = asyncio.Event()
    stop.set()
    await workers.run_workers_process(
        Settings(mail={"enabled": False}), stop_event=stop
    )
    resources[0].dispose.assert_awaited_once()
