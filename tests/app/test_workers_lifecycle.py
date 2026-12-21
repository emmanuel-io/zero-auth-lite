"""Validate combined workers with migrated SQLite and real process signals."""

import asyncio
import os
import signal
import sys
from contextlib import suppress
from datetime import datetime, timedelta, UTC
from pathlib import Path
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from app.db.models.browser_session import BrowserSessionDB
from app.db.models.notification_outbox import NotificationOutboxDB
from app.db.models.oauth2_client import OAuth2ClientDB
from app.db.models.oauth2_device_authorization import OAuth2DeviceAuthorizationDB
from app.db.models.organization import OrganizationDB
from app.db.models.organization_membership import OrganizationMembershipDB
from app.db.models.user import UserDB, UserEmailDB
from app.db.worker import open_worker_database
from app.identity.users.enums import UserEmailStatus
from app.notifications.events import AccountVerificationRequested
from app.notifications.lease import _claim_pending
from app.notifications.publisher import NotificationOutboxPublisher
from app.settings.root import Settings
from sqlalchemy import func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession

from app import workers
from app.notifications import dispatcher


PROJECT_ROOT = Path(__file__).resolve().parents[2]
WORKER_COUNT = 3
PROCESS_SHUTDOWN_BUDGET = 3
SMTP_TIMEOUT_LOWER_BOUND = 0.3
pytestmark = [pytest.mark.integration, pytest.mark.asyncio]


@pytest.fixture
def worker_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Migrate an isolated worker database through the canonical Alembic path."""
    config_file = tmp_path / "settings.toml"
    config_file.write_text("", encoding="utf-8")
    monkeypatch.setenv("ZA_CONFIG_FILE", str(config_file))
    monkeypatch.setenv("ZA_DB_PATH", str(tmp_path / "workers.db"))
    monkeypatch.setenv("ZA_MAIL__ENABLED", "false")
    monkeypatch.setenv("ZA_NOTIFICATION_OUTBOX__POLL_INTERVAL_SECONDS", "0.01")
    monkeypatch.setenv("ZA_NOTIFICATION_OUTBOX__LEASE_SECONDS", "10")
    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(PROJECT_ROOT / "alembic"))
    command.upgrade(config, "head")
    return Settings()


async def _seed_verification(factory: async_sessionmaker[AsyncSession]) -> int:
    """Persist one real notification together with its current identity."""
    async with factory() as session:
        organization = OrganizationDB(name="Worker lifecycle tests")
        user = UserDB(hashed_password="unused")  # noqa: S106
        session.add_all([organization, user])
        await session.flush()
        email = UserEmailDB(
            user_id=user.id,
            email="worker@example.com",
            normalized_email="worker@example.com",
            status=UserEmailStatus.CURRENT,
        )
        session.add(email)
        session.add(
            OrganizationMembershipDB(user_id=user.id, organization_id=organization.id)
        )
        await session.flush()
        await NotificationOutboxPublisher(session).publish(
            AccountVerificationRequested(
                user_public_id=user.public_id, user_email_id=email.id
            )
        )
        await session.commit()
        return user.id


async def _start_process(*arguments: str) -> asyncio.subprocess.Process:
    """Launch the actual interpreter with isolated canonical test settings."""
    return await asyncio.create_subprocess_exec(
        sys.executable,
        *arguments,
        cwd=PROJECT_ROOT,
        env=os.environ.copy(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )


async def _reap(process: asyncio.subprocess.Process) -> None:
    """Ensure a failed assertion never leaves a test child alive."""
    if process.returncode is None:
        process.kill()
    await process.wait()


@pytest.mark.parametrize("mode", ["graceful", "deadline", "smtp-timeout"])
async def test_signal_during_smtp_preserves_delivery_or_recoverable_claim(  # noqa: C901, PLR0915
    worker_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
) -> None:
    """Exercise real SMTP threads, signal drain, cancellation and lease recovery."""
    received = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()

    async def smtp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Accept one SMTP message, pausing its final reply until requested."""
        try:
            writer.write(b"220 localhost test SMTP\r\n")
            await writer.drain()
            while line := await reader.readline():
                verb = line.split(maxsplit=1)[0].upper()
                if verb == b"DATA":
                    writer.write(b"354 Send message\r\n")
                    await writer.drain()
                    while (await reader.readline()) not in {b".\r\n", b""}:
                        pass
                    received.set()
                    await release.wait()
                    writer.write(b"250 Accepted\r\n")
                elif verb == b"QUIT":
                    writer.write(b"221 Bye\r\n")
                    await writer.drain()
                    break
                else:
                    writer.write(b"250 OK\r\n")
                await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()
            closed.set()

    async with open_worker_database(worker_settings) as factory:
        await _seed_verification(factory)
        server = await asyncio.start_server(smtp, "127.0.0.1", 0)
        async with server:
            monkeypatch.setenv("ZA_MAIL__ENABLED", "true")
            monkeypatch.setenv("ZA_MAIL__SMTP_HOST", "127.0.0.1")
            monkeypatch.setenv(
                "ZA_MAIL__SMTP_PORT", str(server.sockets[0].getsockname()[1])
            )
            monkeypatch.setenv(
                "ZA_MAIL__SMTP_TIMEOUT_SECONDS",
                "0.5" if mode == "smtp-timeout" else "5",
            )
            monkeypatch.setenv(
                "ZA_NOTIFICATION_OUTBOX__SHUTDOWN_TIMEOUT_SECONDS",
                "2" if mode == "graceful" else "0.05",
            )
            process = await _start_process("-m", "app.workers")
            try:
                try:
                    # Initial SQLite contention may leave a committed claim to
                    # expire. Allow the existing retry/lease policy to recover.
                    await asyncio.wait_for(received.wait(), timeout=20)
                except TimeoutError:
                    await _reap(process)
                    output, _stderr = await process.communicate()
                    pytest.fail(f"SMTP exchange did not start:\n{output.decode()}")
                started = asyncio.get_running_loop().time()
                process.send_signal(
                    signal.SIGINT if mode == "graceful" else signal.SIGTERM
                )
                if mode == "deadline":
                    assert process.stdout is not None
                    async with asyncio.timeout(5):
                        while (
                            b"did not stop before its deadline"
                            not in await process.stdout.readline()
                        ):
                            assert process.returncode is None
                    # The asyncio task is cancelled, but its SMTP thread still runs.
                    with pytest.raises(TimeoutError):
                        await asyncio.wait_for(
                            asyncio.shield(process.wait()), timeout=0.1
                        )
                if mode != "smtp-timeout":
                    release.set()
                output, _stderr = await asyncio.wait_for(
                    process.communicate(), timeout=5
                )
                elapsed = asyncio.get_running_loop().time() - started
                assert process.returncode == 0, output.decode()
                assert elapsed < PROCESS_SHUTDOWN_BUDGET
                if mode == "smtp-timeout":
                    assert elapsed >= SMTP_TIMEOUT_LOWER_BOUND
            finally:
                release.set()
                await _reap(process)
                if received.is_set():
                    await asyncio.wait_for(closed.wait(), timeout=5)

        async with factory() as session:
            row = (await session.scalars(select(NotificationOutboxDB))).one()
            if mode == "graceful":
                assert row.processing_result == "delivered"
                assert row.claimed_at is None
            else:
                assert row.processed_at is None
                assert row.claimed_at is not None
                row_id = row.id
        if mode != "graceful":
            async with factory() as session:
                recovered = await _claim_pending(
                    session,
                    worker_id=uuid4().hex,
                    now=datetime.now(UTC)
                    + timedelta(
                        seconds=worker_settings.notification_outbox.lease_seconds + 1
                    ),
                    settings=worker_settings.notification_outbox,
                )
            assert [event_db_id for event_db_id, _ in recovered] == [row_id]


@pytest.mark.parametrize("failure", ["return", "exception"])
async def test_unexpected_loop_exit_is_a_nonzero_process_exit(
    worker_settings: Settings, failure: str
) -> None:
    """Validate interpreter exit status for injected loop termination."""
    assert worker_settings.db_path.exists()
    code = (
        "from app import workers\n"
        "async def failed(*args, **kwargs):\n"
        + (
            "    raise LookupError('synthetic worker failure')\n"
            if failure == "exception"
            else "    return\n"
        )
        + "workers.run_oauth2_cleanup_worker = failed\nworkers.main([])\n"
    )
    process = await _start_process("-c", code)
    try:
        output, _stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        assert process.returncode != 0
        assert (
            b"LookupError" if failure == "exception" else b"Worker stopped unexpectedly"
        ) in output
    finally:
        await _reap(process)


async def test_unmigrated_database_fails_process_startup(
    worker_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reject an uninitialized database without silently migrating it."""
    monkeypatch.setenv("ZA_DB_PATH", str(worker_settings.db_path.with_name("empty.db")))
    process = await _start_process("-m", "app.workers")
    try:
        output, _stderr = await asyncio.wait_for(process.communicate(), timeout=10)
        assert process.returncode != 0
        assert b"Database schema is not initialized with Alembic" in output
    finally:
        await _reap(process)


async def test_real_loops_retry_and_drain_multiple_cleanup_batches(
    worker_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Keep transient polling failures recoverable alongside concurrent cleanup."""
    stop = asyncio.Event()
    old = datetime.now(UTC) - timedelta(days=30)
    settings = Settings(
        mail={"enabled": False},
        notification_outbox={"poll_interval_seconds": 0.01, "cleanup_batch_size": 2},
        browser_session={"cleanup_batch_size": 2},
        oauth2={"cleanup_batch_size": 2},
    )
    assert settings.db_path == worker_settings.db_path
    async with open_worker_database(settings) as factory:
        user_id = await _seed_verification(factory)
        async with factory() as session:
            client_id = uuid4()
            session.add(
                OAuth2ClientDB(
                    client_id=client_id,
                    name="Worker tests",
                    grant_types=["device_code"],
                    scopes=[],
                    is_confidential=False,
                )
            )
            await session.flush()
            for index in range(5):
                session.add(
                    BrowserSessionDB(
                        id=f"{index:064x}",
                        csrf="unused",
                        user_id=user_id,
                        expires_at=old,
                        absolute_expires_at=old,
                        last_seen_at=old,
                    )
                )
                session.add(
                    OAuth2DeviceAuthorizationDB(
                        client_id=client_id,
                        device_code_hash=f"{index:064x}",
                        user_code_hash=f"{index:064x}",
                        expires_at=old,
                    )
                )
                session.add(
                    NotificationOutboxDB(
                        event_id=uuid4().hex,
                        event_type="auth.account_verification_requested",
                        payload={},
                        occurred_at=old,
                        available_at=old,
                        processed_at=old,
                        processing_result="delivered",
                    )
                )
            await session.commit()
        original_dispatch = dispatcher.dispatch_pending_once
        polls = 0

        async def transient(*args: object, **kwargs: object) -> int:
            """Fail one cycle before returning to the real dispatcher."""
            nonlocal polls
            polls += 1
            if polls == 1:
                message = "test transient database error"
                raise OperationalError(message, {}, None)
            return await original_dispatch(*args, **kwargs)

        monkeypatch.setattr(dispatcher, "dispatch_pending_once", transient)
        process = asyncio.create_task(
            workers.run_workers_process(settings, stop_event=stop)
        )
        try:
            async with asyncio.timeout(10):
                while True:
                    async with factory() as session:
                        counts = [
                            await session.scalar(
                                select(func.count()).select_from(model)
                            )
                            for model in (BrowserSessionDB, OAuth2DeviceAuthorizationDB)
                        ]
                        pending = await session.scalar(
                            select(func.count())
                            .select_from(NotificationOutboxDB)
                            .where(NotificationOutboxDB.processed_at.is_(None))
                        )
                        retained = await session.scalar(
                            select(func.count())
                            .select_from(NotificationOutboxDB)
                            .where(NotificationOutboxDB.processed_at <= old)
                        )
                    if counts == [0, 0] and pending == 0 and retained == 0:
                        break
                    assert not process.done()
                    await asyncio.sleep(0.01)
        finally:
            stop.set()
            await process
        assert polls > 1


async def test_concurrent_operations_open_independent_sessions(
    worker_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Share the actual engine/factory while overlapping three SQL transactions."""
    sessions: list[AsyncSession] = []
    ready = asyncio.Event()
    stop = asyncio.Event()

    async def operation(
        factory: async_sessionmaker[AsyncSession], *_args: object, **_kwargs: object
    ) -> None:
        async with factory() as session:
            sessions.append(session)
            await session.execute(select(1))
            if len(sessions) == WORKER_COUNT:
                ready.set()
            await ready.wait()
            assert len({id(item) for item in sessions}) == WORKER_COUNT
            assert session.in_transaction()
            assert session.bind is sessions[0].bind
            stop.set()

    for name in (
        "run_outbox_dispatcher",
        "run_oauth2_cleanup_worker",
        "run_browser_session_cleanup_worker",
    ):
        monkeypatch.setattr(workers, name, operation)
    await asyncio.wait_for(
        workers.run_workers_process(worker_settings, stop_event=stop), timeout=10
    )
    assert all(not item.in_transaction() for item in sessions)


@pytest.mark.parametrize("module", ["app.workers", "app.notifications.worker"])
async def test_capture_delivery_and_retention_in_real_worker_process(
    worker_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
    module: str,
) -> None:
    """Capture with either entry point, then read persisted mail after process exit."""
    from app.db.models.captured_email import CapturedEmailDB  # noqa: PLC0415
    from app.mail.capture.mailbox import CaptureMailbox  # noqa: PLC0415

    monkeypatch.setenv("ZA_MAIL__ENABLED", "true")
    monkeypatch.setenv("ZA_MAIL__PROVIDER", "capture")
    monkeypatch.setenv("ZA_MAIL__SMTP_HOST", "")
    async with open_worker_database(worker_settings) as factory:
        await _seed_verification(factory)
        async with factory() as session:
            session.add(
                CapturedEmailDB(
                    sender={"email": "old@example.com", "name": None},
                    recipients=[{"email": "reader@example.com", "name": None}],
                    subject="expired",
                    text_body="old",
                    created_at=datetime.now(UTC) - timedelta(hours=2),
                    expires_at=datetime.now(UTC) - timedelta(hours=1),
                )
            )
            await session.commit()
        process = await _start_process("-m", module)
        try:
            async with asyncio.timeout(25):
                while True:
                    async with factory() as session:
                        result = await session.scalar(
                            select(NotificationOutboxDB.processing_result)
                        )
                        count = await session.scalar(
                            select(func.count()).select_from(CapturedEmailDB)
                        )
                    if result == "delivered" and count == 1:
                        break
                    if process.returncode is not None:
                        output, _ = await process.communicate()
                        pytest.fail(output.decode())
                    await asyncio.sleep(0.02)
            process.send_signal(signal.SIGTERM)
            output, _ = await asyncio.wait_for(process.communicate(), timeout=5)
            assert process.returncode == 0, output.decode()
        finally:
            await _reap(process)
    # Reopen the database after the worker and the parent's original engine close.
    async with (
        open_worker_database(worker_settings) as factory,
        factory() as session,
    ):
        mailbox = CaptureMailbox(session)
        summaries = await mailbox.list_messages()
        assert len(summaries) == 1
        message = await mailbox.get_message(summaries[0].id)
        assert message is not None
        assert message.subject != "expired"
        assert message.recipients[0].email == "worker@example.com"
        assert "token=" in (message.text_body or "")
