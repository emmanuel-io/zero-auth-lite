"""SQLite capture delivery, lifecycle, and transaction behavior."""

import asyncio
from datetime import datetime, timedelta, UTC
from unittest.mock import patch

import pytest
from app.db.models.captured_email import CapturedEmailDB
from app.mail.capture.mailbox import CaptureMailbox
from app.mail.capture.maintenance import drain_capture_cleanup
from app.mail.capture.provider import CaptureMailProvider
from app.mail.errors import CapturedMessageTooLargeError
from app.mail.message import resolve_message
from app.mail.schemas import EmailAddress, EmailMessage
from app.mail.service import build_mail_provider, DisabledMailProvider
from app.mail.settings import MailSettings
from app.mail.smtp import SMTPMailProvider
from sqlalchemy import event, func, insert, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, AsyncSession


pytestmark = [pytest.mark.integration, pytest.mark.asyncio]


def _message(subject: str = "Welcome") -> EmailMessage:
    """Return a rendered message containing Unicode and both body alternatives."""
    return EmailMessage(
        subject=subject,
        to=[EmailAddress(email="reader@example.com", name="Reader")],
        text_body="Hello é世界",
        html_body="<p>Hello é世界</p>",
    )


async def test_provider_selection_reuses_explicit_database(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Keep old SMTP construction and reject a capture without its database."""
    assert isinstance(build_mail_provider(MailSettings()), SMTPMailProvider)
    assert isinstance(
        build_mail_provider(MailSettings(enabled=False, provider="capture")),
        DisabledMailProvider,
    )
    await build_mail_provider(MailSettings(enabled=False)).send(_message())
    with pytest.raises(ValueError, match="session factory"):
        build_mail_provider(MailSettings(provider="capture"))
    provider = build_mail_provider(
        MailSettings(provider="capture"),
        session_factory=isolated_session_factory,
    )
    assert isinstance(provider, CaptureMailProvider)
    assert provider.session_factory is isolated_session_factory


async def test_capture_persists_effective_addresses_and_bodies(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Read a committed complete message through an independent session."""
    settings = MailSettings(provider="capture", reply_to_email="reply@example.com")
    provider = CaptureMailProvider(settings, isolated_session_factory)
    await provider.send(_message())
    async with isolated_session_factory() as session:
        mailbox = CaptureMailbox(session)
        summaries = await mailbox.list_messages()
        assert len(summaries) == 1
        summary = summaries[0]
        message = await mailbox.get_message(summary.id)
        assert message is not None
        assert message.sender == EmailAddress(
            email=settings.default_from_email, name=settings.default_from_name
        )
        assert message.recipients == _message().to
        assert message.reply_to == EmailAddress(email="reply@example.com")
        assert message.text_body == _message().text_body
        assert message.html_body == _message().html_body
        assert message.created_at.tzinfo == UTC
        assert message.expires_at - message.created_at == timedelta(hours=1)
        assert not hasattr(summary, "html_body")
        assert await mailbox.get_message(-1) is None
    explicit = _message().model_copy(
        update={
            "from_email": EmailAddress(email="sender@example.com"),
            "reply_to": EmailAddress(email="explicit@example.com"),
        }
    )
    await provider.send(explicit)
    async with isolated_session_factory() as session:
        newest = (await CaptureMailbox(session).list_messages())[0]
        assert newest.sender == explicit.from_email
        assert newest.reply_to == explicit.reply_to


async def test_capture_count_eviction_and_cursor_listing(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Keep newest deliveries, paginate deterministically, and bound reads."""
    settings = MailSettings(provider="capture", capture={"max_messages": 3})
    provider = CaptureMailProvider(settings, isolated_session_factory)
    for number in range(5):
        await provider.send(_message(str(number)))
    async with isolated_session_factory() as session:
        mailbox = CaptureMailbox(session)
        first = await mailbox.list_messages(limit=2)
        second = await mailbox.list_messages(limit=2, before_id=first[-1].id)
        assert [row.subject for row in first + second] == ["4", "3", "2"]
        assert (
            await session.scalar(select(func.count()).select_from(CapturedEmailDB)) == 3  # noqa: PLR2004
        )
        for limit in (0, 101):
            with pytest.raises(ValueError, match="limit"):
                await mailbox.list_messages(limit=limit)
    # Reducing the configured bound is enforced on the next delivery too.
    await CaptureMailProvider(
        MailSettings(provider="capture", capture={"max_messages": 1}),
        isolated_session_factory,
    ).send(_message("last"))
    async with isolated_session_factory() as session:
        assert [
            row.subject for row in await CaptureMailbox(session).list_messages()
        ] == ["last"]


async def test_capture_utf8_bound_includes_envelope_and_is_inclusive(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Reject by encoded bytes before opening a write transaction."""
    message = _message()
    size = len(resolve_message(message, MailSettings()).model_dump_json().encode())
    provider = CaptureMailProvider(
        MailSettings(provider="capture", capture={"max_message_bytes": size}),
        isolated_session_factory,
    )
    await provider.send(message)
    too_small = CaptureMailProvider(
        MailSettings(provider="capture", capture={"max_message_bytes": size - 1}),
        isolated_session_factory,
    )
    with pytest.raises(CapturedMessageTooLargeError):
        await too_small.send(message)
    async with isolated_session_factory() as session:
        assert len(await CaptureMailbox(session).list_messages()) == 1


async def test_failed_capture_commit_rolls_back_eviction_and_insert(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Never acknowledge an uncommitted capture or evict prior mail on failure."""
    provider = CaptureMailProvider(
        MailSettings(provider="capture", capture={"max_messages": 1}),
        isolated_session_factory,
    )
    await provider.send(_message("original"))
    with (
        patch.object(AsyncSession, "commit", side_effect=RuntimeError("commit failed")),
        pytest.raises(RuntimeError, match="commit failed"),
    ):
        await provider.send(_message("rolled back"))
    async with isolated_session_factory() as session:
        assert [
            row.subject for row in await CaptureMailbox(session).list_messages()
        ] == ["original"]
    await provider.send(_message("retry"))
    async with isolated_session_factory() as session:
        assert [
            row.subject for row in await CaptureMailbox(session).list_messages()
        ] == ["retry"]


async def test_expired_mail_is_hidden_and_cleanup_drains_batches(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Hide expiration at its boundary and physically delete it incrementally."""
    factory = isolated_session_factory
    provider = CaptureMailProvider(MailSettings(provider="capture"), factory)
    for _ in range(5):
        await provider.send(_message())
    now = datetime.now(UTC)
    async with factory() as session:
        rows = await CaptureMailbox(session).list_messages()
        ids = [row.id for row in rows]
        await session.execute(
            update(CapturedEmailDB)
            .where(CapturedEmailDB.id.in_(ids[:4]))
            .values(
                created_at=now - timedelta(hours=2),
                expires_at=now,
            )
        )
        await session.commit()
    async with factory() as session:
        mailbox = CaptureMailbox(session)
        assert len(await mailbox.list_messages(now=now)) == 1
        assert await mailbox.get_message(ids[0], now=now) is None
    stopped = asyncio.Event()
    stopped.set()
    assert await drain_capture_cleanup(factory, batch_size=2, stop_event=stopped) == 0
    assert (
        await drain_capture_cleanup(factory, batch_size=2, stop_event=asyncio.Event())
        == 4  # noqa: PLR2004
    )
    async with factory() as session:
        assert (
            await session.scalar(select(func.count()).select_from(CapturedEmailDB)) == 1
        )
    with pytest.raises(ValueError, match="positive"):
        await drain_capture_cleanup(factory, batch_size=0, stop_event=stopped)


async def test_cleanup_honors_stop_between_commits_and_overlaps_delivery(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Yield after each batch, leaving remaining work safe for a later poll."""
    factory = isolated_session_factory
    provider = CaptureMailProvider(MailSettings(provider="capture"), factory)
    for _ in range(5):
        await provider.send(_message())
    async with factory() as session:
        await session.execute(
            update(CapturedEmailDB).values(
                created_at=datetime.now(UTC) - timedelta(hours=2),
                expires_at=datetime.now(UTC) - timedelta(hours=1),
            )
        )
        await session.commit()
    stop = asyncio.Event()

    def stop_after_commit(_session: object) -> None:
        stop.set()

    event.listen(AsyncSession.sync_session_class, "after_commit", stop_after_commit)
    try:
        assert await drain_capture_cleanup(factory, batch_size=2, stop_event=stop) == 2  # noqa: PLR2004
    finally:
        event.remove(AsyncSession.sync_session_class, "after_commit", stop_after_commit)
    deleted, _ = await asyncio.gather(
        drain_capture_cleanup(factory, batch_size=2, stop_event=asyncio.Event()),
        provider.send(_message("survivor")),
    )
    assert deleted == 3  # noqa: PLR2004
    async with factory() as session:
        assert [
            row.subject for row in await CaptureMailbox(session).list_messages()
        ] == ["survivor"]


async def test_large_count_reduction_commits_bounded_eviction_batches(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Reduce a populated mailbox in short transactions before accepting new mail."""
    factory = isolated_session_factory
    now = datetime.now(UTC)
    async with factory() as session:
        await session.execute(
            insert(CapturedEmailDB),
            [
                {
                    "sender": {"email": "sender@example.com", "name": None},
                    "recipients": [{"email": "reader@example.com", "name": None}],
                    "subject": str(number),
                    "text_body": "old",
                    "created_at": now,
                    "expires_at": now + timedelta(hours=1),
                }
                for number in range(205)
            ],
        )
        await session.commit()
    commits = []

    def record_commit(_session: object) -> None:
        commits.append(True)

    event.listen(AsyncSession.sync_session_class, "after_commit", record_commit)
    try:
        await CaptureMailProvider(
            MailSettings(provider="capture", capture={"max_messages": 1}),
            factory,
        ).send(_message("new"))
    finally:
        event.remove(AsyncSession.sync_session_class, "after_commit", record_commit)
    assert len(commits) == 3  # noqa: PLR2004
    async with factory() as session:
        assert [
            row.subject for row in await CaptureMailbox(session).list_messages()
        ] == ["new"]


async def test_concurrent_deliveries_preserve_count_bound(
    isolated_session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Serialize short SQLite write transactions without a custom concurrency layer."""
    provider = CaptureMailProvider(
        MailSettings(provider="capture", capture={"max_messages": 3}),
        isolated_session_factory,
    )
    await asyncio.gather(*(provider.send(_message(str(number))) for number in range(8)))
    async with isolated_session_factory() as session:
        assert len(await CaptureMailbox(session).list_messages()) == 3  # noqa: PLR2004
