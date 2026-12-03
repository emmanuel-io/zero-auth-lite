"""Request-scoped access to captured mail."""

from typing import Annotated

from fastapi import Depends

from app.db.dependencies import DbSessionDep
from app.mail.capture.mailbox import CaptureMailbox


def get_mailbox(session: DbSessionDep) -> CaptureMailbox:
    """Bind capture queries to the request's database session."""
    return CaptureMailbox(session)


CaptureMailboxDep = Annotated[CaptureMailbox, Depends(get_mailbox)]
