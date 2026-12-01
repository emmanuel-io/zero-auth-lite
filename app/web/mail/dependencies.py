"""Localized operator authorization and mailbox dependencies."""

from typing import Annotated

from fastapi import Depends

from app.db.dependencies import DbSessionDep
from app.mail.capture.mailbox import CaptureMailbox
from app.security.principals import BrowserUserPrincipalContext
from app.web.management.dependencies import OperatorUIDep


def require_mail_reader(user_ctx: OperatorUIDep) -> BrowserUserPrincipalContext:
    """Require current operator authority for the entire shared mailbox."""
    return user_ctx


MailReaderUserDep = Annotated[BrowserUserPrincipalContext, Depends(require_mail_reader)]


def get_mailbox(user_ctx: MailReaderUserDep, session: DbSessionDep) -> CaptureMailbox:
    """Bind existing capture queries to the authorized request's session."""
    del user_ctx
    return CaptureMailbox(session)


CaptureMailboxDep = Annotated[CaptureMailbox, Depends(get_mailbox)]
