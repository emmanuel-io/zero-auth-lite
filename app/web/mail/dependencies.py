"""Request-scoped access to captured mail."""

from typing import Annotated

from fastapi import Depends, Request

from app.browser_sessions.dependencies import get_public_optional_browser_user_context
from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.db.dependencies import DbSessionDep
from app.mail.capture.mailbox import CaptureMailbox
from app.settings.dependencies import SettingsDep


def get_mailbox(session: DbSessionDep) -> CaptureMailbox:
    """Bind capture queries to the request's database session."""
    return CaptureMailbox(session)


CaptureMailboxDep = Annotated[CaptureMailbox, Depends(get_mailbox)]


async def prepare_mail_navigation(
    request: Request,
    settings: SettingsDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
) -> None:
    """Optionally personalize navigation without restricting mailbox access."""
    request.state.mail_user = None
    if settings.browser_session.enabled:
        request.state.mail_user = await get_public_optional_browser_user_context(
            request=request,
            lifecycle_service=lifecycle_service,
            csrf_settings=settings.browser_session.csrf,
            session_settings=settings.browser_session,
        )
