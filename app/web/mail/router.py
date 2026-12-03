"""Shared capture inbox and message inspection, available without a session."""

from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response

from app.settings.dependencies import SettingsDep
from app.web.mail.dependencies import CaptureMailboxDep
from app.web.mail.links import workflow_links
from app.web.mail.route import MailPageRoute
from app.web.management.responses import is_htmx
from app.web.navigation import prepare_browser_navigation
from app.web.rendering import render_page


PAGE_SIZE = 25
MAX_MESSAGE_ID = (1 << 63) - 1
router = APIRouter(
    prefix="/mail",
    route_class=MailPageRoute,
    include_in_schema=False,
    dependencies=[Depends(prepare_browser_navigation)],
)


@router.get("/")
async def inbox(
    request: Request,
    mailbox: CaptureMailboxDep,
    before_id: Annotated[int | None, Query(ge=1, le=MAX_MESSAGE_ID)] = None,
) -> Response:
    """List a bounded page of unexpired captures, with a manual fragment refresh."""
    messages = await mailbox.list_messages(limit=PAGE_SIZE + 1, before_id=before_id)
    page = messages[:PAGE_SIZE]
    older_url = (
        "/mail/?" + urlencode({"before_id": page[-1].id})
        if len(messages) > PAGE_SIZE
        else None
    )
    response = render_page(
        request,
        "mail/messages.html" if is_htmx(request) else "mail/inbox.html",
        messages=page,
        older_url=older_url,
        before_id=before_id,
    )
    response.headers["Vary"] = "HX-Request"
    return response


@router.get("/{message_id}")
async def message_detail(
    request: Request,
    mailbox: CaptureMailboxDep,
    settings: SettingsDep,
    message_id: Annotated[int, Path(ge=1, le=MAX_MESSAGE_ID)],
) -> Response:
    """Show escaped content and explicit validated workflow navigation links."""
    message = await mailbox.get_message(message_id)
    if message is None:
        raise HTTPException(status_code=404, detail="Message not found or expired.")
    return render_page(
        request,
        "mail/detail.html",
        fragment=is_htmx(request),
        message=message,
        workflow_links=workflow_links(
            message.text_body, message.html_body, settings.ui.urls
        ),
    )


@router.get("/{unmatched_path:path}")
async def mail_page_not_found(unmatched_path: str) -> None:
    """Render unmatched mail URLs with the same safe browser error boundary."""
    del unmatched_path
    raise HTTPException(status_code=404, detail="Message not found or expired.")
