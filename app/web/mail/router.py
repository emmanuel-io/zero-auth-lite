"""Operator-only inbox and message inspection, with shared full/HTMX authorization."""

from typing import Annotated
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response

from app.browser_sessions.service_dependencies import BrowserSessionLifecycleServiceDep
from app.settings.dependencies import SettingsDep
from app.web.mail.dependencies import (
    CaptureMailboxDep,
    MailReaderUserDep,
    require_mail_reader,
)
from app.web.mail.links import workflow_links
from app.web.mail.route import MailPageRoute
from app.web.management.responses import is_htmx, render_management_page
from app.web.rendering import render_page


PAGE_SIZE = 25
MAX_MESSAGE_ID = (1 << 63) - 1
router = APIRouter(
    prefix="/mail",
    route_class=MailPageRoute,
    include_in_schema=False,
    dependencies=[Depends(require_mail_reader)],
)


@router.get("/")
async def inbox(
    request: Request,
    mailbox: CaptureMailboxDep,
    user_ctx: MailReaderUserDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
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
    if is_htmx(request):
        response = render_page(
            request,
            "mail/messages.html",
            messages=page,
            older_url=older_url,
            before_id=before_id,
        )
    else:
        response = await render_management_page(
            request,
            lifecycle_service,
            user_ctx,
            "mail/inbox.html",
            messages=page,
            older_url=older_url,
            before_id=before_id,
        )
    response.headers["Vary"] = "HX-Request"
    return response


@router.get("/{message_id}")
async def message_detail(  # noqa: PLR0913, PLR0917
    request: Request,
    mailbox: CaptureMailboxDep,
    user_ctx: MailReaderUserDep,
    lifecycle_service: BrowserSessionLifecycleServiceDep,
    settings: SettingsDep,
    message_id: Annotated[int, Path(ge=1, le=MAX_MESSAGE_ID)],
) -> Response:
    """Show escaped content and explicit validated workflow navigation links."""
    message = await mailbox.get_message(message_id)
    if message is None:
        raise HTTPException(status_code=404, detail="Message not found or expired.")
    return await render_management_page(
        request,
        lifecycle_service,
        user_ctx,
        "mail/detail.html",
        message=message,
        workflow_links=workflow_links(
            message.text_body, message.html_body, settings.ui.urls
        ),
    )


@router.get("/{unmatched_path:path}")
async def mail_page_not_found(unmatched_path: str) -> None:
    """Keep unmatched private mail URLs behind the same authorization boundary."""
    del unmatched_path
    raise HTTPException(status_code=404, detail="Message not found or expired.")
