"""Self-registration email-verification HTTP routes."""

from app.api.v1.auth.schemas import EmailRequest, WorkflowTokenConfirmRequest
from app.db.dependencies import DbSessionDep
from app.notifications.dependencies import NotificationPublisherDep
from app.notifications.requests import request_account_verification
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def request_email_verification(
    payload: EmailRequest,
    db_session: DbSessionDep,
    notification_publisher: NotificationPublisherDep,
) -> None:
    """Request a new email verification link."""
    await request_account_verification(
        db_session, notification_publisher, payload.email
    )


async def confirm_email_verification(
    payload: WorkflowTokenConfirmRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Confirm an email verification token."""
    await workflow_token_confirmation_service.confirm_registered_email(payload.token)
