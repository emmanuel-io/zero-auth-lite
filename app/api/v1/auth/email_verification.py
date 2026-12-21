"""Self-registration email-verification HTTP routes."""

from app.api.v1.auth.schemas import EmailRequest, WorkflowTokenConfirmRequest
from app.notifications.dependencies import AuthNotificationRequestServiceDep
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def request_email_verification(
    payload: EmailRequest,
    notification_requests: AuthNotificationRequestServiceDep,
) -> None:
    """Request a new email verification link."""
    await notification_requests.request_account_verification(payload.email)


async def confirm_email_verification(
    payload: WorkflowTokenConfirmRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Confirm an email verification token."""
    await workflow_token_confirmation_service.confirm_registered_email(payload.token)
