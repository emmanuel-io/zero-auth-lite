"""Password-recovery HTTP routes."""

from app.api.v1.auth.schemas import EmailRequest, PasswordWorkflowTokenRequest
from app.notifications.dependencies import AuthNotificationRequestServiceDep
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def forgot_password(
    payload: EmailRequest,
    notification_requests: AuthNotificationRequestServiceDep,
) -> None:
    """Request a password reset without revealing account existence."""
    await notification_requests.request_password_reset(payload.email)


async def reset_password(
    payload: PasswordWorkflowTokenRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Reset a password and verify the email that received the token."""
    await workflow_token_confirmation_service.reset_password(
        token=payload.token,
        password=payload.password,
    )
