"""Password-recovery HTTP routes."""

from app.api.v1.auth.schemas import EmailRequest, PasswordWorkflowTokenRequest
from app.db.dependencies import DbSessionDep
from app.notifications.dependencies import NotificationPublisherDep
from app.notifications.requests import request_password_reset
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def forgot_password(
    payload: EmailRequest,
    db_session: DbSessionDep,
    notification_publisher: NotificationPublisherDep,
) -> None:
    """Request a password reset without revealing account existence."""
    await request_password_reset(db_session, notification_publisher, payload.email)


async def reset_password(
    payload: PasswordWorkflowTokenRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Reset a password and verify the email that received the token."""
    await workflow_token_confirmation_service.reset_password(
        token=payload.token,
        password=payload.password,
    )
