"""Email-address change confirmation HTTP routes."""

from app.api.v1.auth.schemas import WorkflowTokenConfirmRequest
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def confirm_email_change(
    payload: WorkflowTokenConfirmRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Confirm a pending email-address change token."""
    await workflow_token_confirmation_service.confirm_email_change(payload.token)
