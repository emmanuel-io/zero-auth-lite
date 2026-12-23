"""User-invitation acceptance HTTP routes."""

from app.api.v1.auth.schemas import PasswordWorkflowTokenRequest
from app.workflow_tokens.dependencies import WorkflowTokenConfirmationServiceDep


async def accept_invite(
    payload: PasswordWorkflowTokenRequest,
    workflow_token_confirmation_service: WorkflowTokenConfirmationServiceDep,
) -> None:
    """Accept an application invite by setting the first password."""
    await workflow_token_confirmation_service.accept_invite(
        token=payload.token,
        password=payload.password,
    )
