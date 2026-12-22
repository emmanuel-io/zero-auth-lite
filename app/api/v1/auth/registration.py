"""Organization and initial-user registration HTTP routes."""

from app.api.v1.auth.schemas import (
    RegisterRequest,
    RegistrationResponse,
)
from app.db.dependencies import DbSessionDep
from app.identity.dtos import RegistrationCreateDTO
from app.identity.services.registration import register_organization
from app.notifications.dependencies import NotificationPublisherDep
from app.password.dependencies import PasswordHasherDep


async def register_user(
    payload: RegisterRequest,
    db_session: DbSessionDep,
    notification_publisher: NotificationPublisherDep,
    password_hasher: PasswordHasherDep,
) -> RegistrationResponse:
    """Register an organization and its initial user through the identity lifecycle."""
    registration = RegistrationCreateDTO(
        email=payload.email,
        password=payload.password,
        organization_name=payload.organization_name,
        first_name=payload.first_name,
        last_name=payload.last_name,
    )

    result = await register_organization(
        db_session,
        notification_publisher,
        password_hasher,
        registration=registration,
    )
    return RegistrationResponse(
        public_id=result.public_id,
        organization_public_id=result.organization_public_id,
        email=result.email,
        first_name=result.first_name,
        last_name=result.last_name,
        is_active=result.is_active,
        role=result.role,
        email_verified=result.email_verified,
    )
