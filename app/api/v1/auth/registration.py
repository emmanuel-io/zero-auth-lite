"""Organization and initial-user registration HTTP routes."""

from app.api.v1.auth.schemas import (
    RegisterRequest,
    RegistrationResponse,
)
from app.identity.dependencies import RegistrationServiceDep
from app.identity.dtos import RegistrationCreateDTO


async def register_user(
    payload: RegisterRequest,
    registration_service: RegistrationServiceDep,
) -> RegistrationResponse:
    """Register an organization and its initial user through the identity lifecycle."""
    registration = RegistrationCreateDTO(
        email=payload.email,
        password=payload.password,
        organization_name=payload.organization_name,
        first_name=payload.first_name,
        last_name=payload.last_name,
    )

    result = await registration_service.register(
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
