"""Self-service current-user profile and account API routes."""

from typing import Annotated

from fastapi import Depends, Request, Response, Security, status

from app.api.v1.me.mapping import current_user_profile_response
from app.api.v1.me.schemas import (
    CurrentUserPasswordChangeRequest,
    CurrentUserProfilePatchRequest,
    CurrentUserProfileResponse,
)
from app.browser_sessions.response_transport import (
    request_session_cookie_clear_on_success,
)
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import BrowserUserSelfServiceDep, UserLifecycleServiceDep
from app.identity.services.self import UserSelfService
from app.identity.users.dtos import (
    UserPasswordChangeDTO,
)
from app.security.authorization import require_permission
from app.security.permissions import Permission
from app.security.principals import UserPrincipalContext


UserProfileReadDep = Annotated[
    UserPrincipalContext,
    Security(
        require_permission(Permission.PROFILE_READ),
        scopes=[Permission.PROFILE_READ.value],
    ),
]


def get_user_profile_read_service(
    actor: UserProfileReadDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> UserSelfService:
    """Bind the service to the authorized read actor."""
    return UserSelfService(
        db_session=db_session,
        user_ctx=actor,
        lifecycle=lifecycle,
    )


UserProfileReadServiceDep = Annotated[
    UserSelfService, Depends(get_user_profile_read_service)
]


UserProfileWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_permission(Permission.PROFILE_WRITE),
        scopes=[Permission.PROFILE_WRITE.value],
    ),
]


def get_user_profile_write_service(
    actor: UserProfileWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> UserSelfService:
    """Bind the service to the authorized write actor."""
    return UserSelfService(
        db_session=db_session,
        user_ctx=actor,
        lifecycle=lifecycle,
    )


UserProfileWriteServiceDep = Annotated[
    UserSelfService, Depends(get_user_profile_write_service)
]


async def get_me(
    user_service: UserProfileReadServiceDep,
) -> CurrentUserProfileResponse:
    """Retrieve the authenticated user's identity profile."""
    dto = await user_service.read()
    return current_user_profile_response(dto)


async def patch_me(
    payload: CurrentUserProfilePatchRequest,
    user_service: UserProfileWriteServiceDep,
) -> CurrentUserProfileResponse:
    """Patch the authenticated user's identity profile."""
    result = await user_service.patch(
        email=payload.email,
        first_name=payload.first_name,
        last_name=payload.last_name,
    )
    return current_user_profile_response(result)


async def change_password(
    request: Request,
    response: Response,
    payload: CurrentUserPasswordChangeRequest,
    user_service: BrowserUserSelfServiceDep,
) -> Response:
    """Verify the current password, replace it, and revoke security sessions."""
    dto = UserPasswordChangeDTO(
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    await user_service.change_password(data=dto)
    request_session_cookie_clear_on_success(request)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def delete_me(
    request: Request,
    response: Response,
    user_service: BrowserUserSelfServiceDep,
) -> Response:
    """Delete the authenticated user's identity profile."""
    await user_service.delete()
    request_session_cookie_clear_on_success(request)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
