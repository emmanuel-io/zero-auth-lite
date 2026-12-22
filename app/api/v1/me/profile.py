"""Self-service current-user profile and account API routes."""

from typing import Annotated

from fastapi import Request, Response, Security, status

from app.api.v1.me.mapping import current_user_profile_response
from app.api.v1.me.schemas import (
    CurrentUserPasswordChangeRequest,
    CurrentUserProfilePatchRequest,
    CurrentUserProfileResponse,
)
from app.browser_sessions.dependencies import CurrentBrowserUserContextDep
from app.browser_sessions.response_transport import (
    request_session_cookie_clear_on_success,
)
from app.db.dependencies import DbSessionDep
from app.identity.dependencies import UserLifecycleServiceDep
from app.identity.services.self import (
    change_own_password,
    delete_own_account,
    read_own_profile,
    update_own_profile,
)
from app.identity.users.dtos import (
    UserPasswordChangeDTO,
    UserSelfPatchDTO,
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


UserProfileWriteDep = Annotated[
    UserPrincipalContext,
    Security(
        require_permission(Permission.PROFILE_WRITE),
        scopes=[Permission.PROFILE_WRITE.value],
    ),
]


async def get_me(
    actor: UserProfileReadDep,
    db_session: DbSessionDep,
) -> CurrentUserProfileResponse:
    """Retrieve the authenticated user's identity profile."""
    dto = await read_own_profile(db_session, actor)
    return current_user_profile_response(dto)


async def patch_me(
    payload: CurrentUserProfilePatchRequest,
    actor: UserProfileWriteDep,
    db_session: DbSessionDep,
    lifecycle: UserLifecycleServiceDep,
) -> CurrentUserProfileResponse:
    """Patch the authenticated user's identity profile."""
    dto = UserSelfPatchDTO(**payload.model_dump(exclude_unset=True))
    result = await update_own_profile(db_session, actor, lifecycle, data=dto)
    return current_user_profile_response(result)


async def change_password(  # noqa: PLR0913, PLR0917
    request: Request,
    response: Response,
    payload: CurrentUserPasswordChangeRequest,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Verify the current password, replace it, and revoke security sessions."""
    dto = UserPasswordChangeDTO(
        current_password=payload.current_password,
        new_password=payload.new_password,
    )
    await change_own_password(db_session, user_ctx, lifecycle, data=dto)
    request_session_cookie_clear_on_success(request)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


async def delete_me(
    request: Request,
    response: Response,
    db_session: DbSessionDep,
    user_ctx: CurrentBrowserUserContextDep,
    lifecycle: UserLifecycleServiceDep,
) -> Response:
    """Delete the authenticated user's identity profile."""
    await delete_own_account(db_session, user_ctx, lifecycle)
    request_session_cookie_clear_on_success(request)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response
