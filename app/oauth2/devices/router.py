"""OAuth2 device authorization protocol router."""

from typing import Annotated

from fastapi import (
    Form,
    Request,
    Response,
)

from app.db.dependencies import DbSessionDep
from app.oauth2.clients.auth import authenticate_token_client
from app.oauth2.clients.auth_dependencies import (
    decode_basic_credentials,
    form_credential,
    OAuth2ClientBasicDep,
)
from app.oauth2.devices.dependencies import DeviceAuthorizationServiceDep
from app.oauth2.devices.forms import (
    DeviceAuthorizationForm,
)
from app.oauth2.resources.policy import require_default_audience
from app.oauth2.schemas import DeviceAuthorizationResponse
from app.password.dependencies import PasswordHasherDep
from app.settings.dependencies import SettingsDep


# Keep protocol transport fields explicit for FastAPI validation and OpenAPI.
async def device_authorization(  # noqa: PLR0913
    *,
    response: Response,
    device_authorization_service: DeviceAuthorizationServiceDep,
    request: Request,
    form: Annotated[DeviceAuthorizationForm, Form()],
    basic_credentials: OAuth2ClientBasicDep,
    db_session: DbSessionDep,
    password_hasher: PasswordHasherDep,
    settings: SettingsDep,
) -> DeviceAuthorizationResponse:
    """Issue device and user codes for OAuth2 device authorization."""
    client_id = await form_credential(
        request,
        name="client_id",
        parsed_value=form.client_id,
    )
    client_secret = await form_credential(
        request,
        name="client_secret",
        parsed_value=form.client_secret,
    )
    client_auth = await authenticate_token_client(
        db_session=db_session,
        password_hasher=password_hasher,
        basic_credentials=decode_basic_credentials(basic_credentials),
        client_id=client_id,
        client_secret=client_secret,
        allow_client_secret_post=(
            device_authorization_service.settings.allow_client_secret_post
        ),
    )
    require_default_audience(client_auth.client, form.resource)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return await device_authorization_service.create_device_authorization(
        client=client_auth.client,
        scope=form.scope,
        verification_uri=settings.ui.urls.device_interaction,
    )
