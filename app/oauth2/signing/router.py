"""OAuth2 JSON Web Key Set router."""

from app.oauth2.signing.jwks import build_jwks
from app.oauth2.signing.keys import get_verify_keys
from app.oauth2.signing.schemas import JWKSResponse
from app.settings.dependencies import SettingsDep


async def jwks(settings: SettingsDep) -> JWKSResponse:
    """Return public JWT verification keys."""
    return JWKSResponse.model_validate(
        build_jwks(keys=get_verify_keys(settings.oauth2))
    )
