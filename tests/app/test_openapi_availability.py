"""Verify the documented OpenAPI exposure switch."""

import httpx
import pytest
from app.main import create_app
from app.settings.app import AppSettings
from app.settings.root import Settings
from starlette.status import HTTP_200_OK, HTTP_404_NOT_FOUND


@pytest.mark.contract
@pytest.mark.asyncio
async def test_openapi_exposure_can_be_disabled() -> None:
    """Hide the documentation endpoints while preserving ordinary routing."""
    app = create_app(Settings(app=AppSettings(openapi_enabled=False)))
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        for path in (
            "/api/docs/openapi.json",
            "/api/docs",
            "/api/redocs",
            "/docs/oauth2-redirect",
        ):
            assert (await client.get(path)).status_code == HTTP_404_NOT_FOUND
        assert (await client.get("/health/live")).status_code == HTTP_200_OK
        assert app.openapi_schema is None
