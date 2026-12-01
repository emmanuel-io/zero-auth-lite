"""Keep the canonical HTTP launcher's proxy and process boundaries explicit."""

import sys
from unittest.mock import Mock

import pytest
from app.settings.root import Settings

from app.standalone import web


@pytest.mark.unit
def test_web_keeps_direct_peer_for_application_proxy_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even a trusted proxy must not activate Uvicorn's independent rewriting."""
    settings = Settings(app={"trusted_proxy_ips": ["127.0.0.1/32"]})
    application = Mock()
    serve = Mock()
    create_app = Mock(return_value=application)
    monkeypatch.setattr(web, "load_settings", lambda: settings)
    monkeypatch.setattr(web, "create_app", create_app)
    monkeypatch.setattr(web.uvicorn, "run", serve)
    monkeypatch.setattr(
        sys, "argv", ["web", "--port", "8080", "--shutdown-seconds", "15"]
    )
    web.main()
    create_app.assert_called_once_with(settings)
    serve.assert_called_once_with(
        application,
        host="0.0.0.0",  # noqa: S104
        port=8080,
        workers=1,
        access_log=False,
        proxy_headers=False,
        timeout_graceful_shutdown=15,
    )
