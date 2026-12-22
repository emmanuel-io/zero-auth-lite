"""Compare the offline artifact with the dynamically served OpenAPI contract."""

import asyncio
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from app.main import create_app
from app.openapi_static import OPENAPI_URL, REDOC_URL, SWAGGER_REDIRECT_URL, SWAGGER_URL
from app.settings.root import load_settings
from starlette.status import HTTP_200_OK, HTTP_503_SERVICE_UNAVAILABLE


ROOT = Path(__file__).resolve().parents[2]


def _export(*args: str, seed: str = "42") -> subprocess.CompletedProcess[str]:
    """Run the same offline command available to deployments."""
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "scripts.export_openapi", *args],
        cwd=ROOT,
        env={**os.environ, "PYTHONHASHSEED": seed},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("profile", "root_path"),
    [
        ("full-server", ""),
        ("client-credentials", ""),
        ("full-server", "/identity"),
    ],
)
async def test_offline_schema_matches_dynamic_http(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, profile: str, root_path: str
) -> None:
    """Preserve all schema fields, HTTP methods, UI responses and reverse URLs."""
    monkeypatch.setenv("ZA_CONFIG_FILE", str(ROOT / f"config/{profile}.example.toml"))
    monkeypatch.setenv("ZA_DB_PATH", str(tmp_path / "must-not-exist.db"))
    monkeypatch.setenv("ZA_RUNTIME_DIR", str(tmp_path / "runtime"))
    monkeypatch.setenv("ZA_APP__OPENAPI_ROOT_PATH", root_path)
    if root_path:
        monkeypatch.setenv("ZA_BROWSER_SESSION__COOKIE_NAME", "test-session")
        monkeypatch.setenv("ZA_BROWSER_SESSION__CSRF__HEADER_NAME", "X-Test-Csrf")
        monkeypatch.setenv("ZA_OAUTH2__ISSUER", "https://issuer.example/tenant")

    dynamic = create_app(load_settings(), configure_app_logging=False)
    monkeypatch.setenv("ZA_APP__OPENAPI_ARTIFACT_DIR", str(tmp_path / "artifacts"))
    static = create_app(load_settings(), configure_app_logging=False)
    exported = await asyncio.to_thread(_export)
    assert exported.returncode == 0, exported.stderr
    artifact = Path(exported.stdout.strip())
    assert (await asyncio.to_thread(_export, "--check", seed="6801")).returncode == 0
    assert sorted(await asyncio.to_thread(lambda: list(tmp_path.iterdir()))) == [
        artifact.parent
    ]

    base_url = f"http://localhost:8000{root_path}"
    async with (
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=dynamic, root_path=root_path),
            base_url=base_url,
        ) as reference,
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=static, root_path=root_path),
            base_url=base_url,
        ) as candidate,
    ):
        for path in (SWAGGER_URL, REDOC_URL, SWAGGER_REDIRECT_URL):
            expected_ui = await reference.get(path)
            served_ui = await candidate.get(path)
            assert served_ui.status_code == expected_ui.status_code == HTTP_200_OK
            assert (
                served_ui.headers["content-type"] == expected_ui.headers["content-type"]
            )
            assert served_ui.content == expected_ui.content
        assert static.openapi_schema is None
        expected = await reference.get(OPENAPI_URL)
        served = await candidate.get(OPENAPI_URL)
        assert served.status_code == expected.status_code == HTTP_200_OK
        assert served.headers["content-type"] == expected.headers["content-type"]
        assert served.json() == expected.json()
        assert served.content == await asyncio.to_thread(artifact.read_bytes)
        assert (await candidate.head(OPENAPI_URL)).status_code == HTTP_200_OK
        assert static.openapi_schema is None

    for name in (
        "openapi",
        "swagger_ui_html",
        "swagger_ui_redirect",
        "redoc_html",
        "liveness",
    ):
        assert static.url_path_for(name) == dynamic.url_path_for(name)

    await asyncio.to_thread(artifact.write_text, "{}")
    stale = await asyncio.to_thread(_export, "--check")
    assert stale.returncode == 1
    assert "stale" in stale.stderr


@pytest.mark.asyncio
async def test_missing_artifact_and_mismatched_deployment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Return a documentation-only 503 when no matching artifact exists."""
    monkeypatch.setenv("ZA_CONFIG_FILE", str(ROOT / "config/full-server.example.toml"))
    monkeypatch.setenv("ZA_APP__OPENAPI_ARTIFACT_DIR", str(tmp_path))
    assert (await asyncio.to_thread(_export, "--check")).returncode == 1
    assert (await asyncio.to_thread(_export)).returncode == 0
    monkeypatch.setenv("ZA_BROWSER_SESSION__COOKIE_NAME", "other-session")
    app = create_app(load_settings(), configure_app_logging=False)
    for root_path in ("", "/other"):
        transport = httpx.ASGITransport(app=app, root_path=root_path)
        async with httpx.AsyncClient(
            transport=transport, base_url=f"http://localhost:8000{root_path}"
        ) as client:
            response = await client.get(OPENAPI_URL)
            assert response.status_code == HTTP_503_SERVICE_UNAVAILABLE
            assert "OpenAPI artifact" in response.text
            assert (await client.get("/health/live")).status_code == HTTP_200_OK
            assert app.openapi_schema is None
