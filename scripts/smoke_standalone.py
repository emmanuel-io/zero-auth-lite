"""Exercise a locally built standalone Docker image on fresh SQLite storage."""

import argparse
import json
import re
import secrets
import subprocess
import time
import tomllib
from html import unescape
from http import HTTPStatus
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    build_opener,
    HTTPCookieProcessor,
    OpenerDirector,
    ProxyHandler,
    Request,
)


ORIGIN = "http://localhost:8000"
CONFIG = "/data/.zero-auth-lite/zero-auth-lite.toml"
STARTUP_SECONDS = 240
CAPTURE_SECONDS = 60
DOCS_PATHS = (
    "/api/docs/openapi.json",
    "/api/docs",
    "/api/redocs",
    "/docs/oauth2-redirect",
)


def docker(*args: str) -> str:
    """Run a bounded Docker command and return its stdout."""
    result = subprocess.run(  # noqa: S603
        ["docker", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stdout.strip()


def require(condition: bool, message: str) -> None:  # noqa: FBT001
    """Fail with a diagnostic that excludes form values and credentials."""
    if not condition:
        raise RuntimeError(message)


def html_page(browser: OpenerDirector, path: str) -> str:
    """Open a browser page with the current cookie jar."""
    with browser.open(ORIGIN + path, timeout=5) as response:
        require(
            urlsplit(response.url).path == urlsplit(path).path, "Unexpected redirect"
        )
        body: bytes = response.read()
        return body.decode()


def submit(browser: OpenerDirector, path: str, page: str, **fields: str) -> None:
    """Submit an ordinary origin-checked form with its real CSRF token."""
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page)
    if csrf is None:
        msg = "Expected a CSRF token in the standalone form."
        raise RuntimeError(msg)
    body = urlencode({**fields, "csrf_token": unescape(csrf[1])}).encode()
    request = Request(  # noqa: S310
        ORIGIN + path,
        data=body,
        headers={"Origin": ORIGIN, "Content-Type": "application/x-www-form-urlencoded"},
    )
    with browser.open(request, timeout=20) as response:
        require(
            urlsplit(response.url).path != "/auth-link-unavailable", "Link rejected"
        )


def wait_ready(browser: OpenerDirector, container: str) -> None:
    """Wait for migration and bootstrap, including when running under emulation."""
    deadline = time.monotonic() + STARTUP_SECONDS
    while time.monotonic() < deadline:
        try:
            html_page(browser, "/health/ready")
        except (URLError, ConnectionError, TimeoutError):
            running = docker("inspect", "-f", "{{.State.Running}}", container)
            require(
                running == "true", "The standalone container exited before readiness"
            )
        else:
            return
        time.sleep(1)
    msg = "The standalone container did not become ready."
    raise TimeoutError(msg)


def discovery_keys(browser: OpenerDirector) -> dict[str, object]:
    """Check both discovery surfaces and the published installation key."""
    oidc = json.loads(html_page(browser, "/.well-known/openid-configuration"))
    oauth = json.loads(html_page(browser, "/.well-known/oauth-authorization-server"))
    require(oidc["issuer"] == oauth["issuer"] == ORIGIN, "Unexpected discovery issuer")
    jwks_url = oidc["jwks_uri"]
    require(jwks_url == oauth["jwks_uri"], "Discovery documents disagree about JWKS")
    require(jwks_url.startswith(ORIGIN + "/"), "Expected local JWKS")
    keys: dict[str, object] = json.loads(html_page(browser, urlsplit(jwks_url).path))
    require(bool(keys.get("keys")), "JWKS contains no signing key")
    return keys


def verify_registration(browser: OpenerDirector) -> str:
    """Register a disposable account and confirm it using the worker's real email."""
    email = "standalone-smoke@example.com"
    password = f"Aa1!{secrets.token_urlsafe(24)}"
    submit(
        browser,
        "/register",
        html_page(browser, "/register"),
        email=email,
        password=password,
        organization_name="Standalone smoke",
    )
    deadline = time.monotonic() + CAPTURE_SECONDS
    while time.monotonic() < deadline:
        match = re.search(r'href="(/mail/\d+)"', html_page(browser, "/mail/"))
        if match is not None:
            break
        time.sleep(1)
    else:
        msg = "The standalone worker did not capture the verification email."
        raise TimeoutError(msg)
    detail_path = match[1]
    link = re.search(
        r'href="([^"]+/verify-email\?[^"]+)"', html_page(browser, detail_path)
    )
    if link is None:
        msg = "The captured message has no verification link."
        raise RuntimeError(msg)
    url = unescape(link[1])
    require(url.startswith(f"{ORIGIN}/verify-email?"), "Unexpected verification origin")
    verification = html_page(browser, url.removeprefix(ORIGIN))
    token = re.search(r'name="token" value="([^"]+)"', verification)
    if token is None:
        msg = "The verification form has no token."
        raise RuntimeError(msg)
    submit(browser, "/verify-email", verification, token=unescape(token[1]))
    submit(
        browser, "/login", html_page(browser, "/login"), email=email, password=password
    )
    html_page(browser, "/management/account")
    return detail_path


def start_container(image: str, platform: str, name: str, *options: str) -> None:
    """Run the image with the disposable volume and optional Docker settings."""
    docker(
        "run",
        "--detach",
        "--name",
        name,
        "--platform",
        platform,
        "--pull",
        "never",
        "--stop-timeout",
        "30",
        "--publish",
        "127.0.0.1:8000:8000",
        "--mount",
        f"type=volume,source={name},target=/data",
        *options,
        image,
    )


def stop_container(name: str) -> None:
    """Verify that the standalone supervisor reports a clean shutdown."""
    docker("stop", name)
    require(docker("inspect", "-f", "{{.State.ExitCode}}", name) == "0", "Unclean stop")


def verify_runtime(name: str) -> None:
    """Check the deployed interpreter and that SQLite is at the Alembic head."""
    dockerfile = Path(__file__).resolve().parents[1] / "docker/Dockerfile"
    pin = re.search(
        r"^FROM python:(\d+\.\d+\.\d+)-",
        dockerfile.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    if pin is None:
        msg = "Expected an exact Python version in the Dockerfile."
        raise RuntimeError(msg)
    require(
        docker("exec", name, "python", "--version") == f"Python {pin[1]}",
        "Unexpected Python version",
    )
    docker(
        "exec",
        "--env",
        f"ZA_CONFIG_FILE={CONFIG}",
        name,
        "alembic",
        "current",
        "--check-heads",
    )


def verify_docs_disabled(browser: OpenerDirector) -> None:
    """Verify that explicit configuration disables all documentation endpoints."""
    for path in DOCS_PATHS:
        try:
            html_page(browser, path)
        except HTTPError as error:
            with error:
                require(
                    error.code == HTTPStatus.NOT_FOUND, f"Expected HTTP 404 for {path}"
                )
        else:
            msg = f"Documentation remained available at {path}"
            raise RuntimeError(msg)


def smoke(image: str, platform: str) -> None:
    """Check bootstrap, login, capture, discovery and a persistent restart."""
    name = f"zero-auth-lite-smoke-{secrets.token_hex(8)}"
    operator = build_opener(ProxyHandler({}), HTTPCookieProcessor())
    registrant = build_opener(ProxyHandler({}), HTTPCookieProcessor())
    docker("volume", "create", name)
    try:
        start_container(image, platform, name)
        wait_ready(operator, name)
        verify_runtime(name)
        for path in DOCS_PATHS:
            html_page(operator, path)
        credentials = tomllib.loads(
            docker(
                "exec",
                name,
                "sed",
                "-n",
                r"/^operator_\(email\|password\) = /p",
                CONFIG,
            )
        )
        submit(
            operator,
            "/login",
            html_page(operator, "/login"),
            email=credentials["operator_email"],
            password=credentials["operator_password"],
        )
        html_page(operator, "/management/operator")
        jwks = discovery_keys(operator)
        detail_path = verify_registration(registrant)

        stop_container(name)
        docker("start", name)
        wait_ready(operator, name)
        html_page(operator, "/management/operator")
        html_page(registrant, "/management/account")
        html_page(registrant, detail_path)
        require(discovery_keys(operator) == jwks, "Signing keys changed on restart")
        stop_container(name)
        docker("rm", name)

        start_container(image, platform, name, "--env", "ZA_APP__OPENAPI_ENABLED=false")
        wait_ready(operator, name)
        verify_docs_disabled(operator)
        html_page(operator, "/management/operator")
        stop_container(name)
    finally:
        subprocess.run(  # noqa: S603
            ["docker", "rm", "--force", name],  # noqa: S607
            check=False,
            capture_output=True,
            timeout=30,
        )
        docker("volume", "rm", name)
    print(f"Standalone smoke test passed for {platform}.")


def main() -> None:
    """Run the standalone smoke test against an already loaded image."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument(
        "--platform", required=True, choices=["linux/amd64", "linux/arm64"]
    )
    args = parser.parse_args()
    smoke(args.image, args.platform)


if __name__ == "__main__":
    main()
