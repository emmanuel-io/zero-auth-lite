"""Exercise a locally built standalone Docker image on fresh SQLite storage."""

import argparse
import json
import re
import secrets
import subprocess
import time
import tomllib
from html import unescape
from urllib.error import URLError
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


def smoke(image: str, platform: str) -> None:
    """Check bootstrap, login, capture, discovery and a persistent restart."""
    name = f"zero-auth-lite-smoke-{secrets.token_hex(8)}"
    operator = build_opener(ProxyHandler({}), HTTPCookieProcessor())
    registrant = build_opener(ProxyHandler({}), HTTPCookieProcessor())
    docker("volume", "create", name)
    try:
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
            image,
        )
        wait_ready(operator, name)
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

        docker("stop", name)
        require(
            docker("inspect", "-f", "{{.State.ExitCode}}", name) == "0", "Unclean stop"
        )
        docker("start", name)
        wait_ready(operator, name)
        html_page(operator, "/management/operator")
        html_page(registrant, "/management/account")
        html_page(registrant, detail_path)
        require(discovery_keys(operator) == jwks, "Signing keys changed on restart")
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
