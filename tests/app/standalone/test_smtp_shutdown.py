"""Bound the real SMTP thread that can outlive cooperative worker cancellation."""

import signal
import socket
import socketserver
import subprocess
import sys
import threading
import time
from contextlib import suppress
from pathlib import Path

import httpx
import pytest


pytestmark = pytest.mark.integration
PROJECT_ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.timeout(120)
def test_slow_smtp_thread_is_killed_after_outer_deadline(
    runtime_env: dict[str, str], tmp_path: Path
) -> None:
    """Stop the whole runtime even when SMTP blocks past the worker drain."""
    received = threading.Event()
    release = threading.Event()

    class SlowSMTP(socketserver.StreamRequestHandler):
        """Pause the DATA reply so smtplib remains blocked in its real thread."""

        def handle(self) -> None:
            """Answer SMTP commands until the test releases the final reply."""
            self.wfile.write(b"220 localhost test SMTP\r\n")
            with suppress(ConnectionError):
                while line := self.rfile.readline():
                    verb = line.split(maxsplit=1)[0].upper()
                    if verb == b"DATA":
                        self.wfile.write(b"354 Send message\r\n")
                        while self.rfile.readline() not in {b".\r\n", b""}:
                            pass
                        received.set()
                        release.wait(30)
                        self.wfile.write(b"250 Accepted\r\n")
                    elif verb == b"QUIT":
                        self.wfile.write(b"221 Bye\r\n")
                        return
                    else:
                        self.wfile.write(b"250 OK\r\n")

    with (
        socketserver.TCPServer(("127.0.0.1", 0), SlowSMTP) as smtp,
        (tmp_path / "process.log").open("w+b") as output,
        socket.socket() as listener,
    ):
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.close()
        runtime_env.update(
            PORT=str(port),
            ZA_MAIL__ENABLED="true",
            ZA_MAIL__SMTP_HOST="127.0.0.1",
            ZA_MAIL__SMTP_PORT=str(smtp.server_address[1]),
            ZA_MAIL__SMTP_TIMEOUT_SECONDS="30",
            ZA_NOTIFICATION_OUTBOX__POLL_INTERVAL_SECONDS="0.01",
            ZA_NOTIFICATION_OUTBOX__SHUTDOWN_TIMEOUT_SECONDS="0.05",
        )
        server = threading.Thread(target=smtp.serve_forever, daemon=True)
        server.start()
        process = subprocess.Popen(
            [sys.executable, "-m", "app.standalone"],
            cwd=PROJECT_ROOT,
            env=runtime_env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=5, trust_env=False
            ) as client:
                deadline = time.monotonic() + 60
                while True:
                    assert process.poll() is None
                    try:
                        if client.get("/health/ready").is_success:
                            break
                    except httpx.TransportError:
                        pass
                    assert time.monotonic() < deadline
                    time.sleep(0.05)
                response = client.post(
                    "/api/v1/auth/register",
                    json={
                        "email": "slow-smtp@example.com",
                        "password": "ContainerSMTP1!",
                        "organization_name": "SMTP shutdown",
                    },
                )
                assert response.is_success
            assert received.wait(20)
            started = time.monotonic()
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=12) == 1
            assert time.monotonic() - started < 10  # noqa: PLR2004
            output.seek(0)
            logs = output.read()
            assert b"Worker did not stop before its deadline" in logs
            assert b"Shutdown deadline exceeded: worker" in logs
        finally:
            release.set()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=12)
            smtp.shutdown()
            server.join(timeout=5)
