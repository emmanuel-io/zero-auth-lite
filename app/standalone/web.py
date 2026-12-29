"""Serve one canonical Uvicorn process with application-owned proxy trust."""

import argparse
from collections.abc import Callable

import uvicorn
from fastapi import FastAPI

from app.main import create_app
from app.settings.root import load_settings, Settings


def serve(factory: Callable[[Settings], FastAPI]) -> None:
    """Run the selected application with the standalone HTTP settings."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--shutdown-seconds", type=int, required=True)
    args = parser.parse_args()
    settings = load_settings()
    uvicorn.run(
        factory(settings),
        host="0.0.0.0",  # noqa: S104
        port=args.port,
        workers=1,
        access_log=False,
        # The application resolves forwarded metadata from the direct TCP peer.
        proxy_headers=False,
        timeout_graceful_shutdown=args.shutdown_seconds,
    )


def main() -> None:
    """Keep operator bootstrap in the existing FastAPI lifespan."""
    serve(create_app)


if __name__ == "__main__":
    main()
