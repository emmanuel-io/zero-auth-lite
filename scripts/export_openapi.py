"""Export or verify the canonical OpenAPI schema without starting ASGI."""

import argparse
import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile


ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT_DIR))

from app.main import create_app  # noqa: E402
from app.openapi_static import artifact_path  # noqa: E402
from app.settings.root import load_settings  # noqa: E402


def main() -> None:
    """Generate an artifact or check it against the current application."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check", action="store_true", help="Reject a missing or stale artifact."
    )
    args = parser.parse_args()

    settings = load_settings()
    app = create_app(settings, configure_app_logging=False)
    schema = app.openapi()
    root_path = settings.app.openapi_root_path.rstrip("/")
    if root_path:
        schema = {**schema, "servers": [{"url": root_path}]}

    content = (
        json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        + "\n"
    ).encode()
    directory = settings.app.openapi_artifact_dir
    output = (
        artifact_path(app, settings, directory)
        if directory
        else ROOT_DIR / "openapi.json"
    )
    try:
        if args.check:
            if output.read_bytes() != content:
                parser.exit(1, f"OpenAPI artifact is stale. Regenerate {output}.\n")
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            with NamedTemporaryFile(dir=output.parent, delete=False) as temporary:
                try:
                    temporary.write(content)
                    temporary.close()
                    Path(temporary.name).replace(output)
                finally:
                    Path(temporary.name).unlink(missing_ok=True)
    except OSError as error:
        action = "verify" if args.check else "write"
        parser.exit(1, f"Could not {action} OpenAPI artifact: {error}\n")
    print(output)


if __name__ == "__main__":
    main()
