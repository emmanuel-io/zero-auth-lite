"""Enter the container init before importing application configuration."""

import os
import sys


def main() -> int:
    """Use Tini as PID 1 without changing any other image command."""
    if os.getpid() == 1:
        os.execv(  # noqa: S606
            "/usr/bin/tini",
            ["tini", "--", sys.executable, "-m", "app.standalone", *sys.argv[1:]],
        )
    # Keep potentially slow settings/crypto imports behind the container init.
    from app.standalone.runtime import main as run  # noqa: PLC0415

    return run()


if __name__ == "__main__":
    sys.exit(main())
