"""Use the standalone migration, supervision and worker sequence."""

import sys

from app.standalone.runtime import main

if __name__ == "__main__":
    sys.exit(main(web_module="embedded.web"))
