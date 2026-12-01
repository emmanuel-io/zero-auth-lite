"""Isolated settings inputs shared by standalone runtime process tests."""

import os
from pathlib import Path

import pytest


@pytest.fixture
def runtime_env(tmp_path: Path) -> dict[str, str]:
    """Select an explicit valid config without borrowing local credentials."""
    config = tmp_path / "settings.toml"
    config.write_text("[mail]\nenabled = false\n", encoding="utf-8")
    return {
        **{
            key: value for key, value in os.environ.items() if not key.startswith("ZA_")
        },
        "ZA_CONFIG_FILE": str(config),
        "ZA_DB_PATH": str(tmp_path / "data" / "app.db"),
        "ZA_RUNTIME_DIR": str(tmp_path / "runtime"),
        "ZA_APP__LOG_LEVEL": "WARNING",
    }
