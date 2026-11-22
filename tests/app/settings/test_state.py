"""Application settings must be explicitly initialized before use."""

import pytest
from app.settings.state import get_settings_snapshot
from fastapi import FastAPI


pytestmark = pytest.mark.unit


def test_missing_settings_snapshot_is_a_configuration_error() -> None:
    """Reject an uninitialized app instead of creating an unrelated snapshot."""
    with pytest.raises(RuntimeError, match="not initialized"):
        get_settings_snapshot(FastAPI())
