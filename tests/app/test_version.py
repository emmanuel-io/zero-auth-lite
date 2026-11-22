"""Tests for application version metadata."""

import tomllib
from pathlib import Path

import pytest
from app.version import get_application_version, PROJECT_METADATA_PATH

from app import version


pytestmark = pytest.mark.unit


def test_application_version_comes_from_project_metadata() -> None:
    """Expose the version declared by pyproject.toml through the application."""
    with PROJECT_METADATA_PATH.open("rb") as metadata_file:
        expected = tomllib.load(metadata_file)["project"]["version"]

    assert get_application_version() == expected


@pytest.mark.parametrize(
    "metadata", ["", "[project]\nname = 'example'", "[project]\nversion = 1"]
)
def test_missing_or_non_string_project_version_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, metadata: str
) -> None:
    """Do not silently advertise an invented application version."""
    path = tmp_path / "pyproject.toml"
    path.write_text(metadata)
    monkeypatch.setattr(version, "PROJECT_METADATA_PATH", path)
    with pytest.raises(TypeError, match=r"must declare project.version"):
        get_application_version()
