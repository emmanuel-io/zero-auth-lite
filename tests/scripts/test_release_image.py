"""Verify the mapping from GitHub releases to versioned container images."""

import pytest
from scripts.release_image import image_version


@pytest.mark.parametrize(
    ("tag", "project_version", "prerelease", "expected"),
    [
        ("v0.1.0", "0.1.0", False, "0.1.0"),
        ("v1.2.3-alpha.1", "1.2.3a1", True, "1.2.3-alpha.1"),
        ("v1.2.3-beta.2", "1.2.3b2", True, "1.2.3-beta.2"),
        ("v1.2.3-rc.3", "1.2.3rc3", True, "1.2.3-rc.3"),
    ],
)
def test_image_version(
    tag: str, project_version: str, expected: str, *, prerelease: bool
) -> None:
    """Accept matching project versions and preserve the prerelease image suffix."""
    assert image_version(tag, project_version, prerelease=prerelease) == expected


@pytest.mark.parametrize(
    ("tag", "project_version", "prerelease", "error"),
    [
        ("0.1.0", "0.1.0", False, "Use vX.Y.Z"),
        ("v0.1.01", "0.1.1", False, "Use vX.Y.Z"),
        ("v0.1.0+build", "0.1.0+build", False, "Use vX.Y.Z"),
        ("v0.1.0-rc.1\nlatest", "0.1.0rc1", True, "Use vX.Y.Z"),
        ("v0.1.0", "0.1.0", True, "prerelease setting"),
        ("v0.1.0-rc.1", "0.1.0rc1", False, "prerelease setting"),
        ("v0.2.0", "0.1.0", False, "project.version"),
        ("v0.1.0-rc.2", "0.1.0rc1", True, "project.version"),
    ],
)
def test_reject_inconsistent_release(
    tag: str, project_version: str, error: str, *, prerelease: bool
) -> None:
    """Fail before any image can be published for an invalid release."""
    with pytest.raises(ValueError, match=error):
        image_version(tag, project_version, prerelease=prerelease)
