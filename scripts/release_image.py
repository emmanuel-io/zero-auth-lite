"""Validate the GitHub release tag against the canonical Python project version."""

import json
import os
import re
import tomllib
from pathlib import Path


TAG_PATTERN = re.compile(
    r"v(?P<base>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-(?P<stage>alpha|beta|rc)\.(?P<number>0|[1-9][0-9]*))?"
)
PYTHON_STAGE = {"alpha": "a", "beta": "b", "rc": "rc"}
MAX_GIT_TAG_LENGTH = 129  # Registry tag limit plus the Git tag's v prefix.


def image_version(tag: str, project_version: str, *, prerelease: bool) -> str:
    """Convert a matching stable or prerelease Git tag to an OCI image tag."""
    match = TAG_PATTERN.fullmatch(tag)
    if match is None or len(tag) > MAX_GIT_TAG_LENGTH:
        msg = "Use vX.Y.Z or vX.Y.Z-{alpha,beta,rc}.N for release tags."
        raise ValueError(msg)

    stage = match["stage"]
    if prerelease != (stage is not None):
        msg = "The GitHub prerelease setting must agree with the release tag."
        raise ValueError(msg)

    expected = match["base"]
    if stage is not None:
        expected += PYTHON_STAGE[stage] + match["number"]
    if project_version != expected:
        msg = f"Set project.version = {expected!r} in pyproject.toml for this tag."
        raise ValueError(msg)
    return tag[1:]


def main() -> None:
    """Write the validated image version to this workflow step's outputs."""
    release = json.loads(
        Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8")
    )["release"]
    with Path("pyproject.toml").open("rb") as stream:
        project_version = tomllib.load(stream)["project"]["version"]
    try:
        version = image_version(
            release["tag_name"], project_version, prerelease=release["prerelease"]
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        print(f"version={version}", file=output)


if __name__ == "__main__":
    main()
