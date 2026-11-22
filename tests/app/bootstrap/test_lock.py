"""Bootstrap lock acquisition and filesystem failure behavior."""

from pathlib import Path
from unittest.mock import Mock

import pytest
from app.bootstrap.lock import serialized_bootstrap

from app.bootstrap import lock


pytestmark = pytest.mark.unit


@pytest.mark.parametrize("failure", ["mkdir", "not-directory", "open", "acquire"])
def test_bootstrap_lock_failures_are_actionable_and_release_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """Fail startup explicitly when its process-serialization boundary is unusable."""
    directory = tmp_path / "bootstrap"
    if failure == "mkdir":
        monkeypatch.setattr(Path, "mkdir", Mock(side_effect=OSError))
    if failure == "not-directory":
        monkeypatch.setattr(Path, "is_dir", Mock(return_value=False))
    if failure == "open":
        monkeypatch.setattr(Path, "open", Mock(side_effect=OSError))
    if failure == "acquire":
        monkeypatch.setattr(lock.fcntl, "flock", Mock(side_effect=OSError))
    entered = Mock()
    with (
        pytest.raises(RuntimeError, match=r"Cannot|not a directory"),
        serialized_bootstrap(directory),
    ):
        entered()
    entered.assert_not_called()


def test_lock_is_released_when_bootstrap_body_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed bootstrap does not retain the process lock."""
    flock = Mock()
    monkeypatch.setattr(lock.fcntl, "flock", flock)
    with pytest.raises(LookupError), serialized_bootstrap(tmp_path):
        raise LookupError
    assert [call.args[1] for call in flock.call_args_list] == [
        lock.fcntl.LOCK_EX,
        lock.fcntl.LOCK_UN,
    ]
