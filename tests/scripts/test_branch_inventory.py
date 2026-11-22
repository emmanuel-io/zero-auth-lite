"""Coverage inventory generation reads source and reports without importing tests."""

import csv
import io
import json
from pathlib import Path

import pytest
from scripts.check_branch_coverage import read_report

from scripts import branch_inventory


pytestmark = pytest.mark.unit


def test_inventory_records_locations_owners_candidates_and_blockers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A blocker remains a measured miss and an existing test remains unverified."""
    app = tmp_path / "app"
    app.mkdir()
    (app / "example.py").write_text(
        "def decide(value):\n    if value:\n        return 1\n    return 0\n"
    )
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_example.py").write_text(
        "from app import example\nraise RuntimeError('must not import')\n"
    )
    (tests / "coverage_blockers.json").write_text(
        json.dumps(
            {
                "blockers": [
                    {"source": "app/example.py", "line": 2, "destination": "exit"}
                ]
            }
        )
    )
    report = tmp_path / "coverage.xml"
    report.write_text(
        '<coverage branches-covered="0" branches-valid="2">'
        '<packages><package><classes><class filename="example.py"><lines>'
        '<line number="2" missing-branches="exit,4"/>'
        "</lines></class></classes></package></packages></coverage>"
    )
    monkeypatch.setattr(branch_inventory, "ROOT", tmp_path)
    branch_inventory.main([str(report)])
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert {row["destination"]: row["status"] for row in rows} == {
        "4": "existing scenario to verify",
        "exit": "unreachable under current invariants",
    }
    assert all(row["callable"] == "decide" for row in rows)
    assert all(row["candidate_tests"] == "tests/test_example.py" for row in rows)
    assert read_report(report).covered == 0


def test_module_level_branch_has_no_invented_function_owner(tmp_path: Path) -> None:
    """Top-level execution can be inventoried without pretending it is a function."""
    source = tmp_path / "module.py"
    source.write_text("if __name__ == '__main__':\n    main()\n")
    assert branch_inventory.owning_callable(source, 1) == "<module>"


@pytest.mark.parametrize(
    ("source", "area"),
    [
        ("api/v1/browser_sessions/router.py", "tests/routes/api/v1/sessions"),
        ("api/v1/oauth2_interactions/router.py", "tests/routes/api/v1/oauth2"),
        ("api/v1/me/profile.py", "tests/routes/api/v1/me"),
        ("api/v1/server/oauth2_clients/registry.py", "tests/routes/api/v1/server"),
        ("oauth2/authorization/router.py", "tests/routes/oauth2/authorization"),
        ("web/management/account.py", "tests/routes/management"),
        ("web/auth/login.py", "tests/routes/web"),
        ("oauth2/tokens/access.py", "tests/app/oauth2/tokens"),
    ],
)
def test_inventory_uses_public_route_ownership(source: str, area: str) -> None:
    """Keep generated navigation consistent with the project's test layout."""
    assert str(branch_inventory.owning_test_area(source)) == area
