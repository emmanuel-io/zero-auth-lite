"""Behavior of the exact, branch-only coverage gate."""

from pathlib import Path

import pytest
from scripts.check_branch_coverage import main, read_report


pytestmark = pytest.mark.unit
INVALID_REPORT_EXIT = 2


def write_report(tmp_path: Path, xml: str) -> Path:
    """Write an isolated report fixture without touching real coverage results."""
    path = tmp_path / "coverage.xml"
    path.write_text(xml)
    return path


def test_complete_branches_pass_with_uncovered_statements(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Statement misses do not fail the branch-only target."""
    path = write_report(
        tmp_path,
        '<coverage branches-covered="2" branches-valid="2" line-rate="0.5"/>',
    )
    assert main([str(path)]) == 0
    assert "2/2; missing: 0" in capsys.readouterr().out


def test_partial_branches_report_exact_locations_and_deficit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Count destinations, including function exits, without rounding to 100%."""
    path = write_report(
        tmp_path,
        '<coverage branches-covered="9998" branches-valid="10000">'
        '<packages><package><classes><class filename="example.py"><lines>'
        '<line number="7" missing-branches="exit,12"/>'
        "</lines></class></classes></package></packages></coverage>",
    )
    report = read_report(path)
    assert [(gap.line, gap.destination) for gap in report.gaps] == [
        (7, "exit"),
        (7, "12"),
    ]
    assert main([str(path)]) == 1
    output = capsys.readouterr().out
    assert "9998/10000; missing: 2" in output
    assert "example.py: 2 missing outcomes" in output


@pytest.mark.parametrize(
    "xml",
    [
        "",
        "<coverage>",
        "<unrelated/>",
        "<coverage/>",
        '<coverage branches-covered="0" branches-valid="0"/>',
        '<coverage branches-covered="-1" branches-valid="2"/>',
        '<coverage branches-covered="3" branches-valid="2"/>',
        '<coverage branches-covered="2.0" branches-valid="2"/>',
        '<coverage branches-covered="1" branches-valid="2"/>',
    ],
)
def test_invalid_or_incomplete_reports_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], xml: str
) -> None:
    """An invalid report cannot silently satisfy the coverage gate."""
    assert main([str(write_report(tmp_path, xml))]) == INVALID_REPORT_EXIT
    assert "Cannot check branch coverage:" in capsys.readouterr().out


def test_missing_report_is_an_error(tmp_path: Path) -> None:
    """A missing report differs from a valid report below the target."""
    assert main([str(tmp_path / "missing.xml")]) == INVALID_REPORT_EXIT


def test_default_report_path_is_relative_to_repository(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wrapper can check its normal report without supplying arguments."""
    monkeypatch.chdir(tmp_path)
    destination = tmp_path / "reports" / "coverage"
    destination.mkdir(parents=True)
    (destination / "coverage.xml").write_text(
        '<coverage branches-covered="2" branches-valid="2"/>'
    )
    assert main([]) == 0
