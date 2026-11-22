"""Check branch outcomes without imposing a statement-coverage threshold."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from xml.etree.ElementTree import ParseError, XMLPullParser


DEFAULT_REPORT = Path("reports/coverage/coverage.xml")


@dataclass(frozen=True)
class BranchGap:
    """One unexecuted destination recorded by coverage.py."""

    filename: str
    line: int
    destination: str


@dataclass(frozen=True)
class BranchReport:
    """Exact branch totals and source locations from a Cobertura report."""

    covered: int
    total: int
    gaps: tuple[BranchGap, ...]


def read_report(path: Path) -> BranchReport:
    """Read a complete local coverage report, rejecting invalid branch metrics."""
    parser = XMLPullParser(events=("start", "end"))
    parser.feed(path.read_bytes())
    parser.close()
    root = next(element for event, element in parser.read_events() if event == "start")
    if root.tag != "coverage":
        msg = "Expected a coverage XML root element."
        raise ValueError(msg)
    try:
        covered = int(root.attrib["branches-covered"])
        total = int(root.attrib["branches-valid"])
    except (KeyError, ValueError) as exc:
        msg = "Report must contain integer branches-covered and branches-valid."
        raise ValueError(msg) from exc
    if total <= 0 or not 0 <= covered <= total:
        msg = "Branch totals must satisfy 0 <= covered <= total and total > 0."
        raise ValueError(msg)
    gaps = tuple(
        BranchGap(item.attrib["filename"], int(line.attrib["number"]), destination)
        for item in root.findall(".//class")
        for line in item.findall("./lines/line")
        for destination in line.get("missing-branches", "").split(",")
        if destination
    )
    if len(gaps) != total - covered:
        msg = "Missing branch locations do not match the report's branch totals."
        raise ValueError(msg)
    return BranchReport(covered=covered, total=total, gaps=gaps)


def main(argv: list[str] | None = None) -> int:
    """Check an existing report without executing tests or rewriting artifacts."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    try:
        report = read_report(args.report)
    except (OSError, ParseError, ValueError, KeyError, StopIteration) as exc:
        print(f"Cannot check branch coverage: {exc}")
        return 2
    missing = report.total - report.covered
    print(f"Branch coverage: {report.covered}/{report.total}; missing: {missing}")
    counts = Counter(gap.filename for gap in report.gaps)
    for filename, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        print(f"  {filename}: {count} missing outcomes")
    return int(bool(missing))


if __name__ == "__main__":
    raise SystemExit(main())
