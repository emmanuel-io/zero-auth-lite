"""Map uncovered branch destinations to their source owner and candidate tests."""

from __future__ import annotations

import argparse
import ast
import csv
import json
import sys
from pathlib import Path

from scripts.check_branch_coverage import DEFAULT_REPORT, read_report


ROOT = Path(__file__).resolve().parents[1]


def recorded_blockers() -> set[tuple[str, int, str]]:
    """Read documented impossibilities without excluding them from the gate."""
    data = json.loads((ROOT / "tests" / "coverage_blockers.json").read_text())
    return {
        (item["source"], item["line"], item["destination"]) for item in data["blockers"]
    }


def test_references() -> dict[Path, set[str]]:
    """Read test sources for navigation, without importing or executing tests."""
    references = {}
    for path in sorted((ROOT / "tests").rglob("test_*.py")):
        modules = set()
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                modules.add(node.module)
                modules.update(f"{node.module}.{alias.name}" for alias in node.names)
            elif (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and node.value.startswith("app.")
            ):
                modules.add(node.value)
        references[path.relative_to(ROOT)] = modules
    return references


def owning_callable(source: Path, line: int) -> str:
    """Find the narrowest function enclosing a missing source branch."""
    functions = [
        node
        for node in ast.walk(ast.parse(source.read_text()))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.lineno <= line <= (node.end_lineno or node.lineno)
    ]
    return (
        min(functions, key=lambda node: (node.end_lineno or 0) - node.lineno).name
        if functions
        else "<module>"
    )


def owning_test_area(filename: str) -> Path:
    """Map HTTP ownership to public URLs and other code to its feature tests."""
    route_areas = {
        "api/v1/browser_sessions/": "tests/routes/api/v1/sessions",
        "api/v1/oauth2_interactions/": "tests/routes/api/v1/oauth2",
        "web/management/": "tests/routes/management",
        "web/": "tests/routes/web",
    }
    for prefix, area in route_areas.items():
        if filename.startswith(prefix):
            return Path(area)
    if filename.startswith("api/v1/"):
        return Path("tests/routes").joinpath(*Path(filename).parts[:3])
    if filename.startswith("oauth2/") and Path(filename).name == "router.py":
        return Path("tests/routes") / Path(filename).parent
    return Path("tests/app") / Path(filename).parent


def main(argv: list[str] | None = None) -> None:
    """Write a reproducible CSV inventory to stdout from the current report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", nargs="?", type=Path, default=DEFAULT_REPORT)
    args = parser.parse_args(argv)
    report = read_report(args.report)
    references = test_references()
    blockers = recorded_blockers()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(
        (
            "source",
            "line",
            "destination",
            "callable",
            "status",
            "test_area",
            "candidate_tests",
        )
    )
    for gap in sorted(
        report.gaps, key=lambda item: (item.filename, item.line, item.destination)
    ):
        source = Path("app") / gap.filename
        owner = owning_callable(ROOT / source, gap.line)
        module = str(source.with_suffix("")).replace("/", ".")
        area = owning_test_area(gap.filename)
        candidates = [
            str(path)
            for path, modules in references.items()
            if any(name == module or name.startswith(f"{module}.") for name in modules)
            or (str(area).startswith("tests/routes/") and path.is_relative_to(area))
        ]
        status = (
            "existing scenario to verify" if candidates else "new scenario required"
        )
        if (str(source), gap.line, gap.destination) in blockers:
            status = "unreachable under current invariants"
        writer.writerow(
            (
                str(source),
                gap.line,
                gap.destination,
                owner,
                status,
                str(area),
                ";".join(candidates),
            )
        )


if __name__ == "__main__":
    main()
