"""Export repository-relative executed lines and arcs from merged coverage."""

import json
import os
from pathlib import Path

from coverage import CoverageData


destination = Path(os.environ["AUDIT_RESULTS"])
coverage = CoverageData(basename=os.environ["COVERAGE_FILE"])
coverage.read()
if not coverage.has_arcs():
    raise RuntimeError("Branch coverage data is missing")
root = Path.cwd()
inventory = {}
for measured in sorted(coverage.measured_files()):
    path = Path(measured).resolve()
    if path.is_relative_to(root / "app"):
        inventory[str(path.relative_to(root))] = {
            "lines": sorted(coverage.lines(measured) or ()),
            "arcs": sorted(coverage.arcs(measured) or ()),
        }
if not inventory:
    raise RuntimeError("Application coverage data is missing")
(destination / "coverage-inventory.json").write_text(json.dumps(inventory))
