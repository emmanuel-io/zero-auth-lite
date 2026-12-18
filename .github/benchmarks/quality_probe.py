"""Record test identities, outcomes, SQLite file ownership, and report times."""

import atexit
import functools
import json
import os
import sys
import time
from pathlib import Path

from coverage import Coverage


worker = os.environ.get("PYTEST_XDIST_WORKER", "controller")
reports = {}
collections = {}
outcomes = []
sqlite_files = set()


def pytest_configure(config):
    """Measure report generation without changing pytest-cov configuration."""
    if worker == "controller":
        for name in ("report", "html_report", "lcov_report", "xml_report"):
            method = getattr(Coverage, name)
            setattr(Coverage, name, timed_report(name, method))
    sys.addaudithook(record_sqlite_file)


def timed_report(name, method):
    """Record each report's elapsed time while preserving its result."""
    @functools.wraps(method)
    def measured(*args, **kwargs):
        start = time.perf_counter()
        try:
            return method(*args, **kwargs)
        finally:
            reports.setdefault(name, []).append(time.perf_counter() - start)

    return measured


def record_sqlite_file(event, values):
    """Record application database paths without retaining their contents."""
    if event == "sqlite3.connect":
        path = os.fsdecode(values[0])
        if path not in {"", ":memory:"} and not Path(path).name.startswith(".coverage"):
            sqlite_files.add(os.path.abspath(path))


def pytest_collection_finish(session):
    """Record the collection for serial or local worker execution."""
    collections[worker] = [item.nodeid for item in session.items]


def pytest_xdist_node_collection_finished(node, ids):
    """Record the exact collection received from each worker."""
    collections[node.gateway.id] = ids


def pytest_runtest_logreport(report):
    """Record the outcome of every setup, call, and teardown on the controller."""
    if worker == "controller":
        outcomes.append((report.nodeid, report.when, report.outcome))


def pytest_sessionfinish(session):
    """Flush worker observations before xdist shuts the worker down."""
    if worker != "controller":
        write_observations()


@atexit.register
def write_controller_observations():
    """Write the controller report timings after pytest finishes reporting."""
    if worker == "controller":
        write_observations()


def write_observations():
    """Keep the original test outcomes and report timing outside the checkout."""
    destination = Path(os.environ["AUDIT_RESULTS"])
    data = {"collections": collections, "outcomes": outcomes, "sqlite_files": sorted(sqlite_files)}
    (destination / f"{worker}.json").write_text(json.dumps(data))
    if worker == "controller":
        (destination / "reporting.json").write_text(json.dumps(reports, indent=2))
