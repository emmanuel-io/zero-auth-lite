# Branch coverage work

The supplied complete, passing suite produced a report with 1,363 of 1,846
branch outcomes covered: 483 misses across 113 application files. No tests or
coverage regeneration were run while implementing these additions, as requested.
The new scenarios and their coverage effect still need execution.

## Correct the measurement first

The existing `.coverage` database records impossible source locations in 127
application files. For example, `app/oauth2/authorization/code_exchange.py` has
283 lines but recorded execution at lines 1973–1992. Its post-database-await
validation paths are reported missing despite existing successful HTTP exchange
tests. A passing suite therefore does not establish that this report accurately
measured those scenarios.

The coverage configuration now names both `greenlet` and `thread`. SQLAlchemy's
async bridge uses greenlets, and aiosqlite uses threads. Coverage.py requires
explicit concurrency configuration for greenlet programs; see its
[configuration reference](https://coverage.readthedocs.io/en/latest/config.html#run-concurrency).
The next complete run must establish the corrected baseline. Existing reports
and raw coverage data have been preserved.

## Inventory and scenarios

`coverage_inventory.csv` records every reported missing source line and
destination, including function exits, together with its enclosing callable and
owning test area. Candidate tests come from static import references, explicit
module references, and matching public route areas. They are navigation hints;
they do not prove that a scenario covers a particular outcome. Indirect service
calls can have existing scenarios even when no direct candidate is found.

Each row is provisionally classified as an existing scenario to verify, a new
scenario required, or unreachable under current invariants. No row is marked
resolved merely because a test was added. Regenerate the inventory from each
new coverage report:

```bash
uv run python -m scripts.branch_inventory > tests/coverage_inventory.csv
```

Added scenarios address authorization consent and callback state, persisted code
binding and PKCE failures, real SQLite device polling transitions, introspection
privacy and claim binding, bearer identity validation, and refresh policy and
expiry failures. Further scenarios address client policy, browser continuation
errors, CSRF, lifecycle invariants, workflow-token derivation, notification
discard and retry behavior, settings, database failure translation, OpenAPI
normalization, bootstrap locks, worker signals and entrypoints, and SMTP errors.

## Blockers remain counted

`coverage_blockers.json` documents five outcomes that cannot occur through the
canonical flow under current settings or SQLite constraints. It explains the
specific invariant for each outcome. The inventory annotates them, but the
checker does not read that file or exempt any outcome. Reaching exactly 100%
requires separately authorized application changes to address those guards, or
evidence that the documented invariant does not hold. Do not bypass constraints,
fabricate impossible query results, or add coverage exclusions to reach the target.

## Gate and verification

`./scripts/check.sh branch-coverage` reads the existing XML and returns 0 only
when its nonzero branch totals are exactly equal. It returns 1 for missing
outcomes, printing the exact deficit and affected files, or 2 for an absent or
invalid report. Statement coverage has no effect on the result.

Checker and inventory tests are under `tests/scripts/`. They include complete,
partial, empty, missing, and malformed reports. They have been added but have not
been executed. Ruff and syntax inspection are separate from test execution;
neither establishes passing tests or 100% branch coverage.
