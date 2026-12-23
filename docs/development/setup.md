---
description: >-
  Set up Python and uv for ZeroAuthLite development, run quality checks and tests, and start the canonical FastAPI server with explicit workers.
---

# Development Setup

ZeroAuthLite defaults to Python 3.13.18 for development and standalone containers.
The minimum supported version is Python 3.12. Set `UV_PYTHON=3.12` in your
development shell to select that version for `uv` commands.

```bash
uv sync --all-groups --all-extras
```

Run the project checks through the maintained wrapper:

```bash
./scripts/check.sh test
./scripts/check.sh coverage
./scripts/check.sh ruff
./scripts/check.sh mypy
./scripts/check.sh ty
./scripts/check.sh format
```

The GitHub Quality workflow runs on pull requests and pushes to `main`. It
checks Ruff linting and formatting, runs mypy, and executes the test suite on
Python 3.12, 3.13, and 3.14.
The Documentation workflow separately checks executable snippets and builds
the documentation with strict validation.

Tests should verify observable authentication and authorization behavior rather
than implementation details. Before changing a feature boundary, read the
[repository structure](repository-structure.md), the relevant architecture
decisions, and the matching project skill under `.agents/skills/`.

Direct equivalents for the main checks are:

```bash
uv run pytest
uv run ruff check app tests scripts
uv run mypy --explicit-package-bases app
uv run ty check app
```

### Test boundaries

Start with the smallest boundary that exercises the behavior.

- Use unit tests in `tests/app/` for functions, schemas, and service or
  router behavior that can be called directly. Use concrete values and
  narrow doubles for external I/O, fault injection, or explicit
  collaboration checks.
- Use `isolated_session_factory` in persistence and service tests that
  need real transactions. Use `db_session` when one session is enough.
  Each case owns a file-backed SQLite database and engine. The empty ORM
  schema is built once per pytest worker and copied after the template
  engine closes. Seed only the rows the test needs.
- Use `tests/routes/` for public HTTP behavior. Each case gets a fresh
  app with the real lifespan, an isolated copy of a migrated database,
  and a fresh HTTPX client. The lifespan closes the engine. Use
  `browser_client_factory` for separate cookie jars within a case.
  The narrower feature app fixture supports custom test routes and
  request dependencies against the service database.
- Use contract tests for route composition and generated OpenAPI.
  Read-only schema checks can share a module-scoped app for one
  configuration profile. Create a fresh app when a test changes settings,
  routes, overrides, or application state.
- Keep dedicated lifecycle, migration, worker, and concurrency tests
  on the resources whose behavior they verify, including fresh migration,
  subprocesses, loopback SMTP, and independent SQLite connections.
  Security regressions belong at the boundary that applies the policy.

Use pytest's `monkeypatch` for temporary state and keep FastAPI dependency
overrides on a test-owned app. Fixed seed credentials can share a
worker-local password hash. Tests of password creation, upgrades, and
verification exercise the relevant application path.

Run a focused family or marker locally. Use four workers for the same
parallel setup as the Quality workflow.

```bash
uv run pytest --no-cov tests/app/identity/services/
uv run pytest --no-cov -m contract
uv run pytest --no-cov tests/routes/oauth2/
uv run pytest --no-cov -n 2 tests/routes/api/v1/sessions/
./scripts/check.sh ruff
uv run ruff format --check app tests scripts
./scripts/check.sh mypy
PYTEST_ADDOPTS="-n 4" ./scripts/check.sh test
```

### Coverage reports

The default pytest run measures application lines and branches in the pytest
processes and in Python subprocesses, including the standalone web and worker
processes. Coverage.py saves data per process, including when Uvicorn re-raises
SIGTERM after graceful shutdown, and pytest-cov combines it before reporting.
The same configuration applies to the four-worker GitHub Quality run.

`./scripts/check.sh coverage` runs the full suite with branch coverage, writes
LCOV data to `reports/coverage/coverage.lcov`, and builds two HTML reports:

- Standard coverage.py HTML: `reports/coverage/html/index.html`
- Interactive lcoview HTML: `reports/coverage/lcoview/index.html`

Open either report locally:

```bash
uv run python -m webbrowser reports/coverage/html/index.html
uv run python -m webbrowser reports/coverage/lcoview/index.html
```

The coverage wrapper requires Docker to build and run the dedicated `lcoview`
image, which contains its own Node.js runtime. The Python environment, regular
test command, and CI do not require Node or npm.

## Local Debugging

For day-to-day development, run FastAPI and its workers directly from the
console. This keeps reloads, breakpoints, tracebacks, and database inspection
close to the code being changed. Mailpit can remain isolated in a container:

```bash
docker run -d \
  --name mailpit \
  -p 127.0.0.1:1025:1025 \
  -p 127.0.0.1:8025:8025 \
  axllent/mailpit
```

Create the ignored development configuration from its versioned example. It
already points SMTP delivery at `localhost:1025`:

```bash
cp config/development.example.toml zero-auth-lite.toml
```

Every ZeroAuthLite process started from the project directory reads this file.
The development profile sets `app.log_level = "DEBUG"`. ZeroAuthLite writes
application logs to the process console (`stdout`); it does not send logs to
syslog itself. A process supervisor or container runtime may capture and
forward that console stream independently.

Before the first startup against an empty database, follow
[operator bootstrap](../getting-started/configuration.md#bootstrap-the-first-operator)
to export both operator credentials. Remove them from the environment after the
operator has been created. Native development uses local-only secrets and HTTP
cookies; see [initial configuration](../getting-started/configuration.md).

Run the migration and application in one terminal:

```bash
uv run alembic upgrade head
uv run uvicorn app.main:create_app --factory --reload --no-access-log --no-proxy-headers
```

Run both commands from the repository root so `zero-auth-lite.toml` is loaded,
then use `http://localhost:8000` as the browser origin. If the server starts
without this direct-run profile, the HTTPS cookie defaults prevent login over
plain HTTP. The profile also trusts `http://127.0.0.1:8000` for direct debugging;
do not switch hostnames between loading and submitting one form.

Run durable notification delivery in another terminal so verification,
invitation, and password-reset messages reach Mailpit:

```bash
uv run python -m app.notifications.worker
```

Run browser-session and OAuth2 persistence cleanup in two more terminals so
terminal authentication state is removed outside the FastAPI process:

```bash
uv run python -m app.browser_sessions.cleanup_worker
uv run python -m app.oauth2.cleanup_worker
```

Run exactly one instance of each continuous cleanup worker for the development
database. The [browser-session cleanup](../operations/browser-session-cleanup.md)
and [OAuth2 cleanup](../operations/oauth2-cleanup.md) runbooks also document
one-shot execution for scheduled deployments.

Open the built-in authentication UI at `http://localhost:8000/login` and
Mailpit at `http://localhost:8025`. Stop the Mailpit container with
`docker stop mailpit`; a stopped container can be reused with
`docker start mailpit`.

Use the full Compose stack when checking the complete local topology rather
than debugging one Python process. It exercises Caddy, HTTPS, secure cookies,
the canonical `auth.zero-auth-lite.localhost` origin, migrations, workers, and
Mailpit together. Follow the [Compose installation](../getting-started/installation.md#local-compose-stack)
to prepare a full-server HTTPS configuration with operator credentials and
secrets, then select that file with `ZA_CONFIG_FILE`.

Do not pass the direct HTTP `zero-auth-lite.toml` created above to Compose; its
issuer, cookie, and CSRF settings describe a different browser origin. Keep a
separate copy of each profile when switching development workflows.

The two workflows serve different purposes: direct console processes are the
recommended development loop, while Compose is the integration check for
proxy, origin, cookie, and multi-process behavior. Do not open the direct HTTP
server with the Compose HTTPS origin, or the Compose server with the direct
HTTP origin; their cookie and CSRF settings intentionally differ.

## Documentation

Serve the documentation site with live reload:

```bash
uv sync --frozen --group docs
uv run --group docs zensical serve
```

Open `http://127.0.0.1:8008` for the documentation preview.

Run the strict documentation checks before contributing a documentation
change:

```bash
uv run --group docs pytest --no-cov tests/docs
uv run --group docs zensical build --strict
```

Use the [documentation and contribution checklist](documentation.md) when a
change affects the public contract or the canonical server documentation.
