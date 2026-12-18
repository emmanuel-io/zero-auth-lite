---
description: >-
  Install ZeroAuthLite with Docker Compose or Python. Run the FastAPI authentication server, SQLite migrations, workers, and local HTTPS stack.
---

# Installation

ZeroAuthLite is a lightweight, self-hosted identity provider built with FastAPI
and SQLite. The runnable server lives under `app/`.

Use the [standalone Docker quickstart](../operations/deployment.md#standalone-docker-runtime)
for one container on localhost, [Docker Compose](#local-compose-stack) for the
local HTTPS stack, or run Python and the workers directly.

## Run The Server

Running the Python processes directly requires a POSIX operating system because
bootstrap operations use a POSIX file lock. Windows users should run the
commands in WSL or use the Docker Compose stack below.

Complete the [initial configuration](configuration.md) before starting an empty
server so that ZeroAuthLite can bootstrap its first operator.

```bash
uv sync --all-groups --all-extras
cp config/development.example.toml zero-auth-lite.toml
uv run alembic upgrade head
uv run uvicorn app.main:create_app --factory --reload --no-access-log --no-proxy-headers
```

Run these commands from the repository root and open
`http://localhost:8000`. The copied profile supplies the host-only, non-secure
cookies required by this direct HTTP development server; the application
defaults retain HTTPS-only cookie settings.

In another terminal from the same directory, start durable notification delivery:

```bash
uv run python -m app.notifications.worker
```

In two more terminals from the same directory, start browser-session and OAuth2
persistence cleanup:

```bash
uv run python -m app.browser_sessions.cleanup_worker
uv run python -m app.oauth2.cleanup_worker
```

Run exactly one instance of each continuous cleanup worker for the database. See
[browser-session cleanup](../operations/browser-session-cleanup.md) and
[OAuth2 cleanup](../operations/oauth2-cleanup.md) for one-shot scheduler and
deployment options.

Open Swagger UI at `http://localhost:8000/api/docs` or ReDoc at
`http://localhost:8000/api/redocs` to inspect the API.
The built-in browser UI is enabled by default. Opening a valid authorization
URL leads through `/login` and, when the client requires it, `/consent` before
returning to the registered callback.
The direct-run profile is intentionally HTTP-only and must not be used for a
deployed server. Compose keeps the local HTTPS cookie and issuer topology.

The server expects a migrated SQLAlchemy schema. Run the Alembic command again
after pulling a change that adds migrations.

## Database Migrations

Prepare the canonical database with:

```bash
uv run alembic upgrade head
```

## Local Compose Stack

This stack is for local development, not a production deployment template.
Install Git, Docker with Compose, and OpenSSL for secret generation. Run the
commands from the repository root in a POSIX shell (WSL on Windows).

```bash
git clone https://github.com/emmanuel-io/zero-auth-lite.git
cd zero-auth-lite
```

For a first Compose run, copy the HTTPS profile:

```bash
cp config/full-server.example.toml zero-auth-lite.toml
chmod 644 zero-auth-lite.toml
```

Before starting, follow [initial configuration](configuration.md) to set both
bootstrap credentials and replace all four secret placeholders in that file.
The file must be readable by the container's UID `10001`. Then select it explicitly:

```bash
ZA_CONFIG_FILE=./zero-auth-lite.toml docker compose up --build
```

This first runs an Alembic migration container, then starts FastAPI, the outbox
worker, both persistence-cleanup workers, Caddy, and Mailpit. Use Mailpit at
`https://mailpit.localhost:8443` to inspect verification and
password-reset messages.
The backend and application workers start only after the migration has completed
successfully. The backend bootstraps a verified operator on an empty user table;
remove the bootstrap email and password from the file after successful startup.

For the Compose HTTPS topology, open:

- Swagger UI: `https://auth.zero-auth-lite.localhost:8443/api/docs`
- Browser login: `https://auth.zero-auth-lite.localhost:8443/login`
- Management: `https://auth.zero-auth-lite.localhost:8443/management`
- ReDoc: `https://auth.zero-auth-lite.localhost:8443/api/redocs`
- OpenAPI JSON: `https://auth.zero-auth-lite.localhost:8443/api/docs/openapi.json`
- Mailpit: `https://mailpit.localhost:8443`

Prefer the HTTPS URLs for interactive browser-session calls because the local
profile uses secure cookies. Configure local certificate trust as described below.
Mailpit remains available directly at `http://localhost:8025` for local tooling.

### Local HTTPS certificates

Caddy uses its own local certificate authority; the container cannot install
that authority in your host or browser trust store. After Caddy has started,
copy its public root certificate to the host:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt /tmp/zero-auth-lite-caddy-root.crt
```

Import this certificate into your operating system's trusted root store. On
Debian or Ubuntu, for example:

```bash
sudo install -m 644 /tmp/zero-auth-lite-caddy-root.crt /usr/local/share/ca-certificates/zero-auth-lite-caddy.crt
sudo update-ca-certificates
```

For other hosts, use the operating system's certificate manager. If your browser
uses a separate certificate store, import the certificate there as a trusted
authority too, then restart the browser. Trust only the root from your own local
Caddy instance; do not copy its private key. Recreating the Caddy data volume
creates a new authority that must be trusted again.

On Linux, Chromium-based browsers and VS Code's integrated browser may also
need the root in the user's NSS certificate database. With `certutil` installed
(`sudo apt install libnss3-tools` on Ubuntu), import it into the existing database:

```bash
certutil -d "sql:$HOME/.local/share/pki/nssdb" -A -t 'C,,' \
  -n 'ZeroAuthLite local Caddy' -i /tmp/zero-auth-lite-caddy-root.crt
```

If `~/.pki/nssdb` already exists, use that database path instead. See
[Chromium's Linux certificate instructions](https://chromium.googlesource.com/chromium/src/+/master/docs/linux/cert_management.md)
for the applicable location. Fully quit and reopen the browser or VS Code after
importing the certificate; an open process may retain its previous trust state.

Ensure `auth.zero-auth-lite.localhost`, `api.zero-auth-lite.localhost`, and
`mailpit.localhost` resolve to `127.0.0.1`. If your resolver does not handle
`*.localhost`, add these names to the host machine's hosts file. Check readiness
with the copied CA certificate without disabling TLS verification:

```bash
curl --cacert /tmp/zero-auth-lite-caddy-root.crt https://auth.zero-auth-lite.localhost:8443/health/ready
```

Expect HTTP `200` once FastAPI is ready. A successful migration container exits
with status `0`; the backend and three application workers should remain running.
Inspect status with `docker compose ps --all`.

Stop the stack with `docker compose down`. Named volumes preserve the database
and certificates; `docker compose down --volumes` deletes that local state.

Continue with [your first OAuth2 client](first-client.md). For deployment and
persistence details, see [Deployment](../operations/deployment.md) and
[Database](../operations/database.md).
