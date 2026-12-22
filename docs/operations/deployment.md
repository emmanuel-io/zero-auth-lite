---
description: >-
  Deploy the self-hosted authentication server on a single node with SQLite, explicit workers, HTTPS, trusted proxies, secrets, and external rate limiting.
---

# Deployment

The application in `app/` is the ZeroAuthLite server: a lightweight, self-hosted
identity provider built with FastAPI and SQLite. Operators control its
configuration, secrets, mail transport, and deployment boundary.

## Deployment Model

ZeroAuthLite targets prototypes, internal applications, and nominal-load
deployments on a single node that do not require high availability.
Native deployment requires a POSIX operating system. Windows hosts must run the
server through WSL or the canonical container deployment.

The node owns application composition and runs outbox delivery, browser-session
cleanup, and OAuth2 cleanup as explicit side processes. SQLAlchemy stores all durable identity,
browser-session, and OAuth2 state.

Multiple application processes on the same node must use the same database,
settings, and signing material. Alembic must run once
before those processes start. Deploying ZeroAuthLite across multiple
application nodes requires coordination and failure-mode testing that the
project does not currently provide or claim to support.

Public identifiers are generated independently as UUIDv4 values. No shared
node allocation or clock coordination is required. `ZA_RUNTIME_DIR` remains
required for the POSIX bootstrap lock used to serialize initial setup.

For a systemd service, let systemd create the runtime directory with the
service user's ownership:

```ini
[Service]
RuntimeDirectory=zero-auth-lite
Environment=ZA_RUNTIME_DIR=/run/zero-auth-lite
```

This directory is ephemeral process state. Do not place it in the persistent
database volume.

Start with one native Uvicorn worker:

```bash
uv run uvicorn app.main:create_app --factory --workers 1 --no-access-log --no-proxy-headers
```

For Gunicorn, install the optional server dependencies and use the maintained
`uvicorn-worker` package:

```bash
uv sync --extra gunicorn
uv run gunicorn --workers 1 \
  --worker-class uvicorn_worker.UvicornWorker \
  --forwarded-allow-ips '' \
  --bind 0.0.0.0:8000 'app.main:create_app()'
```

The canonical Compose stack mounts its dedicated `zero_auth_runtime` volume
where bootstrap coordination needs it. It remains a single-web-worker
configuration.

Do not treat a fixed worker count as a deployment recommendation. SQLite allows
concurrent readers but serializes writes, so additional web workers can improve
independent read throughput while increasing writer contention. Increase the
count only after measuring the deployment's read/write mix and latency. Monitor
`DATABASE_BUSY`/`SQLITE_BUSY` responses, keep transactions short, and reduce
concurrency when the configured busy timeout is regularly exhausted.

## Direct Run

```bash
uv sync --all-groups
cp config/development.example.toml zero-auth-lite.toml
uv run alembic upgrade head
uv run uvicorn app.main:create_app --factory --reload --no-access-log --no-proxy-headers
```

In a second terminal, load the same environment and run durable event delivery:

```bash
uv run python -m app.notifications.worker
```

In two more terminals, load the same environment and run browser-session and
OAuth2 persistence cleanup:

```bash
uv run python -m app.browser_sessions.cleanup_worker
uv run python -m app.oauth2.cleanup_worker
```

Open:

- `http://localhost:8000/health/live`
- `http://localhost:8000/health/ready`
- `http://localhost:8000/api/docs`
- `http://localhost:8000/api/redocs`

### Serve a pre-generated OpenAPI document

Documentation defaults to on-demand generation in development and deployment.
To serve the schema from a file, set `ZA_APP__OPENAPI_ARTIFACT_DIR` to an
artifact directory. Generate the document using the same source, dependency
lock, and effective settings as the server. If the deployment uses a stripped
proxy prefix, set `ZA_APP__OPENAPI_ROOT_PATH` to that fixed ASGI root path and
configure the ASGI server for the same prefix.

```bash
export ZA_APP__OPENAPI_ARTIFACT_DIR="$PWD/openapi-artifacts"
uv run python -m scripts.export_openapi
uv run python -m scripts.export_openapi --check
```

Generate or run the check in the deployment build before mounting the directory
read-only in the web process. The check compares the complete document against
the canonical schema from the running source and settings. It catches schema
changes even when the project version and route paths are unchanged. The command
constructs the app without starting its lifespan.

The Docker image contains the same command. Run it as a one-shot container with
`--entrypoint python`, the target image, and `-m scripts.export_openapi`. Use the
same configuration and mount a writable artifact directory for generation.
Use the same image, configuration and artifact volume read-only for verification
and serving. For standalone installations, a separate invocation can read the
installation TOML or use settings with identical public schema inputs.

Swagger UI and ReDoc keep their default URLs. A missing artifact or a request
through a different root path returns a documentation-only `503`. Deployments
that serve the same process under multiple prefixes can keep the default
on-demand mode. Artifacts may contain the public issuer path and configured
cookie and header names. Review these fields before distributing the document.

- `http://localhost:8000/.well-known/oauth-authorization-server`
- `http://localhost:8000/.well-known/openid-configuration`

This opt-in profile aligns issuer, CORS, CSRF, links, and cookie policy with a
plain-HTTP localhost process. It is deliberately unsuitable for deployment.

## Standalone Docker Runtime

The `standalone` Docker target runs the identity provider with SQLite, one Uvicorn
process, and one combined worker. Published images support Linux AMD64 and ARM64.
See the [GHCR quickstart](https://github.com/emmanuel-io/zero-auth-lite#standalone-docker-quickstart).
To work from source, build the image from the repository root. You can run the
resulting image from any directory.

```bash
docker build -f docker/Dockerfile --target standalone -t zero-auth-lite:standalone .
docker run -d --name zero-auth-lite --stop-timeout 30 \
  -p 127.0.0.1:8000:8000 \
  --mount type=volume,src=zero-auth-lite-data,dst=/data \
  zero-auth-lite:standalone
```

Open `http://localhost:8000`. Use the `localhost` hostname so the browser's
origin matches the generated issuer, workflow links and host-only HTTP cookies.
Keep the published port bound to host loopback. The generated profile is for
local development with disposable identities. Anyone who can reach **Captured
mail** can read the captured messages and their ordinary account workflow links.
See [capture delivery and retention](outbox-worker.md) for mailbox limits.

Retrieve the initial operator email and password from a private terminal with
Docker access:

```bash
docker exec zero-auth-lite sed -n '/^operator_\(email\|password\) = /p' \
  /data/.zero-auth-lite/zero-auth-lite.toml
```

Sign in at `http://localhost:8000/login` to reach the operator console. The
password is stored in the private TOML and retrieved through Docker. Operator
invitations and password recovery require a private delivery channel such as
SMTP. To try the ordinary registration flow, register a separate
account at `http://localhost:8000/register`, open **Captured mail**, follow the
verification link, submit the form, and sign in with that account.

### Generated state and configuration precedence

The first start on empty storage writes `/data/.zero-auth-lite/zero-auth-lite.toml`
with mode `0600` in a `0700` directory. It contains the bootstrap credentials,
independent hash and workflow-token secrets, an Ed25519 key pair, and localhost
settings. If both existing bootstrap environment settings are supplied, the
generated TOML records those credentials. The initializer publishes the complete
file before running migrations. Keep the file together with
`/data/zero-auth-lite.db` in the same persistent volume. An interrupted startup
can reuse the file. If SQLite state exists and its standalone TOML is missing or
incomplete, restore the original configuration before trying again.

`ZA_CONFIG_FILE` selects an explicit file. A `zero-auth-lite.toml` in the working
directory also takes priority over automatic initialization. Environment-only
deployment settings use the existing validation with
`ZA_APP__ENVIRONMENT=deployment`. For a separate local configuration using
SMTP, mount your TOML read-only and use the existing SMTP settings. Within the
selected configuration, `ZA_*` environment settings take precedence over TOML,
then application defaults apply. Keep any external secret overrides stable
across container replacements. To switch the generated profile to SMTP with
environment overrides, set both `ZA_MAIL__PROVIDER=smtp` and
`ZA_UI__MAIL_READER_ENABLED=false`, and configure the SMTP connection.

The standalone image sets `ZA_DB_PATH=/data/zero-auth-lite.db` and
`ZA_RUNTIME_DIR=/run/zero-auth-lite`. These environment defaults take precedence
over TOML storage paths; override them with `docker run -e` to use different
writable locations. Every process receives the same settings inputs and
resolved paths. SQLite needs local persistent storage with POSIX locking. New
named volumes inherit UID/GID `10001` ownership from the image. Existing volumes
and bind mounts must already be writable by that identity; startup does not
change ownership.
The runtime directory is ephemeral and does not need its own persistent volume.

The standalone HTTP listener binds `0.0.0.0:8000` by default. `PORT` selects a
different internal port; `python -m app.standalone --port 8080` takes precedence
over `PORT`. Both accept ports 1 through 65535, subject to the runtime user's
bind permissions. Match Docker's port mapping to that internal port. Public
issuer, workflow links, and CSRF origins still describe the external URL.
The generated profile uses `http://localhost:8000` as that URL even if you
change the internal listener port. Use explicit settings for a different URL.

For deployments, supply a read-only TOML through `ZA_CONFIG_FILE` or use the
existing environment settings and select `deployment`. Configure the public
issuer, trusted hosts and origins, deployment secrets, and HTTPS termination
at your external proxy. Secure cookies, signing requirements, and
`ZA_APP__TRUSTED_PROXY_IPS` apply. Uvicorn's proxy rewriting stays disabled so
the application can evaluate the actual TCP peer. Keep the generated HTTP profile
on loopback.

On startup, the coordinator selects and validates settings, probes writable
storage and runtime directories, and runs `alembic upgrade head` before either
application process starts. The existing web lifespan performs first-operator
bootstrap before serving requests and skips it when users already exist. After
the first successful start, you can change the operator password through the
[self-service API](../reference/routes.md) and remove the two credential entries
from the TOML while keeping its `[bootstrap]` table. A startup or migration
failure exits nonzero.
Migrations run to completion without an arbitrary startup timeout; readiness
remains unavailable until initialization and web startup succeed.

When invoked as PID 1, the standalone command replaces itself with
[Tini](https://github.com/krallin/tini), which launches the coordinator, forwards
signals, and reaps orphans. The coordinator supervises its direct children
without restarting them. An unexpected exit from either web or worker,
including status zero, stops its sibling and fails the container. `SIGTERM`
and `SIGINT` request cooperative shutdown of both child process groups. They
share one outer deadline: the configured outbox shutdown timeout rounded up
to seconds, plus five seconds. Overdue processes and remaining group members
are killed, direct children are reaped, and a forced shutdown exits nonzero.
This also bounds a worker held open by a slow SMTP thread.

Allow Docker more time than that outer deadline; with the default settings:

```bash
docker stop --timeout 30 zero-auth-lite
docker start zero-auth-lite
```

The `/data` volume retains users, sessions, tokens, captured mail, and generated
configuration across restarts and container replacement. `/health/live` and
`/health/ready` retain their existing HTTP and migrated-database meanings; neither is a worker
heartbeat. Child-exit supervision and a real email workflow verify worker
operation. With a read-only container root, provide writable `/data`, a
`/run/zero-auth-lite` tmpfs owned by UID/GID `10001`, and a writable `/tmp`.

The standalone image defaults to `python -m app.standalone`. Both build targets
share dependency installation and application files. Building without `--target`
selects the `server` target, whose default command runs only the web server;
Compose uses this target for its separate process roles. Command overrides on
either image support `python -m app.workers`, the three independent worker
modules, and `alembic upgrade head`. There is no global entrypoint, so overriding
the command also skips standalone startup and its automatic migrations.

## Docker Compose

The Compose stack is for local development. For a first start, prepare bootstrap
credentials and secrets using the [installation guide](../getting-started/installation.md#local-compose-stack)
and select the copied configuration:

```bash
ZA_CONFIG_FILE=./zero-auth-lite.toml docker compose up --build
```

Compose starts:

- a one-shot Alembic migration using the same database volume
- FastAPI on `http://localhost:8000`
- a dedicated notification outbox worker
- a dedicated browser-session cleanup worker
- a dedicated OAuth2 persistence-cleanup worker
- Caddy on `https://auth.zero-auth-lite.localhost:8443`
- Mailpit through Caddy on `https://mailpit.localhost:8443`

Open the canonical HTTPS documentation surfaces at:

- Swagger UI: `https://auth.zero-auth-lite.localhost:8443/api/docs`
- ReDoc: `https://auth.zero-auth-lite.localhost:8443/api/redocs`
- OpenAPI JSON: `https://auth.zero-auth-lite.localhost:8443/api/docs/openapi.json`
- Mailpit: `https://mailpit.localhost:8443`

The backend is also exposed directly on the host loopback interface at
`http://localhost:8000`, but use the canonical HTTPS origin when exercising
browser sessions and secure cookies from Swagger UI. Follow the
[local certificate instructions](../getting-started/installation.md#local-https-certificates)
to trust Caddy's development certificate authority in your host and browser.

Compose gives Caddy the fixed internal address `172.30.0.10` and configures the
backend to trust forwarded source addresses only from that exact address. This
keeps the source metadata attached to browser sessions from accepting a forged
`X-Forwarded-For` header from a direct caller. If the Compose subnet or Caddy
address is changed, update `ZA_APP__TRUSTED_PROXY_IPS` to the same exact
`/32`; do not trust the whole container subnet.

The canonical launch commands disable Uvicorn's own proxy-header rewriting.
ZeroAuthLite must receive the direct TCP peer in `request.client` so
`ZA_APP__TRUSTED_PROXY_IPS` remains the single authority that decides whether
`Forwarded` or `X-Forwarded-For` may supply a source address. Apply the same
rule to custom ASGI launchers; do not enable a second proxy trust list there.

Mailpit also keeps its direct `http://localhost:8025` port for local tools and
diagnostics; the HTTPS subdomain is the canonical browser URL.

Compose mounts `config/full-server.example.toml` by default. Select another
host TOML file with `ZA_CONFIG_FILE`:

```bash
ZA_CONFIG_FILE=config/client-credentials.example.toml docker compose up --build
```

## Bootstrap The First Operator

For a direct run, export both variables before first startup against an empty
database:

```bash
export ZA_BOOTSTRAP__OPERATOR_EMAIL=operator@example.com
export ZA_BOOTSTRAP__OPERATOR_PASSWORD='Change-me-1!'
```

Compose mounts the application file selected by `ZA_CONFIG_FILE`; arbitrary
overrides exported by the host shell are not automatically copied into the
backend container. Create an ignored local TOML file, set both bootstrap
values, then select it explicitly:

```bash
cp config/full-server.example.toml zero-auth-lite.toml
# Edit the [bootstrap] table in zero-auth-lite.toml.
ZA_CONFIG_FILE=./zero-auth-lite.toml docker compose up --build
```

The bootstrap creates a new organization and one verified operator only when no users
exist. Organization names are display labels, so bootstrap never selects a preexisting
organization by name. Application workers serialize this check and creation through a
POSIX lock under `ZA_RUNTIME_DIR`; they must therefore share that runtime
directory as described above. Remove the two credentials from the TOML file
after the operator has been created. The backend, outbox worker, and both
cleanup workers receive the selected application configuration; only the
backend acts on bootstrap settings. The migration service receives
`ZA_DB_PATH` alone.

## Database Migrations

Apply the complete migration chain before starting application processes; see
the [migration runbook](migrations.md). Run cleanup and outbox dispatch outside
the web lifespan using the [browser-session cleanup](browser-session-cleanup.md),
[OAuth2 cleanup](oauth2-cleanup.md), and [outbox worker](outbox-worker.md)
runbooks.

A sessionless machine deployment must set `identity_workflow.registration_enabled=false`;
startup rejects public registration without a browser authentication mechanism.
This profile has no human principal capable of using the operator
client-administration API. Create its confidential clients with the local
[machine-client provisioning command](oauth2-client-provisioning.md). Machine
tokens remain unable to acquire operator roles.

## Supported Server Surface

- Browser-session mechanics: login, logout, session listing, session
  revocation, scoped logout, and CSRF token exposure.
- Email authentication workflows: email verification, password reset, and
  organization invitations through local SMTP-compatible delivery.
- Identity administration: organization-admin user management under
  `/api/v1/organization/users` and current organization metadata under `/api/v1/organization`.
- OAuth2 and OIDC: authorization code with PKCE, refresh tokens, client
  credentials, device code, revocation, introspection, discovery, JWKS, ID
  tokens, and UserInfo.
- Authorization: explicit roles, permissions, organization boundaries, OAuth2 scopes,
  and bearer principal resolution.

## Intentional Omissions

The local stack is not a deployment template. A commercial service still needs
external secret management, migrations, backup/restore, automated signing-key
rotation or an explicit operational procedure for the supported manual
rotation, monitoring, alerting, and any bot detection, fraud detection, WAF, or
edge-security controls required by its threat model. Request limiting must be
added at a trusted deployment boundary when the server is exposed to untrusted
traffic; see [security](security.md#request-limiting-and-edge-security).

High-availability multi-node deployment is intentionally outside the supported
scope.

SQLite is the only supported relational database for this server. SQLAlchemy
keeps persistence explicit and composable; its use does not imply compatibility
with other database engines.

ZeroAuthLite deliberately excludes SAML, SCIM, LDAP, social login, provider
federation, enterprise IAM administration, bot or fraud detection, built-in
request limiting, WAF or edge-security systems, and Kubernetes deployment
scaffolding.
