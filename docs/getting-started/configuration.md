---
description: >-
  Configure ZeroAuthLite with TOML profiles and environment variables, bootstrap the first operator, and set issuer URLs, secrets, and SQLite storage.
---

# Initial Configuration

The [standalone Docker quickstart](../operations/deployment.md#standalone-docker-runtime)
generates local settings and the first operator on an empty volume. Use this
guide for Compose, direct Python execution, or an explicitly configured deployment.

ZeroAuthLite loads the optional `zero-auth-lite.toml` file from its working directory
and then applies `ZA_*` environment overrides. Set `ZA_CONFIG_FILE` to select a
different file; an explicitly selected file must exist. The committed examples
provide coherent issuer, CORS, CSRF, cookie, and database defaults for local
use. The `config/` catalog contains three supported profiles:

- `full-server.example.toml` enables the complete server and is the Compose
  default;
- `development.example.toml` adapts that complete server to direct local HTTP;
- `client-credentials.example.toml` enables only the Client Credentials OAuth2
  grant and disables browser sessions, identity-workflow presentation, the
  browser-facing JSON transport, and mail delivery.

The full-server and development profiles list every setting. Commented values
show the application defaults; active values define the topology or mark
secrets that must be replaced. See the
[settings reference](../reference/settings.md) for detailed precedence,
constraints, and security requirements.

## Bootstrap The First Operator

For a direct run, export both variables before the first application startup
against an empty database:

```bash
export ZA_BOOTSTRAP__OPERATOR_EMAIL=operator@example.com
export ZA_BOOTSTRAP__OPERATOR_PASSWORD='Change-me-1!'
```

For Compose, copy the example TOML file and set both values in its `[bootstrap]`
table:

```bash
cp config/full-server.example.toml zero-auth-lite.toml
# Edit [bootstrap] and replace the four hash-secret placeholders (see below).
ZA_CONFIG_FILE=./zero-auth-lite.toml docker compose up --build
```

Host-shell overrides are not automatically passed into the Compose backend.
The bootstrap creates a new organization and one verified operator only when no
users exist. Remove both credentials from the TOML file after the operator has
been created.

Choose a unique operator password of 8–1024 characters, with uppercase,
lowercase, a digit, and a special character. The bootstrap operator is also an
administrator of its newly created organization. Bootstrap does not add an
operator when users already exist, even if none is an operator.

The Compose image runs as UID/GID `10001:10001`. The mounted configuration must
be readable by that user. For a local development file, `chmod 644 zero-auth-lite.toml`
provides read access; keep it out of source control and use local credentials only.
Keep selecting this same file on later starts with `ZA_CONFIG_FILE`.

## Secrets and signing keys

Before the first Compose start, replace all four active secret placeholders in
the copied full-server profile. Generate an independent value for each setting:

```bash
openssl rand -hex 32
```

| TOML setting | Purpose |
| --- | --- |
| `browser_session.hash_secret` | Session lookup and session metadata hashes. |
| `oauth2.authorization_code_hash_secret` | Authorization code and browser transaction hashes. |
| `oauth2.token_hash_secret` | Persisted access, refresh, and device-token lookup hashes. |
| `identity_workflow.workflow_tokens.derivation_secret` | Reproducible workflow links for notification retries. |

Store the generated values in `zero-auth-lite.toml`, which is ignored by Git.
Do not regenerate them on every restart: changing secrets affects persisted
sessions, tokens, and outstanding email links. The direct HTTP development
profile instead inherits development-only secrets; neither profile is suitable
for deployment as supplied.

The full-server profile inherits the built-in development Ed25519 key pair for
local use. Before exposing a deployed server, configure your own base64-encoded
raw Ed25519 private and public keys and a unique `oauth2.signing_key_id`, replace
development secrets, and set `app.environment = "deployment"`. Deployment mode
also requires a non-local HTTPS topology, restrictive trusted hosts, and
TLS-protected SMTP with an explicit sender. See
[signing keys](../operations/signing-keys.md) and
[security](../operations/security.md) for the complete requirements.

## Persistence

SQLAlchemy stores all durable authentication state. The direct-run profile can
use a local SQLite database explicitly:

```bash
export ZA_DB_PATH=./data/zero-auth-lite.db
```

`ZA_DB_PATH` is a filesystem path, not a SQLAlchemy URL. ZeroAuthLite is
intentionally SQLite-only and constructs the asynchronous SQLite URL itself.

Run `uv run alembic upgrade head` before starting a direct server. Compose runs
the migration service automatically. Continue with the
[installation](installation.md) or register [your first client](first-client.md).
