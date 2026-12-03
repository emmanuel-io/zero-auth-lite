# ZeroAuthLite

**Authentication without the enterprise complexity.**

ZeroAuthLite is a lightweight, open-source, self-hosted identity provider built
with FastAPI and SQLite. It requires no external database or message broker.
It provides user management, browser sessions, OAuth2, and OpenID Connect in a
readable implementation you can inspect and operate.

**Early development:** APIs, configuration, and database schemas may change without
backward compatibility. Review the [maturity and security considerations](#project-maturity-and-security)
before deployment.

[![Quality](https://github.com/emmanuel-io/zero-auth-lite/actions/workflows/quality.yml/badge.svg)](https://github.com/emmanuel-io/zero-auth-lite/actions/workflows/quality.yml)
[![Documentation](https://github.com/emmanuel-io/zero-auth-lite/actions/workflows/docs.yml/badge.svg)](https://github.com/emmanuel-io/zero-auth-lite/actions/workflows/docs.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Website and documentation](https://zero-auth-lite.emmanuel-io.com/) ·
[Getting started](https://zero-auth-lite.emmanuel-io.com/getting-started/installation/)

## Why ZeroAuthLite?

- **Small infrastructure footprint:** SQLite persistence, with no external
  database or message broker dependency. Email workflows use SMTP or explicit
  local SQLite capture.
- **Developer control:** self-hosted authentication with explicit configuration,
  readable flows, and focused feature modules.
- **Standards-based integration:** OAuth2 grants and an OpenID Connect identity
  layer with documented protocol boundaries.
- **Understandable security decisions:** session, token, CSRF, and user lifecycle
  behavior remain visible in the implementation and documentation.

## Supported features

- **User lifecycle:** registration, invitations, email verification, password
  reset, profile updates, activation, deactivation, and account deletion.
- **Browser authentication:** login, logout, persistent sessions, CSRF protection,
  session inspection and revocation, and built-in authentication pages.
- **Authorization and administration:** operator and organization-admin roles,
  organization-scoped user administration, permissions, OAuth2 scopes, and
  browser-based management pages.
- **OAuth2:** authorization code with mandatory PKCE S256, client credentials,
  device code, refresh-token rotation, revocation, introspection, and
  authorization-server metadata.
- **OpenID Connect:** discovery, JWKS, signed ID tokens, and UserInfo.
- **Authentication email:** SMTP delivery or local SQLite capture through a
  persistent notification outbox and a separate worker, with an optional shared
  mail reader for disposable development identities.

Capabilities are configurable; see the [settings reference](docs/reference/settings.md)
and [route reference](docs/reference/routes.md) for the exact supported surface.

## Quick start with Docker Compose

This is a **local development stack**, including Caddy HTTPS and Mailpit for
email inspection. It is not a production deployment template; the supplied
configuration and signing keys are for local use only.

Prerequisites: Git, Docker with Compose, and OpenSSL to generate local secrets.
Use a POSIX shell; on Windows, use WSL.

```bash
git clone https://github.com/emmanuel-io/zero-auth-lite.git
cd zero-auth-lite
```

**Before starting**, follow the [Compose installation instructions](docs/getting-started/installation.md#local-compose-stack)
to prepare `zero-auth-lite.toml`, configure the first operator, and replace the
secret placeholders using the linked [initial configuration guide](docs/getting-started/configuration.md).
Then start the stack:

```bash
ZA_CONFIG_FILE=./zero-auth-lite.toml docker compose up --build
```

Compose runs database migrations and starts the server and all three workers.
Complete the [local HTTPS and certificate setup](docs/getting-started/installation.md#local-https-certificates),
then sign in at <https://auth.zero-auth-lite.localhost:8443/login>. The installation
guide covers local hostname resolution, bootstrap credential removal, and the
other service URLs. Continue with [your first OAuth2 client](docs/getting-started/first-client.md).

Stop with `docker compose down`; named volumes retain the database and Caddy
state. For direct Python execution, see [installation](docs/getting-started/installation.md)
and [development setup](docs/development/setup.md).

For a single container with the web server, combined worker, automatic migrations,
and SQLite persistence, use the explicit `python -m app.standalone` command from
the same image. It requires an existing valid configuration; see
[standalone Docker runtime](docs/operations/deployment.md#standalone-docker-runtime).
Capture mail and the shared anonymous reader can run without SMTP or Mailpit.

## Architecture

```mermaid
flowchart LR
    Browser[Browser] --> Proxy[Caddy / HTTPS]
    Client[OAuth2 / OIDC client] --> Proxy
    Proxy --> Server[FastAPI server]
    Server --> Database[(SQLite)]
    Workers[Notification and cleanup workers] --> Database
    Workers --> SMTP[SMTP / local Mailpit]
```

One application node owns identity, browser sessions, clients, and token state.
The server composes `/api/v1` application endpoints, `/oauth2` protocol endpoints,
issuer-derived discovery routes, and optional browser pages. Separate processes
deliver notifications and clean up expired state using the same SQLite database.
See [server composition](docs/development/composition.md) for implementation details.

## Intended use cases

- Prototypes and internal applications that need a self-hosted identity provider.
- Single-node deployments with nominal load and no high-availability requirement,
  after reviewing the operational and security requirements.
- Learning, testing, and adapting OAuth2, OpenID Connect, and authentication flows
  through executable code.

## Scope and limitations

SQLite is the only supported database. The supported architecture is a single
application node; high availability and multi-node operation are not guaranteed.

The project excludes SAML, SCIM, LDAP, social login, provider federation,
enterprise IAM administration, and Kubernetes deployment templates. The
OAuth2/OIDC subset excludes the password grant, implicit and hybrid flows,
dynamic client registration, PAR, JAR, DPoP, and token exchange. OpenID Connect
uses public subjects, Ed25519 signing, and the `openid`, `profile`, and `email`
scopes; it does not implement every OIDC feature.

## Project maturity and security

**Early-development software:** APIs, configuration, database schemas, and internal
interfaces may change without backward compatibility.

ZeroAuthLite does not claim production readiness, OAuth2 or OpenID Connect
certification, or independent security auditing. Internal tests are not external
certification or a security audit.

Deployments exposed to untrusted traffic **must enforce request rate limiting**
at a trusted reverse proxy, gateway, or equivalent boundary. The server has no
built-in request limiter. Operators also own TLS, secret management, signing-key
rotation, SMTP infrastructure, backups, and monitoring. Review
[deployment](docs/operations/deployment.md) and
[security](docs/operations/security.md) before exposing the server.

## Documentation

- [Installation](docs/getting-started/installation.md),
  [configuration](docs/getting-started/configuration.md), and
  [first OAuth2 client](docs/getting-started/first-client.md).
- [Authentication and authorization](docs/guides/authentication-and-authorization.md),
  [OAuth2 flows](docs/guides/oauth2-flows.md), and
  [OpenID Connect](docs/guides/openid-connect.md).
- [Operations](docs/operations/deployment.md): database, migrations, workers,
  signing keys, and security.
- Reference: [settings](docs/reference/settings.md),
  [routes](docs/reference/routes.md), and [errors](docs/reference/errors.md).

## Development and contribution

Development requires Python 3.12+, a POSIX environment, and `uv`. Start with
[development setup](docs/development/setup.md) for native execution, checks,
coverage reports, and documentation builds. See the
[repository structure](docs/development/repository-structure.md) and
[contribution checklist](docs/development/documentation.md) before submitting a
pull request. Preserve the typed [OAuth2 routing contract](docs/development/oauth2-routing.md)
when changing protocol endpoints.

## License

[MIT](LICENSE), copyright Emmanuel Amadio.
