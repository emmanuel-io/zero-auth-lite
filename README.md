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
[Getting started](https://zero-auth-lite.emmanuel-io.com/getting-started/installation/) ·
[Live demo](https://zero-auth-lite-demo.emmanuel-io.com/)

The experimental [MCP Server](examples/mcp/embedded/README.md) is disabled
by default. The standalone image supports runtime activation through
`MCP_SERVER_ENABLED` and the existing OAuth administration interface.
The [disposable public demo](examples/mcp/embedded/README.md#disposable-public-demo)
can also provision the MCP clients and resource at startup on ephemeral SQLite.
[Dynamic registration](examples/mcp/embedded/README.md#optional-dynamic-client-registration)
is a separate opt-in for public MCP clients with approved callbacks.

## Standalone Docker quickstart

Once a stable image is available on GHCR, this command starts ZeroAuthLite from
any directory with Docker.

```bash
docker run -d --name zero-auth-lite --stop-timeout 30 \
  -p 127.0.0.1:8000:8000 \
  --mount type=volume,src=zero-auth-lite-data,dst=/data \
  ghcr.io/emmanuel-io/zero-auth-lite:latest
```

Use the exact image tag for a specific release or prerelease. To test before the
first image is published, [build the standalone target locally](docs/operations/deployment.md#standalone-docker-runtime).

Open [http://localhost:8000](http://localhost:8000). Use Docker access to retrieve
the initial operator credentials in a private terminal.

```bash
docker exec zero-auth-lite sed -n '/^operator_\(email\|password\) = /p' \
  /data/.zero-auth-lite/zero-auth-lite.toml
```

Keep the named volume when replacing the container. It holds the SQLite
database, the generated configuration, and the per-installation signing keys.
The quickstart uses localhost HTTP and a shared **Captured mail** reader for
disposable identities. For HTTPS deployments, supply explicit configuration and
consult the [deployment guide](docs/operations/deployment.md#generated-state-and-configuration-precedence).
For local development with Caddy and Mailpit, use the
[Docker Compose setup](docs/getting-started/installation.md#local-compose-stack).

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

Development uses Python 3.13.18 by default and requires a POSIX environment and
`uv`. Python 3.12 is the minimum supported version. Start with
[development setup](docs/development/setup.md) for native execution, checks,
coverage reports, and documentation builds. See the
[repository structure](docs/development/repository-structure.md) and
[contribution checklist](docs/development/documentation.md) before submitting a
pull request. Preserve the typed [OAuth2 routing contract](docs/development/oauth2-routing.md)
when changing protocol endpoints. The [release checklist](docs/development/releasing.md)
covers publishing and verifying the standalone image.

## License

[MIT](LICENSE), copyright Emmanuel Amadio.
