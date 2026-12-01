---
title: Lightweight self-hosted identity provider
description: A lightweight, open-source identity provider built with FastAPI and SQLite. Install and operate self-hosted authentication with OAuth2 and OpenID Connect.
---

# ZeroAuthLite

**Authentication without the enterprise complexity.**

ZeroAuthLite is a lightweight, open-source, self-hosted identity provider built
with FastAPI and SQLite. It manages users, browser sessions, OAuth2 clients, and
tokens, with OpenID Connect for client login identity. The implementation keeps
authentication flows and security boundaries readable, with no external database
or message broker dependency. Authentication email uses SMTP infrastructure you
provide or explicit local SQLite capture.

MIT licensed · Early development · Single-node architecture

APIs, configuration, and database schemas may change without backward
compatibility. Review the [status and boundaries](#status-and-boundaries) before
choosing a deployment.

[Get started](getting-started/installation.md){ .md-button .md-button--primary }
[View on GitHub](https://github.com/emmanuel-io/zero-auth-lite){ .md-button }

Then follow [Your first OAuth2 client](getting-started/first-client.md) to work
through login, PKCE, callbacks, and token exchange.

<div class="grid cards" markdown>

- **SQLite-first:** No external database required.
- **OAuth2 and OpenID Connect:** Standards-based integration within the
  [documented protocol scope](guides/oauth2-flows.md#supported-subset).
- **Self-hosted:** Control over identity infrastructure and configuration.
- **Developer-first:** Readable implementation and explicit architectural decisions.

</div>

## Getting started

Install the server, configure the first operator and secrets, then integrate a
client. Follow these pages in order:

1. [Installation](getting-started/installation.md): local Docker Compose or direct
   Python execution, migrations, workers, and local HTTPS.
2. [Initial configuration](getting-started/configuration.md): TOML profiles,
   operator bootstrap, secrets, and persistence.
3. [First OAuth2 client](getting-started/first-client.md): register a client and
   exercise authorization code with PKCE and OpenID Connect.

## Guides

Use [users and organizations](guides/users-and-organizations.md) for identity
lifecycle and administration, [browser sessions and CSRF](guides/sessions-and-csrf.md)
for cookie-based authentication, and the [built-in UI](guides/builtin-authentication-ui.md)
or [external UI](guides/external-authentication-ui.md) guides for browser integration.

The [OAuth2 flows](guides/oauth2-flows.md) guide covers authorization code with
mandatory PKCE S256, client credentials, device code, refresh tokens, revocation,
and introspection. [OpenID Connect](guides/openid-connect.md) explains discovery,
JWKS, ID tokens, and UserInfo. Begin with
[authentication and authorization](guides/authentication-and-authorization.md)
if these concepts are new to you.

## Operations

Start with [deployment](operations/deployment.md) for the single-node runtime
model. Then configure the [database](operations/database.md),
[migrations](operations/migrations.md), [workers](operations/outbox-worker.md),
[browser-session cleanup](operations/browser-session-cleanup.md), and
[OAuth2 cleanup](operations/oauth2-cleanup.md). Plan
[signing-key rotation](operations/signing-keys.md), [backups](operations/backups.md),
[logging](operations/logging.md), and [security controls](operations/security.md).

## Reference

Look up the supported technical contract:
[settings](reference/settings.md), [routes](reference/routes.md),
[application errors](reference/errors.md), and [OAuth2 errors](reference/oauth2-errors.md).

## Development

Start with [development setup](development/setup.md) and
[repository structure](development/repository-structure.md). The development
section covers internal architecture, persistence, routing, tests, and the
[contribution checklist](development/documentation.md).

## Status and boundaries

ZeroAuthLite is in **early development**. APIs, configuration, database schemas,
and internal interfaces may change without backward compatibility. It targets
prototypes, internal applications, and nominal-load single-node deployments.
SQLite is the only supported database; there is no high-availability or
multi-node guarantee. The local Compose stack is for development.

The project does not claim production readiness, OAuth2 or OpenID Connect
certification, or independent security auditing. Exposing the server to untrusted
traffic requires **external request rate limiting** at a trusted proxy or gateway;
see [security](operations/security.md).

SAML, SCIM, LDAP, social login, provider federation, enterprise IAM administration,
and Kubernetes deployment templates are outside the scope. Unsupported
OAuth2/OIDC features include the password grant, implicit and hybrid flows,
dynamic client registration, PAR, JAR, DPoP, and token exchange. See
[OAuth2 scope](guides/oauth2-flows.md#supported-subset) and
[OIDC behavior](guides/openid-connect.md#zeroauthlite-behavior) for the implemented subset.
