---
description: >-
  Understand how create_app composes the FastAPI authentication server, immutable settings, route registration, request transactions, and worker lifecycles.
---

# Composition Reference

The canonical server has one supported application entry point:
`create_app()`.

## Server Composition

::: app.main.create_app

`create_app()` builds the FastAPI authentication server from an optional,
explicit `Settings` instance or loads one from the environment,
attaches stable server state such as settings and password hashing to
`app.state`, always mounts the identity-management baseline, and includes the
configured authentication and protocol surfaces.
The settings snapshot is selected during construction. `app.state.settings` is
a read-only inspection alias; replacing it is unsupported and does not change
the private snapshot used by dependencies, lifecycle setup, middleware, route
composition, or OpenAPI generation. Restart the server to apply configuration
changes.

Settings are grouped by ownership under `app`, `api`, `cors`, `oauth2`,
`identity_workflow`, `notification_outbox`, `bootstrap`, `mail`,
`browser_session`, and `ui`. Database
location and SQL echo remain explicit root fields (`db_path` and `db_echo`),
alongside `runtime_dir` and `default_redirect_url`.
User and organization management, workflow-token lifecycle, and the outbox
are server capabilities. `api.interactive_auth_routes_enabled` mounts the versioned
JSON adapters for interactive sessions, identity workflows, and external OAuth2
interactions. It does not control `/me`, `/organization`, or `/server`. The
versioned browser-session adapter also requires `browser_session.enabled`.
`ui.identity_workflow_mode` independently selects built-in or external
identity-workflow presentation, or disables that presentation.
`identity_workflow.registration_enabled` controls
public organization-and-user signup and new verification requests, and requires
the browser-session authentication mechanism. Within an enabled interactive
JSON transport, confirmation of an already-issued verification token remains
available; invitations, password recovery, email changes, and administrative
onboarding also remain available. Built-in HTML confirmation is selected
separately by the presentation mode.
`ui.management_authentication` independently selects built-in or external
management login/logout navigation. `ui.oauth2_interaction` selects built-in,
external, or disabled OAuth2 login, consent, and Device Code presentation.
All navigation and notification destinations come from `ui.urls`; its defaults
target the built-in pages, and startup validation keeps those URLs consistent
with the selected presentation modes.
External OAuth2 interaction is implemented by versioned JSON adapters while
the server retains transaction state and authorization decisions. SMTP, CORS,
retry, and retention settings are operational controls. Mail may be disabled in
a deployment only when built-in and JSON identity-workflow presentation,
browser sessions, and Refresh Token are all disabled. The root settings model
assembles these immutable sections and root operational fields, so a partial
nested environment override does not rebuild a section from a second set of
defaults. The OAuth2 protocol surface is enabled by a grant or JWKS
publication. Application-owned client and token-session administration requires
at least one enabled grant.
The route reference owns the complete
[startup route matrix](../reference/routes.md#startup-route-matrix).

The root `mcp_server_enabled` flag controls the optional MCP Server.
The `mcp_server` section holds inspector credentials and TLS trust
settings. When enabled, `create_app()` adds the MCP transport and protected
resource metadata. The canonical lifespan starts the SDK after bootstrap
and stops it before database disposal. Resource registration and grants
remain in the existing OAuth2 registry. The standalone worker continues
to handle notifications and maintenance.

With `mcp_server.dcr_enabled`, OAuth discovery advertises `/oauth2/register`.
The typed JSON endpoint assigns one organization and the MCP resource in
the same transaction as client creation. It reuses the public client policy
and exact callback checks. Demo restarts verify dynamic registrations too.

With `mcp_server.demo_enabled`, the same startup lock protects one transaction
that creates the demo organization, resource, clients and assignments. A
restart checks the existing policy and verifies the inspector's secret against
its stored hash. The demo skips operator bootstrap. Browser and API registration
use the organization selected at startup and create members awaiting verification.

The built-in authentication UI is enabled by default so a fresh server is
usable without developing or deploying a separate frontend.

`app/main.py` builds the application and delegates canonical route declarations to
`app/route_registration.py`. The registry maintains the order of the
protocol, health, browser, and versioned API surfaces. Handler implementations
remain in their owning features. Browser-session JSON transport lives under
`/api/v1/sessions`, management HTML lives below `/management`, and standardized
OAuth2 and OIDC endpoints stay at their protocol and issuer-derived paths.

`app/openapi.py` is the global OpenAPI composition boundary invoked by
`create_app()`. It applies generic response transformations from
`app/core/openapi.py`, protocol-route transformations from
`app/oauth2/openapi.py`, and application API security policy from
`app/security/openapi.py`. Feature modules own their transformations; the root
orchestrator only orders and combines them.

FastAPI generates the schema on demand. Set `app.openapi_enabled = false` in
TOML or `ZA_APP__OPENAPI_ENABLED=false` to disable the documentation endpoints.
See the [route reference](../reference/routes.md#route-families-and-authentication)
for the affected paths and [Register Routes](router-mounting.md) for declaration
and ordering rules.

## Relational Service Composition

Service dependencies live beside their feature and receive the request-scoped
SQLAlchemy session directly. Browser-session services are not created when
`browser_session.enabled` is false. OAuth2 session state is independent and remains
available to machine-to-machine grants.

An actor-bound JSON service takes its actor from the scoped guard for that
operation. The guard checks the HTTP credentials, role, permissions, and
scopes. The service uses the verified actor to enforce resource ownership and
organization boundaries. HTML and HTMX handlers use their own browser and
form guards and share business operations with the JSON API.

Use typed functions for stateless operations with a clear argument list.
Use a service class when it gives callers a meaningful interface or groups
collaborators that jointly own a workflow, such as user lifecycle changes
and session revocation.

## Request Context

Relational dependencies open request-scoped SQLAlchemy sessions. The DB
dependency commits pending work on normal exit, rolls back when an exception
reaches the request boundary, and does not run as application middleware.
Domain services may explicitly commit a complete multi-write workflow.
Notification events join that transaction as outbox rows and are delivered
afterward by a dedicated outbox worker. The ASGI lifespan does not run the
dispatcher, so increasing the number of web workers does not implicitly
increase delivery concurrency. See [Run the outbox
worker](../operations/outbox-worker.md).

Worker entry points depend on persistence, configuration, and the domain
modules they run. Keep HTTP registration and presentation dependencies in the
web process so workers can initialize independently.

OAuth2 persistence cleanup does not run in the ASGI lifespan. A dedicated
worker or one-shot scheduled command removes expired protocol state without
starting one scheduler per web worker. See
[Run OAuth2 persistence cleanup](../operations/oauth2-cleanup.md).

Browser-session cleanup follows the same process boundary. Its dedicated worker
deletes bounded batches of expired or revoked rows without turning the ASGI
worker count into a scheduler count. See [Run browser-session
cleanup](../operations/browser-session-cleanup.md).

## Lifecycle

Construct the server through `create_app()`. Route declarations use the same
`Settings` snapshot as middleware and lifespan initialization. Restart the
process to apply a new snapshot.
