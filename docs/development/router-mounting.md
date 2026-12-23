---
description: >-
  Declare HTTP routes in matching order and keep handler behavior in the owning feature.
---

# Register Routes

Use this guide when adding or relocating a route. The
[composition reference](composition.md) explains the complete application
lifecycle and settings ownership; the [startup route
matrix](../reference/routes.md#startup-route-matrix) is the canonical list of
settings-driven surfaces.

## Choose the Owner

Place the handler in the feature that owns its behavior:

- application JSON contracts belong under `app/api/v1/`;
- browser-session JSON transport belongs under
  `app/api/v1/browser_sessions/` and is mounted at `/api/v1/sessions`;
- external OAuth2 presentation adapters belong under
  `app/api/v1/oauth2_interactions/` and are mounted at `/api/v1/oauth2`;
- OAuth2 and OIDC protocol handlers belong under `app/oauth2/`;
- built-in authentication pages belong under `app/web/`.

Do not move standardized OAuth2 or issuer-derived OIDC routes under `/api/v1`.

## Declare the Route

`app/main.py` calls `register_routes(app.router, settings)` to register the
application's HTTP surface. Add each operation once in its functional
section of `app/route_registration.py` using `router.add_api_route`.
Keep the handler, its typed inputs, and its dependencies in the owning
feature. The factory owns middleware and exception handlers.

### Preserve Matching Order

Put literal paths before overlapping parameterized paths. For example,
`/management/operator/users/new` precedes
`/management/operator/users/{user_id}`. Put a surface's catch-all last,
including catch-alls excluded from OpenAPI. When relocating an operation,
preserve its method, route name, operation ID, response model, and tags.
Reverse lookups depend on name, parameters, and registration order, including
where names are shared.

### Preserve Security and Transport Behavior

Keep typed `Query`, `Form`, `Header`, `Cookie`, and `Security` parameters
on the handler or its dependencies. Check the existing credential types,
OAuth2 scopes, roles, and CSRF requirements. Supply declaration-level
dependencies in the registry when the operation requires them, including
protocol parameter checks and cache controls. Review the generated OpenAPI
security requirements and exercise both permitted and denied requests.

Use the public `route_class_override` argument for routes with a specialized
error boundary.

| Route class | Behavior to preserve |
| --- | --- |
| `OAuth2ProtocolRoute` | Translate typed request validation failures into OAuth2 protocol errors. |
| `BrowserPageRoute` | Use browser responses for web form and page errors. |
| `ManagementPageRoute` | Apply management HTML and HTMX error handling. |
| `MailPageRoute` | Render capture-reader errors without logging captured message content. |

When modifying one of these routes, exercise its error responses as well as
successful requests. Changes to OAuth2 operations need runtime protocol-error
tests and OpenAPI contract tests. Check reverse lookup and startup profile
tests when a path, name, or feature condition changes.

Feature flags are evaluated when `create_app()` builds the application.
Changing environment variables or replacing `app.state.settings` afterward
does not alter mounted routes; construct a new application to apply a new
settings snapshot.
