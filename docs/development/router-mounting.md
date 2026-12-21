---
description: >-
  Declare HTTP routes in matching order and keep handler behavior in the owning feature.
---

# Compose Routers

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

`app/route_registration.py` declares paths, methods, route classes, and
startup feature rules in matching order. The factory includes one application-level router after registration.
The factory also owns middleware and exception handlers.

1. Define the handler in its owning feature module.
2. Keep typed inputs and dependency parameters on that handler so request
   validation and OpenAPI use the same declaration.
3. Add the operation to the matching section of `app/route_registration.py`.
   Preserve priority for overlapping paths and place fallback routes after
   the operations they cover.
4. Check the route's behavior and any OpenAPI changes.

Feature flags are evaluated when `create_app()` builds the application.
Changing environment variables or replacing `app.state.settings` afterward
does not alter mounted routes; construct a new application to apply a new
settings snapshot.
