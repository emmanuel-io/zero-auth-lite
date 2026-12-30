---
description: >-
  Look up OAuth2 authorization and token errors, trusted redirect rules, device polling failures, and FastAPI validation translation at protocol boundaries.
---

# OAuth2 Errors

OAuth2 protocol routes translate FastAPI request validation failures into
OAuth2 error responses. They do not return or advertise FastAPI's generic
`422` response. Normal application JSON APIs keep the usual `422` status and
serialize validation failures with the application error envelope.

## Authorization Errors

The authorization endpoint redirects errors only after both the client and its
exact redirect URI are trusted. Unknown clients, inactive clients,
malformed redirect URIs, fragments, and unregistered
redirect URIs receive a direct error response and are never redirected.

After the callback is trusted, errors such as `invalid_request`,
`unauthorized_client`, `unsupported_response_type`, and `invalid_scope` are
returned in the redirect query. The original `state` is preserved unchanged.
A denied consent decision or disallowed user organization redirects with
`access_denied` after callback validation.

## Resource errors

A missing required, malformed, unauthorized or conflicting resource
indicator returns `invalid_target`. An unsupported scope for an authorized
resource returns `invalid_scope`. Empty or repeated resource fields and
transport length violations fail directly with HTTP 400. A trusted
authorization request can receive `invalid_target` through its callback.
At the token endpoint, a target mismatch leaves a valid code or current
refresh token usable for the original resource.

## MCP registration errors

The optional JSON registration endpoint uses HTTP 400 for malformed requests
(`invalid_request`), duplicate or unapproved callbacks (`invalid_redirect_uri`)
and unsupported grants, authentication methods or scopes
(`invalid_client_metadata`). A missing organization, unavailable resource or
full registry returns `503 temporarily_unavailable`. Registration errors
stay at the endpoint and never redirect to a submitted callback.

## Endpoint Errors

The token endpoint uses `invalid_client`, `invalid_grant`,
`unauthorized_client`, `unsupported_grant_type`, and `invalid_scope` as
appropriate. Device polling additionally uses `authorization_pending`,
`slow_down`, `access_denied`, and `expired_token`.

Unexpected failures on protocol routes return `500 server_error` without
exposing internal exception details. Temporary SQLite writer contention returns
`503 temporarily_unavailable` and includes `Retry-After` so clients can retry
later. Both responses retain the OAuth2 `{"error": ...}` shape rather than the
application error envelope.

Missing or invalid UserInfo bearer tokens return `invalid_token` with a
`WWW-Authenticate: Bearer` challenge. A token without `openid` returns
`insufficient_scope` and identifies the required scope.

Token issuance and device-authorization responses include
`Cache-Control: no-store` and `Pragma: no-cache`. Other sensitive responses,
such as a newly issued client secret or UserInfo, are marked `no-store`.
Client authentication failures include a Basic challenge where applicable.
The challenge is emitted only when the client actually attempted HTTP Basic;
body credentials and public-client identification do not claim that Basic was
used.
