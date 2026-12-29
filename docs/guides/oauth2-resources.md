---
description: >-
  Restrict authorization-code grants to a registered API and validate its
  access tokens locally or through authenticated introspection.
---

# Protected resources and access token audiences

An OAuth client requests permission on behalf of a user. A resource server
hosts the API that receives the access token. The authorization server
decides which client can request which resource, and the API decides which
operations the user may perform.

For example, a reporting client can read reports from
`https://api.example.com/reports`. A token for that URI must fail at
`https://api.example.com/payroll`, even if both services use the same issuer
and the same `read` scope. The access token's `aud` identifies the recipient.
The `client_id` identifies the requesting application. The user and organization
are identified separately by `sub` and `organization`.

## Register the resource and the client

Apply the Alembic migrations before starting the server. Revision
`20261228_0003` preserves existing clients in `default` mode and existing
grants with no resource reference. The default audience remains
`oauth2.access_token_audience`. A resource URI must differ from that value.
Downgrade refuses to discard restricted clients, assignments or bound grant
records.

Use a server operator session with CSRF protection for writes, or an operator
bearer token with the corresponding `oauth2_clients:read` or
`oauth2_clients:write` permission. In the management UI, open **OAuth2 clients**
and then **Protected resources**. Register the URI and its permitted scopes.
Use **Resource permissions** on the client to set the audience mode and
assign the resource. The equivalent versioned API uses these steps.

1. POST `/api/v1/server/oauth2/resources` with the registration below.
   The response includes a public UUID in `id`. GET the same path
   to list resources. GET or PUT `/api/v1/server/oauth2/resources/{resource_id}`
   to inspect or replace the scopes and active flag. The URI is immutable.

   ```json
   {
     "uri": "https://api.example.com/reports",
     "scopes": ["read", "write"],
     "is_active": true
   }
   ```

2. Register a public authorization-code client with an exact HTTPS callback,
   `read` and `write` scopes and consent enabled. Add the refresh grant if
   needed. Set its user organization access explicitly. A client with
   unrestricted access may serve users from multiple organizations.
3. PUT `/api/v1/server/oauth2/clients/{client_id}/resources` with the
   complete assignment list. Substitute the resource's public UUID.
   This example permits only `read` for the reports API.

   ```json
   {
     "resource_policy": "resource_bound",
     "assignments": [
       {
         "resource_id": "f4b51b92-525c-4f75-bfa2-45b6677e4f9a",
         "scopes": ["read"],
         "can_introspect": false
       }
     ]
   }
   ```

A grant's scopes must be within all three lists defined by the client,
resource and assignment. The explicit assignment ceiling prevents a later
addition to a client or resource from automatically expanding permissions.
A null assignment scope list grants no authorization rights. An empty list
permits a grant with no scopes. A `resource_bound` client with zero assignments
cannot obtain a default token. Returning to `default` requires an explicit
operator change.

The resource API accepts a single absolute HTTPS URI up to 1024 characters.
It lowercases the scheme and host and preserves the path, port and trailing
slash. It rejects user information, queries, fragments, ambiguous path
segments and malformed escapes. The server validates the identifier locally
without resolving DNS or contacting the URI.

## Request and use a token

Send `resource=https://api.example.com/reports` in the authorization request
with `response_type=code`, an exact registered callback, `scope=read`,
`state` and the S256 PKCE challenge. The browser consent page displays the
resource. External interaction clients receive the same URI in the consent
response. The decision only carries the transaction handle, the decision and
the browser's CSRF proof.

Send the same resource in the form body at `/oauth2/token`, along with the
code, verifier and the client identification or authentication required
by the registration. The code stores the original target. The server
rechecks the callback registration, user organization and scope policy
before issuing a token. For a resource grant the token endpoint accepts
an omitted `redirect_uri`. A supplied callback must match the original.
Default clients still need the callback at exchange.

A refresh request can repeat the original `resource`. If omitted at exchange
or refresh, the server inherits the stored binding. An explicit different
target fails with `invalid_target` before the code is consumed or the refresh
token rotates. A resource-bound refresh can repeat the original scope set
or omit it. A narrower or broader set requires a fresh authorization. Use
a separate authorization for each resource. Device and client-credentials
grants remain available only under the default policy.

Use the access token in the `Authorization: Bearer` header. Keep the refresh
token with the client. A resource token uses `typ=at+jwt` and a single string
`aud` equal to the canonical resource URI. Default tokens retain `typ=JWT`.
The built-in API and UserInfo require the default audience. When `openid` is
also granted, the ID token is for the OAuth client and retains its client
audience. See [OpenID Connect](openid-connect.md).

## Validate access at the resource server

Configure the expected issuer and resource independently of the token.
Reject missing, expired or invalid credentials with HTTP 401. Check the
operation's required scope and the user's organization before accessing
data. Return HTTP 403 when a valid credential lacks permission. Treat
`sub` and `organization` as identifiers, and enforce ownership in the API's
own data queries.

**Local validation.** Obtain the trusted issuer's JWKS through discovery.
Use the configured Ed25519 algorithm and `kid` to validate the signature.
Check the type, exact issuer, exact audience, expiration, time bounds,
subject, organization, client identifier and scopes. Reject an ID token,
a machine principal or a token for another audience. The signing key
alone cannot tell whether an account or grant has been revoked. A previously
issued token can still pass local validation until expiration plus the
verifier's clock tolerance. ZeroAuthLite's verifier allows 30 seconds.

The resource JWT uses the access-token type from
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068). ZeroAuthLite uses
Ed25519 only. RFC 9068 also requires RS256 support, so this is a local
validation profile with no claim of RFC 9068 conformance.

**Online validation.** Register a separate confidential client for the
resource server. Assign it inspection permission with a null grant scope
list. Set `resource_bound` for an inspection-only client to prevent default
token issuance. The permission itself grants no token issuance rights.
An existing client with a separate default grant can retain that grant
under `default` mode.

```json
{
  "resource_policy": "resource_bound",
  "assignments": [
    {
      "resource_id": "f4b51b92-525c-4f75-bfa2-45b6677e4f9a",
      "scopes": null,
      "can_introspect": true
    }
  ]
}
```

Authenticate the resource server to `POST /oauth2/introspect` using its
own Basic credentials and send `token` in the form body. For an active
access token, check the returned `iss`, `aud`, `resource`, `exp`, `sub`,
`organization`, `client_id` and `scope`. A caller with only inspection
permission sees `{"active": false}` for other resources, default tokens,
refresh tokens and revoked or expired tokens. It cannot revoke another
client's tokens. A confidential issuing client retains its own access and
refresh introspection rights.

Introspection checks the current stored token, session, user and client
policy. The next check after a committed revocation or rotation sees the
old access token as inactive. Fail closed if the check is unavailable.
Caching a positive result delays this guarantee.

## Change policy safely

Changing a client's audience mode ends its existing token families and
invalidates unfinished requests. Removing a resource assignment or lowering
its scope ceiling ends affected families and discards pending interactions
and codes. Scope removals also prune assignment scopes. Disabling a resource
ends its grants in the same transaction. Re-enabling it allows new grants
under the current policy and leaves old grants ended. An inspection permission
change affects subsequent checks independently of issuance.

See [OAuth2 flows](oauth2-flows.md), [OAuth2 errors](../reference/oauth2-errors.md)
and [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707).
