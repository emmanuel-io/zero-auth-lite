# OAuth2 and remote MCP authorization audit

**Phase 1 · 28 December 2026 · ZeroAuthLite 0.2.0 · `168fad3`**

The current server can authenticate a user, obtain consent and issue a PKCE-bound
code to a registered client. It cannot grant access to one named external API
while excluding another. A request for `https://mcp.example.com/mcp` can succeed
with a token for the configured default audience. A resource server enforcing
its own audience would reject that token. Accepting the default audience at
multiple services would defeat the intended separation.

**Decision requested.** Approve one protected resource per authorization, with
operator-controlled client and scope assignments. Keep existing clients on the
default audience. Test a manually registered client against an independent MCP
server before enabling URL-based client identification. The proposed changes
below require approval.

| Priority | Finding | Affected milestone |
| --- | --- | --- |
| Release blocking | The server ignores a single resource indicator and issues the default audience. No resource policy or independent recipient check exists. | Protected remote HTTP integration |
| Release blocking | Introspection requires issuing-client ownership. | Online validation by an external server |
| Release blocking | Callback issuer identification and URL client IDs are absent. | OpenAI stable callbacks and CIMD |
| Correctness | Discovery can normalize the issuer. Historical refresh cleanup precedes client binding. Callback removal leaves outstanding codes redeemable. | Issuer consistency, client isolation and policy changes |
| Optional | Multiple recipients, signed client assertions and DCR serve other client profiles. | Deferred pending a concrete use case |

## Evidence and scope

The branch `feature/oauth2-mcp-support` starts at the verified remote and local
`main` tip. The working tree was clean. This review follows the HTTP routes
through the domain services, SQLite models and tests. Paths below are relative
to the repository root. Tests establish local behavior. No live MCP client,
remote service or conformance suite was used.

### Reproduced behavior

A temporary HTTPX ASGI test used the repository's isolated SQLite fixtures,
verified user, public client, browser login, S256 challenge and CSRF-protected
consent. The requests used the registered callback and `read` scope.

| Step | Observed result |
| --- | --- |
| GET authorization with `resource=https://a.example/mcp` | Consent appeared without the resource. Approval returned `code` and `state` without `iss`. |
| Exchange that code with `resource=https://b.example/mcp` | HTTP 200. The access JWT contained `aud=test-zero-auth-lite-api`, the test setting. |
| Refresh with `resource=https://c.example/mcp` | HTTP 200. The replacement JWT retained the same default audience. |
| Authorize with `resource=not a URI` | HTTP 303 to the interaction flow. |
| Repeat `resource` in the query | HTTP 400 with `invalid_request`. |
| Use `https://client.example/oauth/metadata.json` as `client_id` | HTTP 400 with `invalid_request`. |

The probe decoded claims for inspection. Signature enforcement is covered
separately by `tests/app/oauth2/tokens/test_verification.py`. The two successful
exchanges demonstrate ignored inputs. Neither token acquired authority for B
or C.

A separate check with the locked Pydantic version serialized
`https://AUTH.example:443/tenant` through the discovery `IssuerUrl` type as
`https://auth.example/tenant`. JWT issuance uses the original setting.
The registration validator also accepted a callback containing `?iss=old`
and one ending in an empty `#`. These cases need explicit handling before
advertising issuer identification.

## Compatibility matrix

The requirements below apply to protected remote HTTP MCP. The authorization
server (AS), client and resource server (RS) have different responsibilities.
**Required** includes obligations triggered by an enabled feature. **Recommended**
identifies SHOULD-level behavior. **Optional** indicates an implementation
choice. The project requires resource binding, issuer identification and CIMD
even where the protocol gives implementations discretion.

Reviewed MCP revision **2026-07-28**, OAuth 2.1 draft **-18** and OAuth Client
ID Metadata Document draft **-03**. Both IETF drafts may change. The MCP page
links an older CIMD revision. The plan uses the current draft and the current
OpenAI client guidance.

### Required

| Capability and owner | Status at baseline | Evidence and consequence |
| --- | --- | --- |
| AS discovery through RFC 8414 or OIDC | Implemented | `app/route_registration.py`, `app/oauth2/urls.py` and `metadata.py` derive the two paths independently. Enabled grants, endpoints, authentication methods and S256 are advertised. `tests/routes/oauth2/oidc/test_discovery.py` covers feature flags and path issuers. |
| HTTPS and exact issuer consistency | Partial | `app/oauth2/settings.py` accepts HTTP for development. `schemas.py` and `oidc/schemas.py` use a URL type that can change the issuer string. Require HTTPS for remote deployments and test identical strings across both discovery documents, JWTs, callbacks and introspection. |
| Public and confidential clients | Implemented for registered UUIDs | `clients/auth.py` and `auth_dependencies.py` enforce public identification, confidential Basic or enabled secret POST, and reject mixed credentials. `clients/management/policy.py` restricts client credentials to confidential clients. The token and client-authentication route tests exercise these boundaries. |
| Authorization code and PKCE | Implemented | `authorization/request.py`, `code.py` and `code_exchange.py` require S256, compare the verifier, check expiry and client binding and conditionally consume the hashed code. `tests/routes/oauth2/authorization/test_code_exchange.py` covers bad verifiers, wrong callbacks, expiry and replay. |
| Redirect safety | Partial | Runtime matching is exact against stored values. Unknown clients and untrusted callbacks fail locally. Registration accepts HTTPS or HTTP loopback and uses `HttpUrl` on the operator API. The consent template omits the callback hostname. Native loopback variable ports are unsupported. |
| Resource indicator in authorization and token requests | Missing | The client must send the canonical URI at both stages. `authorization/forms.py` and `grants/dependencies.py` ignore unknown fields. `protocol_parameters.py` rejects repeated names before grant handling. No grant binds the target. |
| Audience enforcement by the RS | Missing for external resources | `tokens/access.py` already accepts an audience. Every grant supplies the same setting. `tokens/verification.py` and `principal.py` expect that setting. There is no independent MCP verifier or per-resource policy. |
| Scope and organization boundaries | Partial | Client scopes and user organization assignments are enforced for user grants. No resource scope ceiling exists. `app/web/templates/auth/consent.html` and the external interaction response show scopes without a target. |
| Public refresh rotation when issued | Implemented with a concurrency distinction | `tokens/refresh.py` replaces the current pair and retains consumed hashes. Later reuse ends the family. The synchronized race test preserves the winning rotation. See the transaction analysis below. |
| OAuth errors and safe callbacks | Partial | `protocol_route.py` translates validation errors and `error_handler.py` emits OAuth JSON. `error_codes.py` lacks `invalid_target`. Current callbacks lack `iss`, which becomes mandatory when RFC 9207 or CIMD is enabled. |
| RS discovery and bearer handling | Missing from the proposed integration | The independent RS must publish RFC 9728 metadata with its resource and at least one AS. It must validate bearer tokens on each protected request, reject wrong audiences, and return 401 for invalid tokens and 403 for insufficient permission. |

Sources for the mandatory profile and the division of responsibilities.
[MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
[Discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
[Security](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)
[OAuth 2.1 draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18)
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)
[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)
[RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)

### Recommended and optional

| Capability | Level | Baseline and decision |
| --- | --- | --- |
| Audience restriction using RFC 8707 | Recommended by RFC 8707, required for the MCP recipient check | Missing. Use the registered URI as the single JWT audience. |
| RFC 9207 issuer identification | Recommended by MCP, required by CIMD and for OpenAI's stable callback mode | Missing. Add the response and discovery flag together. |
| Client ID Metadata Documents | Recommended by MCP | Missing. Implement public clients with explicit onboarding and PKCE after the manual integration test. |
| Pre-registration | Recommended client option | Available through operator API and HTMX. Use an exact callback and issuer-specific credentials for Phase 4. |
| Scope guidance in challenges | Recommended | The example RS should advertise the scopes needed for the operation and support a bounded reauthorization attempt. |
| Short-lived access tokens | Recommended | Default 900 seconds, with a 30-second JWT verification leeway. A stateful check also enforces stored expiry. Document the offline exposure window. |
| External introspection | Optional protocol choice, required by this project | Partial. Confidential clients can inspect their own tokens. An independent RS cannot inspect a user's token issued to a different client. |
| Revocation | Optional endpoint, refresh support required and access support recommended when implemented | Both current token types can end their family. Existing HTTP 200 behavior hides unknown or foreign tokens. |
| OIDC, JWKS and UserInfo | Optional for MCP | Existing OIDC and public keys are usable independently. Keep the ID token audience client-specific and protect UserInfo with the server's own audience. |
| Multiple resources per grant | Optional | Defer. One target is sufficient for the example and the requested isolation. |
| `private_key_jwt` | Optional for this profile | Defer. Public CIMD with `none` is a documented OpenAI option. A client requiring signed assertions remains unsupported. |
| Dynamic Client Registration | Optional legacy mechanism | Outside scope. A client requiring DCR exclusively would need additional support. Manual registration and CIMD cover the two planned paths. |

[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)
[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)
[RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)
[RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)
[MCP registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
[CIMD draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)
[OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth)

## Current security boundaries

### Authorization, registration and consent

`app/oauth2/authorization/router.py` accepts typed GET and form POST requests.
The service validates the active client, registered redirect, grant, PKCE
and client scope set before initiating login. An OAuth bearer token cannot
substitute for the browser session. The user authenticates independently of
the authorization code. A decision submits an opaque transaction identifier,
the choice and CSRF proof.

`authorization/transaction.py` binds a live interaction to a user and
organization, then conditionally consumes it. `authorization/interaction.py`
reconstructs the request for built-in or external interaction and revalidates
it. Both continuation and decision paths must carry a new target. The
external API in `app/api/v1/oauth2_interactions` returns the client name and
scopes for presentation. The built-in consent page limits the form-action
policy to the registered callback origin.

Public authorization-code clients require consent. Confidential clients can
be configured to skip it. The operator registry uses a global client UUID,
a grant list and a scope list. User organization access defaults to
unrestricted. Single and selected modes use explicit assignments.
`clients/user_organization_authorization.py` checks assignment counts and
membership at authorization, exchange and refresh. Machine organization
assignments are separate. A client-credentials token represents the client
and carries no user organization claim. Device authorization has its own
approval and polling state.

Evidence includes `tests/routes/oauth2/authorization/test_requests.py`,
`tests/routes/api/v1/oauth2/test_interactions.py`,
`tests/routes/api/v1/server/test_oauth2_client_user_organizations.py` and
`tests/routes/management/test_operator_administration.py`.

### Access, identity and lifecycle

`app/oauth2/settings.py` defaults to `zero-auth-lite-example-api`. Code exchange,
refresh, device polling and client credentials all use that setting. User
access JWTs carry the public user and organization IDs, client ID, scope,
issuer, audience, timestamps and token ID. Machine tokens identify the
client as subject. The configured Ed25519 keys and `kid` support verification
and key rotation. The access JWT uses `typ=JWT`. An external verifier must
distinguish access tokens from other JWTs through an explicit validation
profile.

With `openid`, code exchange separately issues an ID token for the client.
`app/oauth2/oidc/router.py` uses the ordinary bearer principal resolver for
GET and POST UserInfo. `oidc/userinfo.py` requires `openid` and selects optional
claims by scope. The external server should use the verified access-token
subject for `whoami`. It should never accept an ID token as API authority.

`tokens/issuance.py` stores a session and one current token pair. The session
owns the grant, client, scope and identity. Token state owns hashes, expiry and
the access token ID. `principal.py` validates the signature and audience then
checks the current stored token, session, client and eligible identity. It takes
scopes from the session. Introspection returns the signed scope. The new
resource path should require those values to agree.

Client deactivation, scope or grant removal and narrowed organization policy
revoke sessions through the management services. The registry's narrowing
check excludes redirect changes. Code redemption compares the callback with
the code's stored value and does not check whether that URI is still registered.
Recheck the current callback policy for outstanding codes. Changing a client
from one resource policy to another must also invalidate affected authority.

See `tests/routes/oauth2/tokens/test_client_credentials.py`,
`tests/routes/oauth2/authorization/test_code_exchange.py`,
`tests/routes/api/v1/server/test_oauth2_client_registry_lifecycle.py` and
`tests/routes/api/v1/organization/test_oauth2_sessions.py`.

### Refresh and replay

The request session commits successful work and rolls back errors.
`app/db/engine.py` uses explicit SQLite transactions, WAL, foreign keys and
a busy timeout. `clients/auth.py` releases reads before expensive secret
verification. A no-op client update takes the writer lock and reloads policy.
Code issuance and consumption share the resulting transaction.

Refresh reads the family, releases its read transaction, locks and reloads
the client, checks current policy and identity, then conditionally updates
the token state using the old hash. The replacement and consumed hash commit
together. The absolute refresh deadline survives rotation. Any supplied
refresh `scope` currently fails, including an unchanged scope.

Two cases matter for an external client.

- **Overlapping reads.** If both requests read a current token before either
  rotates it, the conditional update admits one winner. The loser receives
  `invalid_grant` and the winner can refresh again.
- **Later replay.** A request that finds a consumed hash in history triggers
  an independent transaction to end the family and delete current state.
  Revocation survives the protocol error. Clients should serialize refresh
  operations and avoid blind retries after an ambiguous response.

The distinction is tested in
`tests/routes/oauth2/tokens/test_refresh_and_bearer.py` by
`test_refresh_cas_loser_does_not_revoke_successful_rotation` and
`test_refresh_token_rejects_reused_rotated_token`. Preserve the distinction
and document its limit. A collision cannot identify which caller was legitimate.

**Concrete correctness issue.** In `tokens/refresh.py`, the history lookup and
reuse revocation precede the family ownership check. The revocation query
uses the old hash without a client predicate. A caller presenting a spent
token can trigger family termination under the wrong client identity. This
is a source finding. The existing wrong-client test exercises a current token.
Require matching client identity for historical reuse and expiry cleanup,
and test missing, foreign and matching credentials. Keep this fix separate
from the audience change.

**Compatibility issue.** OAuth 2.1 allows an omitted refresh scope or a
request within the original grant. Preserve the existing rejection of scope
changes for legacy clients. For the new profile, accept an equivalent set
and reject expansion. If a smaller set is requested, explicitly reject it
until the session and access-token scope representations can differ safely.
Return the effective scope in token responses for the new profile. Record
this limitation in client guidance.
[OAuth 2.1 draft, sections 4.3 and 10](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1-18)

### Introspection and revocation

`app/oauth2/clients/auth_dependencies.py` requires confidential authentication
for introspection. `tokens/introspection.py` then compares the caller's UUID
with the issuing client UUID for both access and refresh tokens. It verifies
the access JWT, current hash and token ID, expiry, live session, active client
and principal. Active access results include `aud`, `iss`, `sub`, `client_id`,
`scope`, `jti` and `exp`. There is no separate resource or organization field.
The refresh view is smaller. A foreign caller receives only `{"active":false}`.

The guide `docs/guides/oauth2-flows.md` describes introspection for a resource
server. A separately registered resource server has no authority to inspect
a public client's token. This is a release blocker for the proposed online
validation mode. Sharing the originating client's secret would undermine
client isolation.

`tokens/revocation.py` accepts a matching current access or refresh hash for
the issuing client, deletes the pair and ends the session. The hint is
advisory. Unknown, foreign and previously rotated material produces the same
success response. Public clients can identify themselves for revocation.
Revocation and introspection have separate authorization rules. The RS needs
read access to matching access-token state only.

`tests/routes/oauth2/tokens/test_introspection.py` and `test_revocation.py`
cover ownership and inactive responses. User and organization session tests
under `tests/routes/api/v1` cover administrative revocation and isolation.

| Validation mode | What the resource server can establish | After rotation or revocation |
| --- | --- | --- |
| Local JWT with trusted JWKS | Signature, expected issuer, audience, token type, expiry and signed claims | A previously issued token may remain usable until expiry plus allowed clock skew. The verifier has no live account or session state. |
| Authenticated introspection on every request | Current token and session state, eligible identity and caller authorization at check time | The next check after a committed change returns inactive. Caching positive results extends this window. A failed check must deny access. |

### Protocol and contract gaps

`app/oauth2/openapi.py` builds grant-specific form schemas on top of typed
FastAPI extraction. `app/route_registration.py` applies duplicate checks and
the OAuth protocol route. `tests/app/oauth2/test_openapi.py` asserts exact
fields, enabled grants, security schemes and error codes. Both runtime
errors and generated contracts must change together.

The current code-grant parser requires `redirect_uri` at exchange. OAuth 2.1
removes that parameter from the new flow. Its compatibility rules allow
enforcement for known OAuth 2.0 clients. Keep the existing requirement for
legacy registrations. Allow omission on the new PKCE-bound profile and
enforce exact equality whenever supplied. Validate the stored callback
against current registration in either case.

The current discovery metadata omits OAuth `scopes_supported` and advertises
OIDC scopes separately. OpenAI documents automatic requests for advertised
OIDC scopes. Test a deployment with OIDC enabled and one with it disabled.
Keep the resource metadata focused on tool permissions. Decide explicitly
which identity scopes are allowed for a given client.
[OpenAI authentication guide](https://developers.openai.com/plugins/build/auth)

## Proposed implementation sequence

The original audit below describes the 0.2.0 baseline. The 0.3.0 scope
now includes opt-in dynamic registration for the embedded MCP resource.
The server issues a UUID and uses the existing registry and assignments.
Phase 5 URL identifiers and remote document retrieval remain deferred.
See the [current registration flow](../guides/oauth2-flows.md#dynamic-registration-for-mcp).

Each phase ends with focused HTTP and OpenAPI tests. Keep the changes in
small commits on this branch. The first release decision should depend on
the manual-client integration evidence.

### Phase 2 · Resource Indicators

**1. Define the policy and migrate SQLite.** Use one registered resource per
authorization. RFC 8707 permits repeated indicators. A single recipient
avoids ambiguous scope assignment and prevents a credential presented to
one service from authorizing requests to another. A client needing two APIs
obtains two grants.

An operator registers an immutable HTTPS URI, an enabled flag and an allowed
scope list. Explicit assignments connect clients to resources. For a user
grant, require the client to permit the user organization. The resource
server partitions its data by verified organization and subject. For a
tenant-specific deployment, use distinct resource URIs and narrowly assigned
clients. Never derive tenant access from a request parameter alone.

Suggested Alembic changes, using the existing client and session models.

| Storage | Change |
| --- | --- |
| `oauth2_resource` | Unique URI, active flag and permitted scopes. Keep the URI immutable and disable instead of deleting a referenced resource. |
| `oauth2_client_resource` | Unique client and resource pair with foreign keys. A separate confidential client may receive explicit access-token introspection permission for a resource. Keep that permission independent of grant eligibility. |
| `oauth2_authorization_transaction`, `oauth2_authorization_code`, `oauth2_session` | Nullable resource reference on each. Null represents the existing default audience only. Existing rows need no target backfill. |
| `oauth2_token_state`, `oauth2_refresh_token_history` | Preserve their session reference. The session owns the original resource for the entire family. |

Use the existing UUID client identity and integer internal keys. Check
foreign keys, constraint behavior and lookup plans on SQLite. Test upgrade
from the current Alembic head with pending interactions, unused codes and
live families. Test a fresh install and migration parity. Refuse a downgrade
that would erase live resource bindings. Revoke or expire affected state
before a deliberate rollback.

**2. Expose administration.** Add an operator-only resource registry and
client assignments to the versioned server API and HTMX management pages.
Keep resource assignment separate from existing client replacement payloads
so an older caller cannot accidentally clear grants. Show the resource on
consent and session views, including external interaction responses. Keep
the decision POST limited to the existing transaction and CSRF proof.

A client without resource assignments keeps its existing behavior when
`resource` is absent. A resource-enabled client must name an assigned target
at authorization. Reserve the default audience and reject collisions with
external resource identifiers. When changing a client's mode, narrowing
assignments or disabling a resource, invalidate affected pending interactions,
codes and sessions in the same transaction. Require fresh authorization when
re-enabling access. Keep the registry and policy generic.

**3. Bind the target across the flow.** Add a bounded typed `resource` field
to both authorization transports and token forms. Validate an absolute
URI with no fragment. The initial local policy accepts HTTPS with a host,
no user information, query, control characters or ambiguous path components.
Normalize only scheme and host case for resource lookup. Preserve exact
registered path, port and trailing slash. Never fetch the requested resource.
Use the registered canonical string for the token and metadata.

- Validate client, callback and grant before redirecting. Reject unknown,
  inactive, unassigned, malformed or conflicting targets with
  `invalid_target`. Handle repeated `resource` explicitly as an unsupported
  target set while preserving `invalid_request` for other repeated names.
  Keep untrusted callbacks local and preserve `state` on trusted errors.
- Check requested scopes against the client and resource intersection.
  Reject excess scopes with `invalid_scope`. Keep identity scopes explicit
  and separate from API permissions. Show the resource and scope set
  together. Revalidate at consent and exchange.
- Persist the validated reference in the transaction, code and session.
  At exchange or refresh, an omitted target inherits the stored binding.
  A supplied target must match it. A legacy grant cannot acquire a target.
  Reject mismatches before consumption or rotation. Recheck live policy
  under the existing writer boundary. Never derive authority from the
  latest request alone.
- For the first implementation, support user authorization code and refresh.
  Reject explicit targets on device and client-credentials grants with
  `invalid_target` until their separate policies are specified. Preserve
  their existing default-audience behavior for legacy clients. Keep the
  resource-only profile restricted to code and refresh grants.
- Sign a single string `aud` equal to the canonical resource URI. Use an
  explicit access-token type for resource JWTs and keep legacy tokens
  compatible. Preserve client identity separately. Keep the default audience
  mandatory for the built-in API and UserInfo. Never select an expected
  audience from an unverified JWT.
- Bind resource, scope, user, organization and client in the session DTO.
  Require the verified claims to match the stored grant. For an external
  token with `openid`, retain the client audience on the ID token and
  document the separate authorization needed for UserInfo.

**4. Authorize external introspection.** Keep client-owned introspection
intact. Allow an explicitly assigned confidential RS to query access tokens
for its own resource. Resolve the expected audience from trusted persisted
policy. Confirm the token's signed audience and resource match the session
and the caller's assignment. Return `active`, `aud`, `resource`, `iss`, `sub`,
`client_id`, `scope`, `exp` and the organization identifier for authorized user
tokens. Keep other resources, legacy tokens and refresh tokens invisible to
the RS. Preserve client-only revocation. Test credential rotation, policy
removal and inactive callers. Avoid granting resource access through the
mere possession of a confidential client secret.

**Acceptance.** Exercise the original A/B/C probe with positive and negative
assertions. A code authorized for A must exchange for A only. A rejected
attempt for B must leave the legitimate code usable. Test refresh with an
omitted, matching and conflicting target, and verify that the failed attempt
leaves the current pair intact. Test the default audience, forged claims,
wrong client, wrong organization, disabled resource, stale consent, replay,
scope escalation, concurrent refresh, revocation and expiry.

[RFC 8707, sections 2 and 3](https://www.rfc-editor.org/rfc/rfc8707)
[RFC 7662, sections 2 and 4](https://www.rfc-editor.org/rfc/rfc7662)

### Phase 3 · Issuer identification

Use one validated issuer string for metadata, JWTs, introspection and
authorization responses. Preserve exact spelling in discovery serialization.
For remote deployments require HTTPS and reject user information, query or
fragment components. Keep HTTP loopback development separate from advertised
RFC 9207 support.

Build successful and error callbacks through the same encoder. Append
exactly one `iss` after validating the callback, including on denial,
invalid scope and invalid target. Preserve existing query parameters and
opaque state. Reject callback registrations with reserved response names
including encoded duplicates. Review existing registrations before rollout.
Keep internal login and consent redirects and local errors outside this
response contract.

Advertise `authorization_response_iss_parameter_supported: true` only when
the behavior is active. Cover GET, form POST, direct issuance, built-in
consent and external interaction. Test issuer paths, trailing slashes,
case, ports and percent encoding. A client records its expected issuer with
the PKCE verifier and state. It must reject a missing advertised issuer or
a mismatch before exchanging a code or acting on an error.

Check existing callback parsers for assumptions about exact query keys.
OpenAI's stable callback mode depends on this behavior. Register the exact
callback supplied by the chosen host and mode. Keep client-specific URLs
out of the core.

[RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)
[OpenAI callback requirements](https://developers.openai.com/plugins/build/auth)

### Phase 4 · Independent MCP integration

Create a separate example with its own dependency manifest and lockfile.
Use the official Python MCP SDK over Streamable HTTP. Keep the SDK and
example data outside the canonical server. Register a public client with
a fixed HTTPS callback, mandatory consent, code and refresh grants and
explicit resource scopes. Use a second confidential registration for online
validation. Complete and record this test before introducing CIMD.

1. Publish `https://mcp.example.com/.well-known/oauth-protected-resource/mcp`
   for `https://mcp.example.com/mcp`. Include the exact resource,
   `authorization_servers`, supported tool scopes and bearer header
   support. Send the metadata URL in the unauthenticated challenge.
2. Have the client discover the AS, compare the issuer, verify S256
   advertisement and start the browser flow with state and a fresh verifier.
   Send the same resource in the token request. Validate the callback
   issuer and state before code exchange. Keep refresh tokens at the client.
3. Validate each protected request against a configured issuer and resource.
   In local mode, select a trusted JWKS key by `kid` and check algorithm,
   signature, access-token type, issuer, audience, expiry and claims. In
   online mode, authenticate to introspection and independently verify
   the returned issuer, resource, audience and permissions. Reject
   machine principals and tokens without the required user context.
4. Expose `whoami` for the verified subject and organization,
   `read_data` for `data:read` and `write_data` for `data:write`.
   Use disposable in-memory records keyed by organization and subject.
   Return only the caller's own data. Check tool permissions on every call.
   Use 401 for missing, expired or invalid credentials and 403 with scope
   guidance for insufficient permission. Never forward a bearer token
   to another API.
5. Exercise two resources on the same issuer, including two paths on one
   host. Test a valid token at the wrong resource and an ID token in place
   of an access token. Rotate and revoke the family. Compare both modes
   before and after the change and at expiry using a controlled clock.
   Confirm that the online mode rejects stale tokens immediately and the
   offline mode enforces its configured expiry boundary.

Use local fixtures and test keys for automated checks. Record the SDK
version, issuer, resource, client mode, callback, scopes and outcomes.
For manual validation, use a real host's configured redirect and inspect
discovery, approval, tool calls, refresh and disconnect. Record only
redacted results. Do not claim host compatibility until tested.

[Official Python MCP SDK](https://github.com/modelcontextprotocol/python-sdk)
[MCP discovery](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery)
[OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth)

### Phase 5 · Client ID Metadata Documents

**Identity and trust.** Start with an opt-in allowlist of exact HTTPS
client URLs. The draft permits pre-registration. Require an operator to
assign each URL to a public client with resource, scope and organization
limits. Reuse UUIDs for internal foreign keys and administration. Add a
unique immutable URL binding to the registry. Preserve the exact URL as
the protocol identifier in requests, access claims, introspection and
any ID token audience. Reject UUID aliases for URL-bound clients.
Existing UUID clients retain their original identifier.

The current 36-character limit, UUID parsing, DTOs and JWT verification
require coordinated changes. Resolve the wire ID once to the registered
client. Preserve that identity through consent, token exchange, refresh
and revocation. Keep internal UUIDs in session administration. Reject
collisions with the issuer, trusted authorization servers or registered
resource identifiers. A published document establishes metadata for an
identifier. Public clients still depend on PKCE and consent.

**Retrieval boundary.** Validate the URL before any network operation.
Require HTTPS and a non-root path. Reject user information, dot segments,
encoded path ambiguity, fragments and, by local policy, queries. Compare
the exact identifier with the document's `client_id`. Keep discovery and
retrieval outside SQLite write transactions. Recheck the approved binding
and current policy under the issuance lock.

- Resolve all addresses and reject special-use, private, loopback,
  link-local, multicast, unspecified and mapped unsafe addresses.
  Pin the connection to a validated address while preserving the original
  TLS server name, certificate validation and HTTP host. A second DNS
  lookup after validation would permit rebinding. Disable implicit proxy
  settings, redirects, cookies and ambient credentials. Use an outbound
  network policy as a second boundary.
- Accept HTTP 200 and a JSON object only. Set bounded connect, read and
  overall deadlines and a streaming size limit, including decoded bytes.
  Initial limits for testing are 2 seconds to connect, 5 seconds overall
  and 64 KiB. Reject duplicate JSON keys, malformed or oversized fields,
  secrets, private keys and conflicting key sources. Do not dereference
  logos, policy links or JWKS URLs for the public flow.
- Require `client_id`, `client_name` and `redirect_uris`. Check exact
  callback membership in both the document and local policy. Display the
  client hostname and callback hostname at consent. Restrict the initial
  profile to HTTPS callbacks. Intersect declared grants, response types and
  scopes with the registration and server policy. Permit only code and
  authorized refresh. Never widen permissions on a document update.
- Use the plural `token_endpoint_auth_methods_supported` when present.
  Check that any singular preference belongs to that list. Support a
  singular-only declaration for compatibility and default to `none` if
  both are absent. Select `none` only when permitted by the document and
  local policy. Reject unsupported-only methods, submitted secrets and
  assertions with `invalid_client`. A document offering both `none` and
  `private_key_jwt` can use the public path. Validate the required public
  key metadata shape without fetching keys.
- Use a bounded cache of validated successes keyed by exact URL. Respect
  HTTP freshness, revalidation and `no-store`, with a short local upper
  bound. Do not cache failures or invalid documents. Fail closed when
  revalidation is required and fails. A transient outage should not
  revoke an existing family by itself. Invalidate cached metadata on
  policy changes and terminal identity mismatch. Bind the approved
  security-relevant metadata to the interaction and code. Require fresh
  consent after a material change. Revoke affected sessions when a
  client loses its permitted authority.
- On retrieval or identity failure, stop locally before redirecting.
  Return `invalid_client` at the token endpoint. Advertise
  `client_id_metadata_document_supported` only when the feature, safe
  retrieval and RFC 9207 are active. Keep URL clients disabled by default.

Use mocked DNS, transport and time to test redirects, mixed DNS answers,
rebinding, certificate errors, unsafe URLs, invalid documents, mismatched
IDs, callback substitution, metadata changes, invalidation and concurrent
requests. Verify no transaction holds the writer during network I/O.
Test the full client flow with a local document fixture, then repeat the
manual host checks.

**Separate decision on signed assertions.** `private_key_jwt` would require
trusted client key retrieval, algorithm and type checks, strict assertion
issuer, subject, audience and lifetime validation, replay protection and
key rotation. Its benefits apply to clients able to protect private keys.
Defer it until a tested client requires it. DCR adds an independent
registration and credential lifecycle. It is unnecessary for the two
planned client paths.

[CIMD draft, sections 3–10](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)
[MCP registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration)
[OpenAI client authentication methods](https://developers.openai.com/plugins/build/auth)

## Verification and documentation gates

- Add domain tests under `tests/app/oauth2` and fully wired HTTP tests under
  `tests/routes/oauth2`. Extend existing interaction, operator, organization,
  session and HTMX tests. Assert both protocol responses and generated
  OpenAPI for typed query and form fields, error codes, disabled features,
  grant-specific schemas and security schemes. Keep OAuth validation free
  of HTTP 422 responses. Cover OIDC discovery, JWKS, ID token and UserInfo
  regressions alongside legacy device and machine grants.
- Exercise migration and concurrency tests on SQLite. Run the full suite,
  Ruff, formatting, mypy and ty with locked dependencies. Recheck the
  repository coverage gate for implementation commits. Keep MCP dependencies
  and live client checks separate from the canonical suite.
- Update `docs/guides/oauth2-flows.md`, `oauth2-discovery.md`,
  `oauth2-client-authentication.md`, `openid-connect.md`,
  `docs/reference/oauth2-errors.md`, operator provisioning and security
  guides. Document the resource and scope configuration, consent, issuer,
  token audiences, offline revocation window, external introspection,
  CIMD trust boundary and unsupported features. Add the example tutorial,
  local commands, configuration, expected challenges, tool calls and
  manual verification record.

## Phase 1 baseline

The locked Python 3.12.13 environment passed all **1,820 tests** with
`pytest -q --no-cov -n 4 --timeout=120`. The temporary HTTP probe passed
separately. Repository checks passed for `ruff check app tests scripts`,
`ruff format --check app tests scripts`, `mypy --explicit-package-bases app`
and `ty check app`. Coverage was disabled for this baseline.

The pre-existing environment used SQLAlchemy 2.0.52 and FastAPI 0.161.0.
Its application type checks reported 11 errors each. The locked environment
used SQLAlchemy 2.1.10 and FastAPI 0.168.3. A repository-wide Ruff scan
outside the configured check scope also flagged INP001 in
`alembic/versions/20261201_0002_add_captured_email.py`. The first sandboxed
runs stalled in SQLite fixtures. The isolated rerun with local filesystem
access completed successfully. No dependency or source changes were needed.

**Approval checkpoint.** Phase 1 ends here. The proposed next work is the
client-bound refresh cleanup fix and the Phase 2 migration and resource
policy. Application changes, the example server and live interoperability
tests await approval.
