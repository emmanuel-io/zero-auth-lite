# ZeroAuthLite changelog

## 0.3.0-rc.3

This prerelease enables a live ChatGPT trial of optional OAuth dynamic
client registration for the experimental embedded MCP server. The standard
standalone image keeps MCP and DCR disabled by default. Manual registrations
remain available.

- Enable `MCP_SERVER_ENABLED=true` and `ZA_MCP_SERVER__DCR_ENABLED=true`.
  OAuth discovery advertises `/oauth2/register` only with DCR enabled.
  The public client receives a UUID and no secret. It must use an exact
  approved HTTPS callback, authorization code with PKCE S256 and consent.
- The server binds the client to one organization and the MCP resource.
  Only `profile:read` and `profile:write` are available. Refresh requires
  an explicit request and server support. The registry admits up to 32
  profile grant assignments including manual clients. The disposable demo
  reserves one for its predefined client. Unused registrations count until
  removed or reset. External rate limiting is deployment guidance.
- The [disposable demo](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.3/examples/mcp/embedded/README.md#disposable-public-demo)
  uses its existing organization and callback list. Its shared inbox
  exposes account links. Use fictional identities and disposable passwords.
  Restart with the same database preserves dynamic registrations. A reset
  erases them along with accounts and tokens. Recreate a connection that
  retains an obsolete client ID. The configured manual client ID stays stable.
- The operator reported a successful ChatGPT profile read, confirmed write
  and readback with a predefined public client, empty secret, both profile
  scopes and OIDC disabled in ChatGPT. Earlier failures remain unexplained.
  [Live DCR verification](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.3/examples/mcp/embedded/VERIFICATION.md#dynamic-registration-trial)
  is pending. This profile supports public clients with authentication method
  `none`, without OIDC scopes or URL-based client identification.

Readiness now checks SQLite's live Alembic revisions without logging
migration setup on every probe. Missing, mismatched or unreadable revisions
return HTTP 503 until the database recovers. Standalone startup waits for
a successful migration before launching the web and worker processes.
Migration progress, failures and readiness transitions remain visible.

Use `ghcr.io/emmanuel-io/zero-auth-lite:0.3.0-rc.3` on Linux AMD64 or ARM64.
The Alembic head remains `20261228_0003`. Follow the
[standalone quickstart](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.3/README.md#standalone-docker-quickstart)
for regular installations. The prerelease updates only its versioned image tag.

## 0.3.0-rc.2

This prerelease adds opt-in provisioning for a disposable MCP demo in the
standard standalone image. The MCP Server remains experimental. Local tests
exercise the visitor flow through both profile tools. Real ChatGPT connections
remain unverified.

- Set `MCP_SERVER_ENABLED=true` and `ZA_MCP_SERVER__DEMO_ENABLED=true` with
  the [demo configuration](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.2/examples/mcp/embedded/README.md#disposable-public-demo).
  Startup registers the protected resource, a confidential inspector and
  a public authorization-code client with PKCE S256 and exact callbacks.
  An existing installation must match the configured credentials and policy.
- Visitors join one organization as members and verify their accounts through
  the shared capture inbox. Use fictional details and disposable passwords.
  A database reset invalidates users, sessions and tokens. The configured
  public client ID survives the reset.
- The Alembic head remains `20261228_0003`. The standard image supports
  Linux AMD64 and ARM64. For a regular installation, follow the
  [standalone quickstart](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.2/README.md#standalone-docker-quickstart)
  with `ghcr.io/emmanuel-io/zero-auth-lite:0.3.0-rc.2`.

## 0.3.0-rc.1

This prerelease adds OAuth2 protected resources and an experimental MCP Server
for testing account self-service with ChatGPT. Local SDK clients completed the
OAuth and tool flows. **Real ChatGPT authentication and tool execution remain
unverified.** Use disposable accounts. A stable release depends on that test.

### OAuth2 and security

- Resource Indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707))
  bind an authorization-code grant to one registered HTTPS resource. The code,
  access token and refresh family retain that target. A different target
  fails before code consumption or rotation. The built-in API and UserInfo
  still require the default audience.
- Operators can register and deactivate resources, set scope ceilings and
  assign grants in the existing management UI or versioned API. A resource
  grant must satisfy the client, resource and assignment scope lists.
  Narrowing policy invalidates affected grants and pending requests.
- Separate confidential clients can introspect active access tokens for
  assigned resources. Inspection alone grants no issuance or revocation
  rights. Online checks see committed revocation immediately. Local JWT
  validation can continue accepting a revoked token until expiry and clock
  tolerance elapse.
- Refresh lookup, replay handling and expiry cleanup now check the issuing
  client before changing a token family. Another client presenting a token
  cannot trigger cleanup or replay revocation of that family.
- HTTPS authorization responses identify the issuer
  ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)). Clients should
  compare `iss` with the exact discovered issuer before exchanging the code.
  Check existing callbacks for exact spelling and reserved response
  parameters. Legacy registrations that fail validation must be corrected.

### MCP and local verification

The independent example exercises two resource servers over HTTPS with
online introspection and local JWT validation. The experimental embedded
server uses Streamable HTTP and online introspection for every request.
It exposes only `get_my_profile` with `profile:read` and
`update_my_profile` with `profile:write`. The latter changes the signed-in
member's first name. Both operations check current membership and permissions.

Local tests cover discovery, consent, S256 PKCE, audience and scope isolation,
profile persistence, rotation, revocation and live policy changes. See the
[independent example](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.1/examples/mcp/README.md),
[embedded lab](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.1/examples/mcp/embedded/README.md)
and [resource guide](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.1/docs/guides/oauth2-resources.md).

### Installation and upgrade

After publication, use the standard standalone image for Linux AMD64 or ARM64.
The prerelease leaves stable tags and `latest` unchanged.

```bash
docker run -d --name zero-auth-lite-rc --stop-timeout 30 \
  -p 127.0.0.1:8000:8000 \
  --mount type=volume,src=zero-auth-lite-rc-data,dst=/data \
  ghcr.io/emmanuel-io/zero-auth-lite:0.3.0-rc.1
```

Use a fresh volume for this loopback quickstart. Check
`http://localhost:8000/health/ready` and follow the
[standalone quickstart](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.1/README.md#standalone-docker-quickstart) for private
operator login and captured mail. The generated HTTP profile keeps MCP off.

The standalone supervisor still runs one web process and one combined worker
with SQLite. Back up the database and matching secrets before upgrading from
0.2.0. Startup advances Alembic from `20261201_0002` to `20261228_0003`.
Existing clients retain the default audience and existing grants remain
unbound. The old image expects the earlier schema. Review the
[upgrade and recovery procedure](https://github.com/emmanuel-io/zero-auth-lite/blob/v0.3.0-rc.1/examples/mcp/embedded/UPGRADE.md) first.

MCP defaults to disabled. On a configured HTTPS issuer, set
`MCP_SERVER_ENABLED=true` and supply the dedicated inspector credentials
at runtime. The operator manages resource and scope policy through the
existing interface. The same image handles activation and deactivation.

### Limits

This is an educational single-node server. The embedded tools share the
issuer process and its database and signing access. A discovery or inspection
failure denies access. The resource profile supports a single target,
authorization code with S256 and refresh with unchanged scopes. It uses
Ed25519 and makes no general OAuth or JWT profile conformance claim.
Public demo mail capture requires disposable identities. Apply request
limits at the trusted edge and protect credentials and logs.

The trial uses a manually registered client. Client ID Metadata Documents,
dynamic registration, private-key JWT authentication, management tools and
IoT provisioning are outside this prerelease.
