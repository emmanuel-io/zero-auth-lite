# Zero Auth Lite and an independent MCP resource server

For the experimental [MCP Server](embedded/README.md) in the standard standalone
image, see its [operator runbook](embedded/UPGRADE.md).

The example uses the official Python SDK with Streamable HTTP. Zero Auth Lite
issues tokens through its public OAuth endpoints. The MCP container receives
only its resource URI, trusted issuer, TLS trust material and, in online mode,
a dedicated inspection credential. It has no database volume or signing key.

## Run the loopback lab

Use a Git checkout, Python 3.12 or 3.13, uv, OpenSSL and Docker Compose v2.
Start in `examples/mcp` with an unused `.local` directory and free loopback ports
18443 and 18444. The lab builds the canonical standalone image from the
tracked files at Git HEAD. The example has a separate lockfile and image.

```bash
cd examples/mcp
uv sync --frozen --python 3.12
uv run --frozen pytest -m "not integration"
uv run --frozen python prepare.py
docker compose up --build -d issuer edge
uv run --frozen python provision.py
docker compose up --build -d online local
```

Preparation creates a private directory with a two-day TLS certificate, a
fresh signing identity and an operator password. The issuer uses its own
migrations, bootstrap and worker. The provisioner waits for readiness, signs
in through the CSRF-protected session API, invites three disposable users and
accepts their invitations from the local capture inbox. It registers two
resources and two clients with the operator API. The inbox and operator
credentials are for this isolated lab only.

The browser login lives at `https://127.0.0.1:18443/login`. The two MCP endpoints
share a host and have different paths. The local certificate is trusted only
by the test clients and containers. To inspect the challenge and metadata
without installing a system trust root, run these commands after startup.

```bash
curl --cacert .local/tls.crt -i https://127.0.0.1:18444/mcp/a
curl --cacert .local/tls.crt https://127.0.0.1:18444/.well-known/oauth-protected-resource/mcp/a
curl --cacert .local/tls.crt https://127.0.0.1:18443/.well-known/oauth-authorization-server
MCP_INTEGRATION=1 uv run --frozen pytest -q
```

The first call returns 401 with a Bearer challenge. Its `resource_metadata`
points to the second URL, which lists the issuer and both tool scopes. The
third document advertises S256, public client authentication and issuer
identification. The test client runs the browser flow over real HTTP and
checks the callback locally before using the code. The example callback at
`https://client.example.org/oauth/callback` is a reserved test address.
The test client reads the redirect location without visiting that address.

Use `docker compose down` when finished. The database and records are disposable.
Remove the lab's `.local` directory after stopping the stack to discard the
generated keys and credentials. Start with a new directory for the next run.
The files are ignored by Git and excluded from the example build context.

## Registration and authorization

| Role | Grants | Assignment |
| --- | --- | --- |
| Public test client | Authorization code with S256 and refresh token, mandatory consent | A and B, each with `data:read`, `data:write` and `openid` |
| Confidential inspector | Client credentials registration, Basic authentication at introspection | A only, `can_introspect=true` and `scopes=null` |

Both clients use the `resource_bound` policy. The inspector cannot obtain a
machine token under this policy. Its credential never goes to the test client.
The public client requests one exact resource in both authorization and
exchange. The optional `openid` scope lets the test obtain a real ID token and
prove that the API rejects it.

The test client saves a fresh verifier, state and expected issuer. It verifies
one matching `iss`, one matching `state` and a single code before exchange.
Only the resulting access token goes to the MCP endpoint. Every request
carries its own Authorization header. The official SDK negotiates MCP
`2026-07-28` and handles the JSON-RPC envelope.

| Tool | Required authority | Result |
| --- | --- | --- |
| `whoami` | Valid user token | Public subject and organization identifiers |
| `read_data` | `data:read` | The caller's integer or null |
| `write_data` | `data:write` | Replace the caller's integer |

The initial challenge requests only `data:read`. A missing or invalid token
returns 401. A valid token with insufficient scope returns 403 and a Bearer
challenge naming the needed scope and metadata URI. The HTTP boundary checks
the actual tool name before dispatch. The tool checks the permission again
before accessing the record keyed by organization and subject. A single
process owns the in-memory records.

## Choose a validator

- **A, online** at `https://127.0.0.1:18444/mcp/a` authenticates to the
  discovered introspection endpoint on every request. It checks active state,
  bearer type, issuer, resource, audience, expiry, user, organization and
  scopes. Failed or malformed responses deny access. A revoked token stops
  working on the next request.
- **B, local** at `https://127.0.0.1:18444/mcp/b` retrieves public keys through
  discovery and verifies an Ed25519 `at+jwt` with a unique matching `kid`.
  It enforces the exact issuer and audience, `iat`, `nbf`, `exp`, identity and
  scopes. The verifier uses zero clock tolerance. A previously signed token
  can remain usable after revocation until expiration. This example fetches
  the JWKS on each request and fails closed if discovery or key retrieval
  fails.

The comparison test runs a second local verifier for A against the same
issued access token. After revocation it checks the online rejection, then
the local decision at one second before expiry and at expiry.

## Run only the example server

Set `MCP_ISSUER` and `MCP_RESOURCE` to the exact registered HTTPS strings.
Use a lowercase resource host and a nonempty simple path without a final
slash. The example pins discovery and token verification to the configured
issuer. It requires the JWKS or introspection endpoint on that same origin.
For local TLS, set `MCP_CA_FILE` to the trusted certificate. For public TLS
the system trust store is sufficient.

Set `MCP_MODE=local` for public-key verification. For `MCP_MODE=online`, mount
a private JSON file with `client_id` and `client_secret` and set
`MCP_INSPECTOR_FILE` to its path. Keep the two client identities separate.
Use one worker and a TLS gateway that preserves the resource Host header.

```bash
uv run --frozen uvicorn demo.server:create_app --factory --host 127.0.0.1 --port 8101 --no-access-log --no-proxy-headers
```

The [manual ChatGPT procedure](CHATGPT.md) covers a separate public HTTPS
profile with Compose, Caddy and an external discovery probe. Use a fresh
checkout for it. See the [verification record](VERIFICATION.md) for the tested versions
and limitations.
