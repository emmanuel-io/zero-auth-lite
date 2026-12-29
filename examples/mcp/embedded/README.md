# Experimental MCP Server

Zero Auth Lite can expose two self-service tools through MCP Streamable HTTP.
The standard standalone image includes the locked dependencies and starts with
the MCP Server disabled. The public demo is the first planned deployment.

Set `MCP_SERVER_ENABLED=true` before startup to activate the routes and SDK
lifespan. Set it to `false` or omit it to disable both. The canonical settings
also accept `ZA_MCP_SERVER_ENABLED`. Use a single spelling. For a Python
installation, install the optional extra with `uv sync --frozen --extra mcp`.
The disabled application runs without it. The [independent example](../README.md)
demonstrates a separate resource server using only public OAuth interfaces.

## What the two tools can do

| Tool | Required scope | Input | Result |
| --- | --- | --- | --- |
| `get_my_profile` | `profile:read` | Empty object | First and last names |
| `update_my_profile` | `profile:write` | `{"first_name":"Demo"}` | Success after commit |

The write uses the existing first-name contract, including its 64-character
limit and prohibition on line breaks. The account page at
`/management/account` reads the same persisted value. A write-only grant gets
an acknowledgement without a profile. Extra arguments, including identity,
organization and account-security fields, fail before dispatch.

## How authority reaches the profile

1. The client follows the Bearer challenge from `/mcp` to
   `/.well-known/oauth-protected-resource/mcp`. The client sends the exact
   resource URI during authorization. The user signs in and approves scopes.
   The authorization code is exchanged with its S256 verifier.
2. The [MCP transport](../../../app/mcp_server/server.py) requires a single Bearer header.
   Every request performs HTTPS discovery and HTTP introspection using the
   dedicated confidential inspector. The [online verifier](../../../app/mcp_server/authorization.py)
   checks the active result, issuer, exact audience and resource, expiry,
   verified subject, organization and client identifiers. There is no token
   cache. Failure returns 401. Missing tool scopes return 403 with the
   required scope. The inspector only checks tokens assigned to its resource.
3. [Profile dispatch](../../../app/mcp_server/profile.py) resolves the verified public subject and
   organization together against current membership in a fresh SQLite
   transaction. It rechecks active, verified user eligibility and intersects
   the operation's scope with baseline member permissions. It passes a
   profile-only actor to the canonical permission check and `UserSelfService`.
   Tool annotations guide the client. The server independently checks authority.
4. The service validates the patch and uses the ordinary lifecycle update.
   The transaction commits before success. The single web process serializes
   MCP writes before the first database read to prevent stale WAL snapshots
   during competing writes. Online introspection happens before the transaction.
   Revocation takes effect on the next request.

The [application factory](../../../app/main.py) registers both paths only
when enabled. The [canonical lifespan](../../../app/lifespan.py) initializes
the SDK after bootstrap and stops it before database disposal. The standalone
launcher supervises the same web process and maintenance worker in both modes.

The exact resource is the HTTPS issuer origin plus `/mcp`. Register it in
the existing operator interface. The metadata lists the intersection of
the registered scopes and the two tool scopes. With an absent or inactive
registration, the metadata lists no scopes and `/mcp` returns 503 with a
registration diagnostic. A missing inspector also gives a configuration
diagnostic. The account and operator pages stay available. Registry changes
take effect on the next request. Inspector credentials and activation are
startup settings. See the [operator runbook](UPGRADE.md).

Embedding reduces process isolation. A compromised SDK or tool shares the
issuer process, database access and signing configuration. HTTPS introspection
preserves the authorization boundary but cannot provide process isolation.
Use disposable identities and keep HTTP body, SDK tracing, database echo
and access logs disabled.

## Local Docker qualification

Use Python 3.12, uv, OpenSSL and Docker Compose v2. Start from the repository
root with a clean committed checkout, an unused `examples/mcp/.local`, free
loopback port 18443 and unused `zal-mcp-profile` volumes. The lab builds a Git
archive of HEAD. It creates private test credentials, a two-day TLS certificate,
two disposable organizations, three invited members, a public PKCE client
and a separate confidential inspector. Its 45-second token lifetime and
disabled public registration apply only to this lab.

```bash
cd examples/mcp
uv sync --frozen --python 3.12
uv run --frozen python -m embedded.lab prepare
docker compose -f embedded/compose.yaml up --build -d issuer
docker compose -f embedded/compose.yaml images issuer
curl --cacert .local/tls.crt -i https://127.0.0.1:18443/mcp
MCP_SERVER_ENABLED=true docker compose -f embedded/compose.yaml up -d --force-recreate --no-build issuer
uv run --frozen python -m embedded.lab provision
MCP_SERVER_ENABLED=true docker compose -f embedded/compose.yaml up -d --force-recreate --no-build issuer
docker compose -f embedded/compose.yaml images issuer
curl --cacert .local/tls.crt https://127.0.0.1:18443/health/ready
uv run --frozen pytest -q embedded/test_profile.py
```

Wait for `/health/ready` after each startup. The first `/mcp` request returns 404.
Provisioning checks the unregistered 503, then uses the existing operator
forms for the resource and its grants. The second recreation loads the local
inspector credentials from `.local/mcp.env`. Both activations use the
same image ID. Tests exercise real consent, the SDK, account UI, live policy
changes and revocation. A disposable member can inspect the account at
`https://127.0.0.1:18443/management/account` with the local certificate
and the login material in `.local/clients.json`.

Restart `issuer` and inspect the same account. Disable MCP with the same
image and check both paths return 404 while the account retains the new name.

```bash
MCP_SERVER_ENABLED=false docker compose -f embedded/compose.yaml up -d --force-recreate --no-build issuer
```

Only for this fresh local lab, remove its containers, test volumes and files
after verification.

```bash
docker compose -f embedded/compose.yaml down --volumes
rm -r .local
```

See the [local qualification record](VERIFICATION.md) and the
[activation and deactivation runbook](UPGRADE.md) for a shared demo database.
Run the independent suite from a fresh lab directory using its own instructions.

## Future management experiments

Later experiments could explore client and resource configuration, users and
organizations, scope and permission policy, session and token lifecycles,
interoperability checks, device authorization and temporary IoT test environments.
Each would need explicit authority, isolation and tests for the proposed
operations. The current surface is limited to the two self-service tools.
