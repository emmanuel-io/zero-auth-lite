# Temporary ChatGPT interoperability test

The operator still needs to confirm the VPS and DNS names, run the public
probes and test the actual ChatGPT connection. Record only observed results.
The local preparation checks used disposable example domains, a private
Docker network with no published ports and the Phase 4 images. Compose and
Caddy 2.11.2 accepted the configuration. The issuer served both discovery
documents and JWKS. The MCP container returned its metadata and a 401
challenge. The probe was exercised against the local ASGI apps with simulated
gateway denials. A separate Caddy test with fixed upstream responses verified
the operator IP restriction and filtering of request data from access logs.

## Confirm the target

The example issuer is `https://auth.example.org` and the example resource
is `https://mcp.example.org/mcp`. Replace both example hosts with the
operator's chosen names in the shell variables below. Confirm the
VPS, both hostnames, the operator's public source IP and the existing proxy
before changing DNS or deploying. Use a fresh checkout, new accounts and
a dedicated SMTP identity with STARTTLS on port 587. Use a directly connected
Caddy gateway that sees the actual source address. If an upstream proxy hides
that address, stop until the operator restriction can be verified.

Use a separate working directory and check that the hostnames, loopback ports
18453 and 18454 and Compose project `zal-mcp-live` are free. Check that the
volume `zal-mcp-live_data` is absent. Keep the existing demo's services,
database, keys, users and credentials separate.

## Prepare the issuer

Run the following on the confirmed host in the dedicated checkout. Use Docker
Compose v2, Git, uv and Python 3.12 or 3.13. Set the four shell variables
used below to the confirmed DNS hostnames without schemes, the exact operator
IP and the dedicated SMTP hostname. Use an interactive terminal without
shell tracing. Keep the new operator password in a password manager.

```bash
cd examples/mcp
git log -1 --oneline
uv sync --frozen --no-dev
uv run --frozen --no-dev python -m manual.prepare init \
  "$AUTH_HOST" "$MCP_HOST" "$OPERATOR_IP" "$SMTP_HOST"
sudo chown 10001:10001 .local/issuer.toml
docker compose -f manual/compose.yaml up -d --build issuer
```

Preparation extracts the tracked issuer files at HEAD into `.local/issuer`.
The private directory must be new. It holds a fresh Ed25519 key pair, key ID
and four independent random secrets. The operator and SMTP passwords are
read without echo. The TOML uses deployment mode, host-only secure cookies,
no public registration, no mail reader and 300-second access tokens. The
issuer runs migrations and workers against its own local Docker volume.
The MCP build context excludes `.local`. Only the issuer mounts its TOML.

## Connect the existing proxy

Point the two confirmed DNS names to the selected host. Install the generated
`.local/Caddyfile` as a separate site fragment in the existing Caddy import
directory. Use a new filename such as `zal-mcp-live.caddy`. Preserve the
existing imports and validate the **whole** configuration before reloading
the existing service. For a host-managed Caddy with an existing import glob,
set `CADDY_SITES` to the existing import directory and `CADDY_CONFIG` to
the main Caddyfile. Check that the fragment filename is unused. Use the
actual service name for your installation.

```bash
sudo install -m 0644 .local/Caddyfile "$CADDY_SITES/zal-mcp-live.caddy"
sudo caddy validate --config "$CADDY_CONFIG" --adapter caddyfile
sudo systemctl reload caddy
```

The fragment uses automatic public HTTPS. The issuer forwards only the
protocol and browser interaction paths for other sources. The operator IP
also reaches management and invitation pages. The MCP gateway preserves
Host, strips cookies and only routes the exact resource and its metadata.
The issuer skips access logging. The MCP log retains HTTP status, timing
and a fixed endpoint label while discarding the request and response headers.
Check that existing proxy logging and tracing respect these restrictions.
Avoid verbose logging and request dumps. [Caddy access logging](https://caddyserver.com/docs/caddyfile/directives/log)

Open `https://<AUTH_HOST>/management/operator` from the allowed address.
After the bootstrap operator can sign in, remove the `[bootstrap]` section
from the private TOML without printing it. Preserve owner 10001 and mode
0600, then recreate just the issuer to pick up the edited file.

```bash
sudo sed -i '/^\[bootstrap\]$/,/^$/d' .local/issuer.toml
sudo chown 10001:10001 .local/issuer.toml
sudo chmod 0600 .local/issuer.toml
docker compose -f manual/compose.yaml up -d --force-recreate issuer
```

## Register the resource and its inspector

1. Create a disposable organization and invite a non-operator member with
   a mailbox you control. Accept the invitation from the allowed IP. Use a
   separate browser profile for this member and keep the operator session
   separate.
2. Under `/management/operator/oauth2/resources`, register the exact URI
   `https://<MCP_HOST>/mcp` including the path and without a trailing slash.
   Assign `data:read data:write openid email profile`. Copy the resource ID.
3. Under `/management/operator/oauth2/clients`, create a confidential client
   with the client credentials grant, empty scopes and no redirects. Under
   **Resource permissions** select `resource_bound`, leave **Authorization
   grants** empty and enter the resource ID under **Access token introspection**.
   This grants inspection only. Save the one-time credential locally with the
   following commands. Only MCP receives this file.

```bash
uv run --frozen --no-dev python -m manual.prepare inspector
sudo chown 10002:10002 .local/inspector.json
docker compose -f manual/compose.yaml config --quiet
docker compose -f manual/compose.yaml up -d --build mcp
```

## Verify externally before adding ChatGPT

From a clean checkout on a different network and outside the operator IP,
run the following with the confirmed hostnames. No credentials or private
files are needed. Check independently that neither backend port is reachable
from that network.

```bash
cd examples/mcp
uv sync --frozen --no-dev
uv run --frozen --no-dev python -m manual.check "$AUTH_HOST" "$MCP_HOST"
```

The probe checks certificates using system trust, compares both discovery
documents and the exact resource, checks RFC 9207, S256 and public JWKS,
and expects OAuth 400 responses without redirects for incomplete requests.
It checks private routes with an untrusted forwarded header and verifies
the 401 Bearer challenges on MCP GET and POST. Stop on any failure. A 401
establishes the public transport boundary. The authenticated SDK exchange
is a separate step.

## Configure the predefined OAuth client

In [ChatGPT Plugins](https://chatgpt.com/plugins), select **+** and
**Add custom MCP server**. Name the test connection and enter
`https://<MCP_HOST>/mcp` under **Connection**. Select OAuth with an existing
client. Check workspace permissions if this option is missing.
[OpenAI connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt)

Copy the exact redirect shown on the connection's management page. For
RFC 9207, OpenAI documents `https://chatgpt.com/connector_platform_oauth_redirect`.
If the UI instead shows the callback-ID-specific form
`https://chatgpt.com/connector/oauth/{callback_id}`, use only its concrete
value. Record which mode was displayed. If only automatic registration is
offered, stop and record the options. [OpenAI authentication guide](https://developers.openai.com/plugins/build/auth)

1. Under `/management/operator/oauth2/clients`, create a **public** client
   with authorization code and refresh grants, mandatory consent and the
   single exact redirect. Use the client UUID in ChatGPT, PKCE S256 and
   authentication method `none`. Leave the client secret empty.
2. If the interface requires confidential authentication, use a separate
   confidential authorization-code and refresh client with the same redirect,
   consent and PKCE. Use `client_secret_basic` only if explicitly supported
   by the interface. Enter that client's one-time secret in ChatGPT only.
   If the host requires another method, record the mismatch and stop.
3. For the write-enabled test, assign `data:read data:write openid email profile`
   to the client. Under **Resource permissions** select `resource_bound`.
   Enter the resource ID followed by those same space-separated scopes under
   **Authorization grants**. Leave **Access token introspection** empty.
   The advertised OIDC scopes can be requested by default. Record what the
   host actually requests, separately for each consent.
4. Review the warning and select **Create as a plugin**. Verify that the
   three tools are discovered. Install privately for the test. For a separate
   read-only test, use a fresh grant without `data:write` in the client or its
   assignment. If ChatGPT asks for write up front, record the requested
   scopes and the authorization outcome.

## Observe the live exchange

Use a fresh conversation, type `@` and select the installed plugin. Record
UTC times and results for each step. A tool response must be visible in the
actual tool invocation. A model's description alone is insufficient.

| Step | Evidence to record |
| --- | --- |
| Discovery | Connection outcome, discovered tool names, metadata and initial 401 |
| Login | Redirect reached the expected issuer, selected client authentication method, exact resource match, S256 and state present |
| Consent | Requested scope names including OIDC, consent decision and exact callback match. Deny once, then approve a fresh request. |
| Exchange | Check the callback has one matching issuer and the original state. Record only the match results. Correlate the issuance event with token HTTP 200 and a successful tool call. |
| Identity | Ask for `whoami`. Confirm that the subject and organization match the disposable member. Record the match only. |
| Read and write | Ask for `read_data`, then `write_data` with integer 37, then `read_data` again. Confirm the write prompt and readback. A read-only grant should receive 403 on a write request that reaches the server. |
| Refresh | Wait at least 310 seconds after issuance, then call `read_data`. Match the rotation event to a successful token exchange and readback without a new login. A new authorization-code event means a fresh grant. |
| Revocation | Revoke the member's OAuth2 sessions on the operator's user page immediately after refresh. Call `read_data` again before the new token expires. Record the ordered MCP statuses, token exchanges and any new consent. |
| Reconnect | If needed, reconnect in ChatGPT and repeat `whoami` and `read_data`. Confirm the identity and value 37 with the same running server. |

An MCP 401 after revocation followed by a fresh grant and HTTP 200 is a
rejection followed by reauthorization. A refresh attempt before the next
MCP request can leave no evidence that the old access token was presented.
Record that case as unobserved. A rotation event marked `attempted` alone
does not establish success.

## Collect sanitized evidence

For the host-managed systemd example, use the commands below to extract
only selected event names, statuses and UTC times. The Caddy command uses
`jq` and the standard JSON journal format. Adjust the window to cover the
test. Keep the consent scope names and the observed registration mode in
the operator's record.

```bash
docker compose -f manual/compose.yaml logs --no-log-prefix --timestamps --since 30m issuer |
  awk '/event=oauth2_(authorization_code|token_issued|refresh_rotation|refresh_reuse) / {
         for (i=1; i<=NF; i++) if ($i ~ /^event=oauth2_/) print $1, $i
       }
       /POST \/oauth2\/token -> [0-9][0-9][0-9]/ {
         for (i=1; i<=NF; i++) if ($i == "/oauth2/token") print $1, $i, $(i+2)
       }'
sudo journalctl -u caddy --since '30 minutes ago' -o cat |
  jq -Rr 'fromjson? | select(.endpoint == "mcp" or .endpoint == "metadata") |
    [(.ts | floor | todateiso8601), .endpoint, .status] | @tsv'
```

Keep full callback URLs, credentials, codes, cookies, headers, state values,
PKCE material, tokens, personal identifiers and raw logs out of the report.
For `invalid_target`, compare the exact resource and assignment. For
`invalid_client`, compare client authentication methods. For `invalid_scope`,
compare requested, registered and assigned scopes. For repeated 401s,
check issuer discovery, introspection permission and expiry. A 403 identifies
the missing tool permission.

## Remove the temporary environment

Disconnect the plugin, revoke the temporary sessions and retire the test
credentials. Remove only the two temporary DNS records and the dedicated
Caddy fragment. Validate the remaining proxy configuration before reloading.
From the dedicated checkout, stop the test project and delete its own
database volume and images. Confirm the project and directory before removal.

```bash
sudo rm -- "$CADDY_SITES/zal-mcp-live.caddy"
sudo caddy validate --config "$CADDY_CONFIG" --adapter caddyfile
sudo systemctl reload caddy
docker compose -f manual/compose.yaml down --volumes --rmi local
sudo rm -rf -- .local
```

Remove the disposable checkout and any private copies of its credentials.
Retain only the sanitized test record. Avoid global Docker cleanup.
