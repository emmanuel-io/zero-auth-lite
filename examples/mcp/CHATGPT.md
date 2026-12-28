# Manual ChatGPT interoperability checklist

This is a preparation guide for a temporary, operator-controlled environment.
The local lab uses loopback addresses and its own certificate. ChatGPT requires
a reachable HTTPS service with a publicly trusted certificate. The local
tests establish SDK interoperability only.

## Prepare a separate test environment

Use two dedicated public hosts and a fresh database. Choose a trusted operator
source address and a private location for the configuration files. Replace
the example domains in all three templates under `manual/`.

- `issuer.toml.example` configures deployment mode, host-only secure cookies,
  exact issuer `https://auth.example.org`, SMTP with STARTTLS for invitations,
  disabled self-registration, and five-minute access tokens. Supply fresh
  independent secrets, a new signing key pair and a unique key ID. The
  repository's `scripts/generate_keys` can generate the key pair in a private
  terminal. Keep its output outside logs and source control. Use an operator
  mailbox you control and remove bootstrap credentials after first startup.
- `mcp.env.example` selects online validation for
  `https://mcp.example.org/mcp`. Use the example's own Dockerfile. Mount the
  inspector JSON only into the MCP process. Use system CA trust for the
  public issuer. Keep the issuer's signing key inside Zero Auth Lite.
- `Caddyfile` provides a gateway template. Replace `192.0.2.10` with the
  verified operator source. Use it only with a directly connected gateway
  that sees the actual source address. Protect the management surfaces at
  the network boundary and keep backend ports private. The public allowlist
  covers login, consent, protocol routes, discovery and static files. The MCP
  gateway preserves Host and drops cookies. Disable request logging for
  credentials and callback URLs. Apply request limits at the gateway.

On the temporary host, bind the canonical standalone server to loopback
port 8000 and the independent example to loopback port 8101. Use the
canonical standalone image with `ZA_CONFIG_FILE` selecting the private TOML.
The standalone process runs migrations and workers. With the gateway and
certificate prerequisites in place, the following commands illustrate the
container layout for the operator to execute. The files named below must be
readable only by the intended container users and the operator. Grant
read access to UID 10001 for the issuer TOML and UID 10002 for the inspector
JSON. Keep the parent directory private and outside both build contexts.

```bash
# From the repository root, limit the build context to tracked issuer files
git archive HEAD app alembic alembic.ini docker/Dockerfile pyproject.toml uv.lock | \
  docker build --target standalone -f docker/Dockerfile -t zal-manual-issuer -
docker build -t zal-manual-mcp examples/mcp
docker run -d --name zal-manual-issuer -p 127.0.0.1:8000:8000 \
  -e ZA_CONFIG_FILE=/run/issuer.toml \
  -v "$PWD/private/issuer.toml:/run/issuer.toml:ro" \
  -v zal-manual-data:/data zal-manual-issuer
docker run -d --name zal-manual-mcp -p 127.0.0.1:8101:8101 \
  --env-file private/mcp.env \
  -v "$PWD/private/inspector.json:/run/demo/inspector.json:ro" \
  zal-manual-mcp uvicorn demo.server:create_app --factory --host 0.0.0.0 \
  --port 8101 --no-access-log --no-proxy-headers
```

Serve the edited Caddyfile with Caddy on the gateway after verifying its
operator restriction and the public certificate configuration. The gateway
must terminate TLS and route the two hosts to their separate backends.
Start the issuer first. Use the operator-only management UI to provision the
clients and inspector file before starting the MCP container. Verify that
neither backend port is externally accessible. Check that public requests to
`/management`, `/api/v1/server` and the mail reader are denied.

## Configure the predefined OAuth client

In ChatGPT's MCP server management interface, use the HTTPS endpoint
`https://mcp.example.org/mcp` and choose OAuth with a predefined client.
The current OpenAI guide supports predefined clients and specifies the stable
callback for issuers that advertise RFC 9207 and return the exact issuer.
Copy the redirect shown by the management page for your connection. The
expected stable URI is **`https://chatgpt.com/connector_platform_oauth_redirect`**.
If the page displays the callback-ID-specific form
`https://chatgpt.com/connector/oauth/{callback_id}`, register its concrete
value only. If the interface offers only CIMD or dynamic registration, record
the surface and the available options and stop. [OpenAI authentication guide](https://developers.openai.com/plugins/build/auth)

1. As the operator, open `/management/operator` and invite a non-operator
   member with a mailbox you control. Accept the invitation from the
   allowed source address and use that member for tool calls.
2. Under `/management/operator/oauth2/resources`, register the exact resource
   `https://mcp.example.org/mcp` and give it
   `data:read`, `data:write`, `openid`, `email` and `profile`. The last three
   match the OIDC discovery document. ChatGPT may request advertised OIDC
   scopes by default. Copy the resource ID from the operator page.
3. Under `/management/operator/oauth2/clients`, register a **public** client
   with authorization code and refresh grants,
   mandatory consent and the single exact redirect. Select `resource_bound`
   in **Resource permissions**. Under **Authorization grants**, enter the
   resource ID followed by the space-separated permitted scopes on one line.
   Leave **Access token introspection** empty. Use the public
   client's UUID in the host, with PKCE S256 and authentication method
   `none`. Leave the client secret empty. For the read-only run, omit
   `data:write` from the client and assignment; request only read and
   the required OIDC scopes.
4. Create a separate confidential client with the client credentials grant,
   an empty scope list and no redirect. Select `resource_bound`, leave
   **Authorization grants** empty and enter only the resource ID under
   **Access token introspection**. This sets `can_introspect=true` with null
   grant scopes. Store its one-time secret and ID in the server-only
   inspector file using the following JSON structure. The inspector never
   supplies the ChatGPT client identity.

```json
{"client_id": "INSPECTOR_UUID", "client_secret": "ONE_TIME_INSPECTOR_SECRET"}
```

## Record the manual run

- Check the 401 challenge, the metadata under
  `/.well-known/oauth-protected-resource/mcp`, the exact resource and
  issuer, and the issuer's `/.well-known/oauth-authorization-server`.
  Confirm S256, `none` and `authorization_response_iss_parameter_supported`.
- Start linking. Confirm the request uses the registered callback, the exact
  resource, state and S256. Sign in as the member. Check the client name,
  resource and scopes on the consent page. Deny once, then approve a fresh
  request. Verify the callback has one matching issuer and the original state.
- Confirm the token exchange uses the same resource. Call `whoami` and
  `read_data`. A read-only grant must fail `write_data` with 403 and
  `data:write`. If the host requests write up front, record the requested
  scopes and outcome. For a separate write-enabled run, explicitly grant
  write, reauthorize, save an integer and read it back.
- After the five-minute lifetime, invoke a tool and check for a successful
  refresh without a new password prompt. Check the issuer's rotation event
  and confirm the account and resource are unchanged.
- Revoke the member's OAuth2 sessions under the operator's user page. In
  online mode the next request must fail with 401. Record whether the host
  asks to reconnect. Disconnect
  and remove the disposable clients, users and resource. Retire the temporary
  service and credentials.

Record only timestamps, HTTP statuses, public endpoint paths, scope names,
the host's displayed registration mode and redacted event names. An
`invalid_target` suggests a resource mismatch or missing assignment.
An `invalid_client` suggests a registration or authentication-method mismatch.
An `invalid_scope` calls for checking all three scope lists, including OIDC.
Repeated 401 responses warrant checking TLS trust, discovery, inspector
assignment and expiry. A 403 names the missing tool permission. Never copy
authorization headers, full callback URLs, cookies, tokens or passwords into
the test record.
