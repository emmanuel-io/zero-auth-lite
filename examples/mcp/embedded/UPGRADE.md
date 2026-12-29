# MCP Server activation and deactivation

The MCP Server is experimental. The public demo is its first planned
deployment. Only the operator performs live checks and changes. Keep
service configuration, credentials and evidence private. Retain the
existing public registration policy, mail capture and account flows.

## Preflight

Verify that the current standalone image includes the `mcp` extra. If the
current deployment predates the feature, adopt a qualified standard image
through the ordinary release procedure first. Subsequent changes use the
same image. Record its digest and confirm that the service retains its
SQLite database, runtime directory, configuration and signing material.
The MCP Server adds no schema migration or additional worker.

Check that the application can reach the trusted HTTPS issuer's discovery
and introspection endpoints with certificate validation and no redirects.
Use the normal proxy and trusted-host configuration. Forward the public
Host, Authorization and MCP headers on the two MCP paths. Strip browser
cookies there. Disable debug, SQL echo, body logging, credential-bearing
access logs and caching of tool results.

## Register dedicated identities

Use the operator UI under `/management/operator`. Keep an inventory of
the new IDs for deactivation. Use a disposable member in a new test organization
and a separate browser profile for the operator. Test with invented names.
Confirm the account is active and verified through the existing mail capture.

1. Under **Protected resources**, register the exact HTTPS origin plus
   `/mcp`, without a trailing slash. Assign `profile:read profile:write`.
   Check discovery for any OIDC scopes the client requests. If required and
   approved, include only those scopes on the resource, client and assignment.
   OIDC `profile` and MCP `profile:read` are distinct permissions.
2. Register a confidential inspector with `client_credentials`, empty scopes,
   no redirects and no machine organization access. Under **Resource permissions**
   select `resource_bound`, leave **Authorization grants** empty and add only
   the new resource ID under **Access token introspection**. Save its one-time
   secret directly in private storage. This identity performs HTTP inspection
   with Basic authentication and receives no user grant.
3. Create a separate manually registered ChatGPT client with
   `authorization_code`, `refresh_token`, consent enabled and S256 PKCE.
   Copy the exact callback shown by ChatGPT for this connection. Match the
   public or confidential client mode to the actual linking interface and
   an advertised token endpoint authentication method. Use a dedicated
   client secret only for confidential mode. Set **User organization access**
   to `single` with the test organization ID. Choose `resource_bound` and
   enter the resource ID followed by the approved scopes under **Authorization
   grants**. Leave introspection empty. For a read-only trial, register a
   separate client with only `profile:read` and any required OIDC scopes.
   Keep existing clients and global lifetimes intact.

Check the current [OpenAI authentication guide](https://developers.openai.com/plugins/build/auth)
for callback and OIDC requirements. If the linking surface requires a method
outside the supported manual registration flow, record the incompatibility
and stop the connection attempt.

When OIDC is enabled, inspect the issuer's OpenID configuration separately
from OAuth discovery. An `openid` grant can issue a signed ID token for the
client. The client verifies the issuer, audience and signature using the
published JWKS. Optional `email` and `profile` scopes disclose identity
claims to that client. Send only the access token with the MCP audience
to `/mcp`. The canonical UserInfo endpoint requires its own eligible
default-audience access token with `openid`.

## Activate on Render

1. In the Render dashboard, select the existing standalone service and
   open **Environment**. Set `MCP_SERVER_ENABLED=true`. Add the dedicated
   inspector's client ID and secret using the technical environment variables
   below. For a private trust root only, provide a readable CA bundle via
   `ZA_MCP_SERVER__CA_FILE`. Keep the existing HTTPS OAuth issuer and
   authorization-code flow enabled. The resource is derived from that
   issuer's origin, independently of request headers.
2. Select **Save and deploy** to redeploy the existing build. This applies
   the environment at startup without a rebuild, Git changes or a CI run.
   Confirm that the image digest, storage and worker topology match the
   preflight record. See [Render environment variables](https://render.com/docs/configure-environment-variables).
3. Check startup, readiness, login, account pages and the operator UI.
   A missing or inactive resource returns 503 at `/mcp` and an empty
   scope list in metadata. Register or activate it through the UI.
   A missing inspector also returns 503. Check the inspector settings
   and its introspection assignment. The operator can change resource
   policy and client assignments while the application is running.

```dotenv
MCP_SERVER_ENABLED=true
ZA_MCP_SERVER__INSPECTOR_CLIENT_ID=<dedicated-inspector-id>
ZA_MCP_SERVER__INSPECTOR_CLIENT_SECRET=<dedicated-inspector-secret>
```

Use the settings only in private runtime configuration. Once the resource
and inspector are configured, an anonymous request should receive a 401
Bearer challenge with the exact metadata URI and `profile:read`. Confirm
the issuer and audience in discovery. Set `ORIGIN` to the verified public
HTTPS origin in the operator's own shell.

```bash
curl -fsS "$ORIGIN/health/ready"
curl -fsS "$ORIGIN/.well-known/oauth-authorization-server"
curl -fsS "$ORIGIN/.well-known/oauth-protected-resource/mcp"
curl -sS -i "$ORIGIN/mcp"
```

## Phase 5 evidence after deployment

Connect ChatGPT manually. Authenticate as the disposable member and approve
the intended scopes. Call `get_my_profile`, change the first name with
`update_my_profile`, read again and compare with `/management/account`.
Verify a read-only grant cannot write. Wait through the configured access
token lifetime and repeat the read. Distinguish refresh from a new code
exchange. Revoke the test member's OAuth2 session and retry before expiry.
Record the first rejection and any subsequent reauthorization separately.

Keep only UTC times, image revision, client mode, requested scopes, status
codes, consent outcome, tool names, equality checks and the observed refresh
and revocation sequence. Omit names, email, identifiers, full URLs with
query strings, cookies, secrets, codes, tokens, screenshots of credentials
and raw request or response logs.

## Deactivate on Render

Set `MCP_SERVER_ENABLED=false` and choose **Save and deploy**. The same
image restarts without MCP routes or SDK startup. Confirm both endpoints
return 404 and the account page retains its data. Verify health, login,
OAuth discovery and mail delivery. The profile update is an ordinary
committed account change.

For permanent removal, revoke the dedicated test sessions, disable the
ChatGPT client, inspector and resource in the operator UI, then remove
the inspector settings from the service. Check the recorded IDs and
assignments before retiring any disposable members or organization.
Preserve existing data, the runtime directory, unrelated registrations
and the database volume. The isolated lab cleanup applies only to the
fresh local test stack.
