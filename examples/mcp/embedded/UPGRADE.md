# Render upgrade, MCP Server activation and recovery with persistent storage

For the ephemeral public demo, follow the [disposable demo setup](README.md#disposable-public-demo).
This runbook covers an existing persistent installation with operator-managed
clients. The MCP Server is experimental. Only the operator performs live checks and changes. Keep
service configuration, credentials and evidence private. Retain the
existing public registration policy, mail capture and account flows.

## Preflight

Wait for the GitHub prerelease and successful publication of
`ghcr.io/emmanuel-io/zero-auth-lite:0.3.0-rc.3`. Match its digest to
the release workflow summary. Use the existing image-backed Render service
and schedule a maintenance window. A service with a persistent disk has
downtime during deployment.

1. In **Settings → Image** and the last successful deploy record, privately
   save the exact current image URL, deployed digest and deploy ID. For
   `ghcr.io/emmanuel-io/zero-auth-lite:0.2.0` the locally verified release
   reference is
   `ghcr.io/emmanuel-io/zero-auth-lite@sha256:5ec14352aebf5fdbae30bbcbb9abc0881179b8c923784e339fd4fee3c2482f48`.
   Compare it with the live record. Use the actual deployed reference for
   recovery. Stop if the previous image or schema cannot be identified.
2. Record the disk mount, service settings and secret references. Preserve
   the existing `ZA_CONFIG_FILE` or environment configuration, signing keys
   and key ID, hash secrets, issuer, trusted hosts and proxies, secure cookies,
   CSRF origins, mail capture, registration policy and token lifetimes.
   Keep one instance, the standalone command, Render's `PORT`, the existing
   persistent `ZA_DB_PATH` (image default `/data/zero-auth-lite.db`) and
   writable `ZA_RUNTIME_DIR` (default `/run/zero-auth-lite`).
3. Check `alembic current --check-heads` in the existing service shell.
   For 0.2.0 expect `20261201_0002`. Take a fresh SQLite online backup
   with the [backup procedure](../../../docs/operations/backups.md) and
   escrow matching configuration separately. Keep the encrypted backup off
   the service disk, verify integrity and rehearse recovery on an isolated
   copy. Record the checkpoint time and account for later writes. A daily
   disk snapshot alone can miss recent changes.

   For an environment-configured service, run the following in the Render
   shell. This creates a private, temporary backup and checks its schema
   and integrity. Transfer it securely to operator-controlled storage
   before deployment. For TOML configuration use the same command with
   the verified database path in place of the image default.

   ```bash
   python - <<'PY'
   import os
   import sqlite3
   import tempfile
   from contextlib import closing
   from pathlib import Path

   path = Path(os.environ["ZA_DB_PATH"]).resolve(strict=True)
   target = Path(tempfile.mkdtemp(prefix="zero-auth-backup-")) / "before.db"
   with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as source:
       with closing(sqlite3.connect(target)) as backup:
           source.backup(backup)
           if backup.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
               raise SystemExit("Backup integrity check failed")
           print(backup.execute("SELECT version_num FROM alembic_version").fetchall())
   print(target)
   PY
   ```

Check that the application can reach the trusted HTTPS issuer's discovery
and introspection endpoints with certificate validation and no redirects.
Use the normal proxy and trusted-host configuration. Forward the public
Host, Authorization and MCP headers on the two MCP paths. Strip browser
cookies there. Disable debug, SQL echo, body logging, credential-bearing
access logs and caching of tool results.

## Upgrade with MCP disabled

1. In **Environment**, leave MCP unset or stage `MCP_SERVER_ENABLED=false`
   using **Save only**. In **Settings → Image**, edit the image URL to
   `ghcr.io/emmanuel-io/zero-auth-lite:0.3.0-rc.3` and save. If saving
   does not start a deploy, use **Manual Deploy → Deploy latest reference**
   once. Check the deployed digest against the published version.
2. The standalone command runs `alembic upgrade head` before the web process
   and combined worker start. The OAuth2 migration adds the resource registry,
   client assignments and grant bindings even with MCP disabled. Existing
   clients retain their default audience. In the service shell check
   `alembic current --check-heads` for `20261228_0003`.
3. Check `/health/live`, `/health/ready`, existing login, account pages,
   OAuth discovery, an existing client flow and captured mail delivery.
   Expect 404 on both MCP paths. Confirm the existing signing key ID and
   the persistent database before registering test clients.

## Register dedicated identities

Use the operator UI under `/management/operator`. Keep an inventory of
the new IDs for deactivation. Use a disposable member in a new test organization
and a separate browser profile for the operator. Test with invented names.
Confirm the account is active and verified through the existing mail capture.

1. Under **Protected resources** (`/management/operator/oauth2/resources`),
   register the exact HTTPS origin plus
   `/mcp`, without a trailing slash. Assign `profile:read profile:write`.
   Select **Active**, click **Register resource** and copy the resource UUID.
   ChatGPT requests advertised OIDC scopes by default. If OIDC discovery
   advertises `openid email profile`, approve their disclosure for the
   disposable identity before including them on the resource, client and
   assignment. Stop if the requested permissions exceed the approved set.
   OIDC `profile` and MCP `profile:read` are distinct permissions.
2. Under **OAuth2 clients** (`/management/operator/oauth2/clients`), register
   an active confidential inspector with `client_credentials`, empty scopes,
   no redirects and no machine organization access. Under **Resource permissions**
   select `resource_bound`, leave **Authorization grants** empty and add only
   the new resource ID under **Access token introspection**. Save its one-time
   secret and client ID directly in private storage. Select **Require an
   assigned resource** for `resource_bound` and click **Save permissions**.
   This identity performs HTTP inspection
   with Basic authentication and receives no user grant.
3. After activation and discovery below, create a separate active ChatGPT client with
   `authorization_code`, `refresh_token`, consent enabled and S256 PKCE.
   Copy the exact callback shown by ChatGPT for this connection. Match the
   public or confidential client mode to the actual linking interface and
   an advertised token endpoint authentication method. Use a dedicated
   client secret only for confidential mode. Set **User organization access**
   to `single` with the test organization ID. Choose `resource_bound` and
   enter the resource ID followed by the approved scopes under **Authorization
   grants**. For example, enter one line
   `<resource-uuid> profile:read profile:write openid email profile` when
   all five scopes are approved. Use the same scope list in **Scopes**.
   Leave introspection empty and save permissions. For a read-only trial, register a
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

1. After registering the resource and inspector, select the existing standalone service and
   open **Environment**. Set `MCP_SERVER_ENABLED=true`. Add the dedicated
   inspector's client ID and secret using the technical environment variables
   below. For a private trust root only, provide a readable CA bundle via
   `ZA_MCP_SERVER__CA_FILE`. Keep the existing HTTPS OAuth issuer and
   authorization-code and refresh flows enabled. Verify
   `ZA_OAUTH2__AUTHORIZATION_CODE_ENABLED=true`,
   `ZA_OAUTH2__REFRESH_TOKEN_ENABLED=true` and
   `ZA_OAUTH2__CLIENT_CREDENTIALS_ENABLED=true` in the effective settings.
   Retain `ZA_OAUTH2__ISSUER` exactly, `ZA_DB_ECHO=false` and
   `ZA_APP__LOG_LEVEL=INFO` or a higher threshold. The resource is derived from that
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

Set `ORIGIN` to the verified HTTPS origin of the installation. For an issuer with
a path, append that path to the OAuth discovery URL. Expect the protected
resource to equal `$ORIGIN/mcp`, `authorization_servers` to contain the
exact issuer, both tool scopes and header-only bearer transport. Check
the OAuth document for the same issuer, `authorization_response_iss_parameter_supported=true`,
S256, the two grants, supported client authentication and HTTPS authorize,
token and introspection endpoints. If OIDC is enabled, verify its issuer,
scopes and JWKS separately at the issuer's `/.well-known/openid-configuration`.

## ChatGPT qualification

For the optional DCR trial, follow the [dynamic registration instructions](README.md#optional-dynamic-client-registration)
and [verification checklist](VERIFICATION.md#dynamic-registration-trial).
The steps below use manual registration. For a public demo, use its existing
callback allowlist and skip the persistent installation procedure.

1. In [ChatGPT Plugins](https://chatgpt.com/plugins), choose **+ → Add custom
   MCP server** in an authorized workspace. Enter a test name and description,
   select a public connection, and enter the exact `$ORIGIN/mcp` URL.
   Choose OAuth with a predefined client. Copy the exact callback displayed
   for this connection. The expected ChatGPT callback for this RFC 9207 issuer is
   `https://chatgpt.com/connector_platform_oauth_redirect`. Use the displayed
   value even if it is connection-specific. Complete client registration
   above, then enter its ID and, only for confidential mode, its own secret.
   Match `none`, `client_secret_basic` or enabled `client_secret_post` to
   discovery. Stop if the interface only offers an unsupported registration
   method or requires UserInfo with the MCP token.
2. Review the risk prompt, create the plugin and connect. Sign in as the
   disposable member in a separate browser profile. Confirm the intended
   client, resource and scopes before approving consent. Check the
   authorization request for `response_type=code`, the exact resource,
   state and `code_challenge_method=S256`. Compare callback `iss` with
   discovery without saving the URL. Confirm successful exchange and that
   ChatGPT discovers only the two profile tools.
3. Install the plugin and select it with `@` in a new conversation.
   Ask it to call `get_my_profile` and compare the result with
   `/management/account`. Ask it to call `update_my_profile` with an
   invented `first_name` and approve the change. Read again in a new
   conversation and reload the account page. Verify the first name
   persisted and the last name stayed the same.
4. Connect with the separate read-only client. Verify a read succeeds and
   an attempted write leaves the name unchanged. Record a server rejection
   as 403 `insufficient_scope` only if observed. A client-side block alone
   leaves the server check unverified.
5. After the configured access lifetime, repeat a read. Correlate the
   successful call with `oauth2_refresh_rotation` on the same session and
   no new `oauth2_token_issued` code exchange. The log records an attempt,
   so require a successful subsequent call. If the evidence is ambiguous,
   mark rotation unverified. Revoke only the disposable member's OAuth2
   session in the operator user page. Retry before expiry, record the
   first rejection, then reconnect with fresh authorization and read again.
   Use **Delete OAuth2 sessions** on the disposable member's operator page
   only after confirming that all of that member's grants are disposable.

Record each check as passed, failed or unobserved. For a failure, identify
the first failing boundary (Render transport, discovery, client registration,
authorization, token exchange, introspection or tool execution). Preserve
the sanitized outcome for a subsequent correction and prerelease.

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

## Recover the previous image

Use deactivation first for an MCP-only issue. It retains the current schema
and all committed profile updates. For a full rollback, stop writes and
workers, preserve a second consistent backup of the current state and
confirm the database head. An image-only rollback is safe only when the
database already matches the previous image. Version 0.2.0 cannot start on
`20261228_0003`.

For a migrated database, rehearse recovery offline. The RC downgrade
refuses restricted clients, resource assignments and bound transactions,
codes or sessions. Never force it, stamp the database, or broaden permissions
to bypass those checks. If the guards prevent downgrade, keep MCP disabled
while arranging recovery. Obtain explicit approval for any loss of writes
after the checkpoint, including account changes and revocations.

If the database has no restricted policy, assignments or bound grant
records, an operator can rehearse `alembic downgrade 20261201_0002`
using the RC image on a copy. Verify the resulting database with the old
image. Use this route only with exclusive offline access and an approved
recovery plan. Otherwise use the pre-upgrade backup.

With that approval, restore the verified pre-upgrade SQLite backup and
matching configuration using the rehearsed offline procedure. Keep the
current backup separate. Use the existing disk and avoid mixing restored
database files with newer WAL or SHM files. If exclusive access is unavailable,
stop and arrange supported offline recovery before changing the image.
Review intervening security changes and revoke affected restored sessions
before reopening access.

Restore the recorded environment, remove the new MCP variables and set
**Settings → Image** to the saved previous digest. Deploy once, verify the
digest, schema head, readiness, signing keys, login, existing clients and
mail delivery. Confirm both MCP paths return 404 on 0.2.0. Preserve
the recovery record and backups until the operator accepts the result.
