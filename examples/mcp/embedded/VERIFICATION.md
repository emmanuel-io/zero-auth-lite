# MCP Server local qualification

The standalone image was built once from `056544e` on
`feature/oauth2-mcp-support`. Commit `6dae196` completed the test harness
and removed the superseded entry points. The lab used Docker 29.10.2, Python 3.13.18
in the image, Python 3.12 for the client, MCP SDK 2.4.1 and HTTPX2 2.18.3.
The same image ID was observed on every activation, restart and deactivation.

```text
sha256:f890cabcc14b80e9487602a963d65f8615860340192e23c427a4c3d1196a926d
```

| Check | Result |
| --- | --- |
| Disabled with empty MCP configuration | Readiness and OAuth discovery succeeded. Both MCP paths returned 404. |
| Enabled before resource registration | Metadata returned an empty scope list. The tool endpoint returned a 503 configuration diagnostic. The operator registered the resource and permissions through existing forms. |
| Enabled with inspector credentials | 10 HTTPS tests passed in 67.52 seconds. Live assignment reduction, resource scope reduction and deactivation worked without restart. Old tokens remained invalid after reactivation. |
| Restart | The profile was identical through MCP, the account API and the rendered account form after restart. |
| Disabled again | Both paths returned 404. The account page and API retained the updated name. |
| Standard Python installation | The factory and OpenAPI worked with neither MCP nor HTTPX2 installed. |
| Independent example | All 57 tests passed unchanged using the same standalone image for the issuer. |
| Log scan | 1137 lines checked for generated credentials, signing material, JWTs, Basic and Bearer values, credential query parameters and tracebacks. No matches. |

The SDK exercised tool discovery, browser consent, PKCE, read, write and
readback. Tests also checked missing and duplicate credentials, wrong
audience in both directions, refresh-token rejection, read-only and
write-only boundaries, attempted identity and security-field injection,
invalid names, three members in two organizations, account transfer,
refresh rotation, revocation and expiry. The isolated lab used a 45-second
access lifetime. The operator runbook retains the existing shared lifetime.

The first live policy test used GET on a form submission URL. The
corrected test reads the CSRF field from the resource registry page
and submits the change to the individual resource URL. The local lab
uses a single supervised worker and web process. The application
serializes profile writes to prevent competing SQLite read-to-write
upgrades.

## Canonical checks

Ruff, formatting, mypy, ty, strict Zensical and both frozen lockfile checks
passed with the optional extra installed.
The full canonical run used Python 3.12.13 and two workers with the
repository coverage configuration. It passed 1,948 tests and reported
three failures in the settings and composition references. The reference
pages and two example TOML files now document the new settings. All 14
documentation tests passed on rerun with coverage appended, including
the three earlier failures. This accounts for all 1,951 canonical tests
across the two runs.

| Coverage | [Phase 4 baseline](../VERIFICATION.md) | MCP Server |
| --- | ---: | ---: |
| Executed lines | 12,182 / 12,548 | 12,456 / 12,822 |
| Executed branch destinations | 1,926 / 2,108 | 1,978 / 2,160 |
| Uncovered branch destinations | 182 | 182 |

All 256 executable lines and 48 branch destinations under
`app/mcp_server` were exercised. Comparing the XML reports after
accounting for shifted source lines found zero new or regressed gaps.
The strict 100% branch check still exits with status 1 for the same
182 historical destinations. The coverage configuration is unchanged.

## ChatGPT on the disposable Render demo

The operator reported a successful connection using a predefined public OAuth
client, an empty client secret, `profile:read` and `profile:write`, with OIDC
disabled in the ChatGPT connection settings. The deployed image digest and
commit were unavailable. This is a separate observation from the local lab.

1. ChatGPT authenticated and called `get_my_profile`. It received the first
   and last names.
2. After explicit user confirmation, ChatGPT called `update_my_profile`
   to change the first name.
3. A subsequent `get_my_profile` returned the changed first name.

Earlier attempts failed with a generic connection message. The OIDC setting
differed before the successful attempt. The cause remains unknown. The
observation establishes readback in the running demo. Persistence across
restart, the exact OAuth exchange, separate scope denials, other users,
refresh, revocation and reconnection remain unverified in ChatGPT. The
shared capture inbox and ephemeral SQLite make this a disposable test.

## Dynamic registration trial

The reported manual connection predates DCR. A live DCR result is pending.
Use a fresh disposable connection with no predefined client ID or secret.
Select automatic registration and disable OIDC in the ChatGPT connection
settings for the profile-only trial. Allow the exact callback shown by the
client. Use both profile scopes. Confirm OAuth discovery advertises the
registration endpoint and the issuer identification flag.

Record whether the client registers with HTTP 201 and uses that ID for the
authorization request. Verify the resource, PKCE S256, consent, issuer and
successful token exchange. Read both names, approve a first-name change,
and read again. Check the last name is unchanged. Record the observed
outcome of reconnecting separately. A database reset discards the dynamic
client. Recreate a connection that keeps using a stale ID.

Keep only sanitized status codes, tool names, scopes, configuration choices
and equality checks. Omit personal data, IDs, secrets, codes, tokens and
raw request or response logs.
