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

Real ChatGPT interoperability remains pending an operator deployment.
The local SDK used a manually registered public PKCE client. No live
infrastructure was accessed.
