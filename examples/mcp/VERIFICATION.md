# Phase 4 interoperability record

## Environment

The isolated Docker Compose lab used Linux, Docker Engine 29.10.2,
Caddy 2.11.2, Python 3.13.18 in both images and Python 3.12.13 for the
independent test client. The canonical image was built from the tracked
server files at `5c5b0a4`. The client and server used the official Python SDK
`mcp==2.4.1` and `mcp-types==2.4.1`. The client negotiated **2026-07-28** with
both resource servers. The [example lockfile](uv.lock) pins all dependencies
and artifact hashes. The issuer uses its [existing lockfile](../../uv.lock).

| Component | Tested versions |
| --- | --- |
| HTTP | httpx2 2.18.3, httpcore2 2.18.3, h11 0.16.0 |
| ASGI | Starlette 1.11.2, Uvicorn 0.58.0, AnyIO 4.16.0, sse-starlette 5.0.0 |
| Token validation | joserfc 1.8.0, cryptography 51.0.1, PyJWT 2.15.1 (SDK dependency) |
| Schemas | Pydantic 2.14.4, pydantic-core 2.50.5, jsonschema 4.26.0 |
| Tests and lint | pytest 9.2.0, pytest-asyncio 1.5.0, Ruff 0.17.8 |

The issuer was `https://127.0.0.1:18443`. A used online introspection at
`https://127.0.0.1:18444/mcp/a`. B used local JWT verification at
`https://127.0.0.1:18444/mcp/b`. Both accepted grants from the manually
registered public client with the fixed callback
`https://client.example.org/oauth/callback`. The separate confidential
inspector had permission for A alone. The tests used `data:read`,
`data:write` and, for ID-token rejection, `openid`.

## Observed results

The fresh lab passed **57 tests** (43 independent checks and 14 integration
cases). The example lockfile check, Ruff and formatting passed. The TLS
gateway, issuer, two MCP servers, user invitations and client registrations
were recreated before the final test. The temporary public configuration was
validated offline using generated values and Caddy's configuration adapter.

| Check | Result |
| --- | --- |
| Discovery and authorization | 401 and path-specific metadata, exact issuer, S256, user login, consent, rejected wrong verifier and successful code exchange |
| SDK calls | Both instances returned user and organization IDs, stored an integer and read it back |
| Permissions | Read-only and write-only grants received 403 with the missing operation's scope. Untrusted origins were refused. |
| Isolation | Two members of one organization and a third member of another saw only their records. Moving one member changed the record key and invalidated the previous online grant. |
| Token rejection | Wrong resource, corrupted signature, ID token, refresh token and malformed bearer material returned 401. Disposable signing keys exercised wrong issuer, audience, type, key and temporal claims. |
| Rotation | A cross-resource refresh failed. Rotation replaced the pair and reuse revoked the replacement family. |
| Policy | Lowering a scope ceiling invalidated the grant, even after restoration. Removing inspection permission denied the next request while leaving the issuing grant intact. |
| Revocation | The same token went from 200 to 401 on A. The local verifier for A still accepted it at expiry minus one second and returned 401 at expiry. Only the local clock was controlled. |
| Introspection failure | A simulated endpoint timeout, 503 or malformed response denied access after a successful check. No successful result was cached. |

The full exchange used the deployed HTTP interfaces and an official SDK
client. The test read the redirect location without making an external
callback request. The independent tests use a simulated HTTP boundary for
malformed and unavailable introspection responses. The comparison for A
uses an additional in-process SDK transport with the real issuer's JWKS.

## Findings and limits

The initial inspector registration granted both resources. The isolation
check detected that the inspector could inspect B. The final provisioner
assigns A only. The temporary HTTP client also needed the 2026 envelope
metadata for direct JSON-RPC requests. The SDK supplies it automatically.

The issuer image requires source files readable by its non-root runtime.
Preparing a Git archive provided the tracked file modes without modifying
the checkout. The loopback gateway uses a default TLS server name for IP
clients. The first routing attempt returned 404 until each resource had its
own Caddy handler.

The final container log scan found no generated passwords, signing private
key, inspector secret, JWTs, Basic or Bearer credentials, or credential
query parameters. During initial debugging a failing pytest assertion printed
a disposable access token in a local test log. The original lab was
destroyed. The example now suppresses assertion expansions and captured
output by default. Keep verbose HTTP and SDK logging disabled.

The example uses a single process per resource and in-memory records.
Availability of discovery and the selected verification endpoint is required
on each request. The official SDK test is independent of ChatGPT. No public
deployment, live ChatGPT connection or external conformance run took place.

## Canonical verification

The canonical application, tests, lockfile and coverage configuration match
`5c5b0a4`. The test snapshots used Python 3.12.13 with the frozen project
environment, including FastAPI 0.168.3, SQLAlchemy 2.1.10, aiosqlite 0.22.1,
pytest 9.2.0, pytest-xdist 3.9.0, pytest-cov 7.1.0 and coverage 7.18.0.
Ruff 0.17.8, formatting, mypy 2.5.0, ty 1.5.0, the strict Zensical 0.1.7
build and 106 OpenAPI and documentation tests passed.

| Run | Passed | Failed | Lines | Branches | Missing branches |
| --- | ---: | ---: | ---: | ---: | ---: |
| Phase 3 baseline | 1942 | 0 | 12182/12548 (97.08%) | 1926/2108 (91.37%) | 182 |
| Phase 4, four workers | 1938 | 4 | 12182/12548 (97.08%) | 1926/2108 (91.37%) | 182 |
| Phase 4, four workers, repeat | 1939 | 3 | 12179/12548 (97.06%) | 1924/2108 (91.27%) | 184 |
| Phase 4, two workers, final | 1942 | 0 | 12182/12548 (97.08%) | 1926/2108 (91.37%) | 182 |

The first run encountered a SQLite lock during graceful SMTP shutdown and
worker subprocess timeouts. The second hit the SMTP shutdown deadline and
two startup timeouts. The additional missed branches were the existing-file
path and the early return after failed startup in `app/standalone/runtime.py`
at 61 → 62 and 96 → 97. All six distinct cases passed in a serial retry
with coverage, exercising both paths.

The final run used `PYTEST_ADDOPTS="-n 2" pytest -q --tb=short` on
`99ba404` without concurrent builds or other tests. It passed in 785.77
seconds. Comparing every uncovered branch destination to Phase 3 found
**zero new or regressed gaps**. The 100% branch check still fails on the
same 182 historical destinations, including eight documented unreachable
branches. The historical gaps are accepted for this feature only.

## References

- [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [Official Python SDK 2.4.1](https://github.com/modelcontextprotocol/python-sdk/releases/tag/v2.4.1)
- [OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth)
- [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728) · [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) · [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662) · [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)
