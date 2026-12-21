---
description: >-
  Run the notification outbox worker to deliver committed authentication email, manage retries and leases, and clean up terminal rows in bounded batches.
---

# Run The Outbox Worker

Notification intentions are committed to the SQL outbox with the identity
change that created them. The FastAPI process only persists those intentions.
A dedicated worker delivers them after commit:

```bash
uv run python -m app.notifications.worker
```

Run this command as a long-lived side process with the same application
settings and database as the web server. It validates that Alembic migrations
are current before polling. When mail is enabled, the worker constructs one
mail service and template environment for its complete lifetime, plus a TLS
context when SMTP uses TLS. Capture reuses the process database session factory.
It does not apply deployment-owned request controls.

The dispatcher claims one event at a time and attempts up to
`notification_outbox.batch_size` events in each cycle. After the first full
batch of terminal outcomes it yields and starts another cycle. After two
consecutive full batches it returns to the configured polling wait. A partial
or empty batch or a cycle error also returns to that wait and resets the
consecutive count. The wait ends early on shutdown. Individual delivery retries
continue to use the event's persisted next eligible time.

Compose starts one `outbox-worker` service automatically.
For a direct run, start the command in a second terminal after loading the same
environment. For a managed deployment, define it as a separate service beside
the web process. Stopping or scaling web workers then has no effect on outbox
concurrency.

For native runs, all three worker loops can instead share one process:

```bash
uv run python -m app.workers
```

Use the same settings and migrated database as the web server. This command
runs outbox delivery, OAuth2 cleanup, and browser-session cleanup when sessions
are enabled. It shares one database engine and session factory; concurrent
operations still open independent sessions. Outbox and workflow-token retention
remain owned by the dispatcher. Run either the combined command or the separate
workers for that database to avoid duplicating cleanup.

SIGINT and SIGTERM request cooperative shutdown. All loops share the existing
`notification_outbox.shutdown_timeout_seconds` drain period, after which overdue
tasks are cancelled and awaited before the engine is disposed. Unexpected loop
return or failure stops siblings and exits with an error; ordinary cycle errors
keep their existing retry behavior. There is no automatic process restart.
An active SMTP thread may continue after task cancellation, so process exit also
depends on the SMTP transport timeouts. Delivery remains at least once.

One worker is enough for the supported topology. Row claims and renewable
leases prevent concurrent ownership, so an operator may explicitly run more
than one, but ZeroAuthLite does not provide distributed orchestration or automatic
failover.

If the worker is stopped, committed events remain durable and are retried when
it returns; email delivery is delayed. Delivery is at least
once, so an SMTP message can be duplicated if the process crashes after the
mail server accepts it but before SQL records completion. Monitor pending event
age, retry counts, and failures. Transient delivery failures are retried with
capped exponential backoff. Invalid persisted payloads and mail template errors
are recorded as permanent failures instead of being retried indefinitely. A
registered event without a notification builder is also terminal and signals a
code or deployment mismatch.
Configuration failures while constructing the mail service stop worker startup
so operators can correct them.

Processed events remain for `notification_outbox.retention_seconds`. At each
cleanup interval, the worker drains events past a fixed retention cutoff in
transactions of at most `cleanup_batch_size` rows. Each batch commits before
the next begins, releasing SQLite's writer between batches. Shutdown is checked
between batches; a backlog is not limited to one batch per interval.

The same worker also cleans up workflow tokens after they have been consumed
or expired for at least `retention_seconds`, using the same cleanup interval
and batch size. Tokens for an email with any pending notification are retained,
including claimed or retrying notifications. Those records let retries recover
the same token and prevent older queued requests from replacing newer tokens.
Each batch selects pending email IDs once, rather than searching the pending
queue separately for every token. Payloads without an email ID do not block
cleanup for other addresses.
Keep the outbox worker running to perform both retention tasks.

## Local mail capture

Select `mail.provider = "capture"` (or `ZA_MAIL__PROVIDER=capture`) and keep
mail enabled. Registration verification, password recovery, email changes and
organization invitations use the same notification builder, workflow tokens and
templates as SMTP. Capture stores the effective sender, recipients, reply-to,
subject, rendered text/HTML and creation/expiration timestamps in `captured_email`.
Run `uv run alembic upgrade head` before starting application and worker processes.

Capture commits in its own short transaction before reporting delivery success.
The outbox and workflow tokens remain separate. A crash after capture commit but
before outbox finalization can produce a second message with the same workflow
link on retry; delivery remains at least once. Message identifiers and timestamps
distinguish deliveries. An oversized rendered message is a permanent delivery
failure; database failures use the existing retry policy. No bodies or bearer
links are included in capture error messages.

The local mailbox defaults to 200 messages, one-hour retention and a 256 KiB
limit on the UTF-8 JSON representation of each resolved message (envelope,
subject and both bodies). Insertion evicts old identifiers above the configured
count. A large limit reduction drains excess mail in batches of 100; the final
eviction and insertion share one transaction to preserve the bound across
concurrent deliveries. Mailbox queries
list newest first, default to 25 rows, accept an exclusive `before_id` cursor and
reject limits outside 1–100. List summaries omit bodies; detail retrieves one
message. Both reads hide expired messages immediately. The optional shared reader
uses these same queries.

The outbox dispatcher's existing maintenance cadence deletes expired captures
in `notification_outbox.cleanup_batch_size` transactions, checking shutdown
between commits. It performs this maintenance even when mail is disabled or SMTP
is selected, so previously captured mail can expire after configuration changes.
The combined worker and the independent outbox command each retain this same
cleanup owner; run one delivery command. OAuth2 and browser-session cleanup
commands retain their own responsibilities. Physical expiry deletion may lag the
read-visible expiry until maintenance runs. Deleting a capture never revokes or
consumes a workflow token. Retention/count bounds do not guarantee immediate
SQLite file shrinkage. Captured links are plaintext and shared across the local
mailbox; restrict database access.

## Inspect captured mail in a browser

Enable capture and opt into the reader in the same configuration used by the
server and workers:

```toml
[mail]
enabled = true
provider = "capture"

[ui]
mail_reader_enabled = true
```

The equivalent environment settings are `ZA_MAIL__ENABLED=true`,
`ZA_MAIL__PROVIDER=capture` and `ZA_UI__MAIL_READER_ENABLED=true`. Reader startup
requires enabled capture delivery. SMTP and disabled-mail
configurations cannot enable it. Capture alone leaves the reader unmounted.

Open `/mail/` directly or choose **Captured mail** in the header. The reader
is available before signing in. SQLite capture skips operator invitations and
password resets, including when the reader is disabled. Promoting a user to
operator invalidates their outstanding invitation and password reset links.
Use SMTP for operator invitations and password recovery.
The entire mailbox is shared with anyone who can reach the reader, including
inbox, message details and HTMX fragments. It is intended for development,
prototyping, testing and debugging with disposable identities, and is unsuitable
for real or confidential identities. Browser sessions and the operator console
can be disabled independently of the reader.

The inbox shows subjects, recipients and UTC creation times, newest first.
Message summaries stack on narrow screens so opening a subject never requires
horizontal scrolling.

**Older messages** uses bounded cursor pagination, 25 messages per page;
**Back to newest** returns to the first page. **Refresh inbox** returns to the newest messages
through HTMX, with ordinary navigation available without JavaScript. There is no
automatic polling. Detail shows sender, recipients, optional reply-to, creation
and expiry times, plain text, and escaped HTML source in a disclosure element.
No email HTML, scripts or external image/style resources are executed or loaded.

To exercise registration, keep one existing outbox delivery command running,
register a disposable account, and use **Captured mail** to find its
verification message. Select its **Workflow link**, submit the ordinary top-level
verification form, and sign in. No existing authenticated session or operator
bootstrap is needed. To test recovery, use **Forgot password**, request a reset,
and open its captured link. Invitation recipients likewise inspect and accept
captured invitations without a session; sending an invitation still requires an
authorized organization administrator. Pending email changes use the same rendered
links and existing identity services.

Only the exact configured `ui.urls.verification`, `ui.urls.password_reset` and
`ui.urls.invitation` origins and paths become clickable workflow links. This
includes an explicitly configured external workflow frontend. Links require one
nonempty token and retain their original query parameters. Relative, credentialed,
foreign-origin, different-path and ambiguous links are not promoted to actions.
Viewing a message or its source never follows a link or consumes a token.

Messages are **captured locally, not delivered externally**. They contain bearer
workflow links and are accessible to anyone who can reach the reader. Reader pages, HTMX
fragments, redirects and errors send no-store and noindex headers, and retain
the standard CSP, nosniff and referrer policy. Existing capture retention/count
limits and outbox-owned cleanup apply; expired messages immediately disappear
from both inbox and detail. Mailbox expiry/deletion does not revoke a token.
