# SPEC.md — usenexus implementation notes

AI.md is authoritative for implementation rules. This file records project
architecture details and does not override AI.md. Product behavior belongs in
IDEA.md.

---

## Multi-listener architecture

AI.md models a single HTTP listener on port 80. usenexus runs three concurrent
protocol listeners that all start and stop together as one binary:

| Listener | Default port | Controlled by |
|----------|-------------|---------------|
| HTTP (web / API / admin) | 80 / 443 | `--port` / `PORT` env var |
| NNTP plain | 119 | `nntp.port` / `NNTP_PORT` env var |
| NNTPS | 563 | `nntp.tls_port` / `NNTPS_PORT` env var |
| SMTP MX | 25 | `smtp.mx.port` / `SMTP_MX_PORT` env var (`SMTP_IN_PORT` is a compatibility alias) |
| SMTP submission (STARTTLS) | 587 | `smtp.submission.port` / `SMTP_SUBMISSION_PORT` env var |
| SMTP submission (implicit TLS) | 465 | `smtp.smtps.port` / `SMTP_SMTPS_PORT` env var (`SMTPS_PORT` is a compatibility alias) |

The server does not exit when a non-HTTP listener fails to bind — it logs
the error, disables that protocol path, and continues. The HTTP listener
failure is fatal (same as AI.md).

NNTP operating mode (`reader` / `feeder` / `both`) controls NNTP listeners only;
SMTP list ingestion and submission remain independently configured. The HTTP
management listener (admin UI, `/server/healthz`,
`/metrics`) is **always** bound regardless of operating mode. A `feeder`-only
deployment still exposes the HTTP management port; the web group interface and
subscriber-facing routes simply return 404.

## Container port model

AI.md mandates a single internal port 80 with one Docker port mapping. usenexus
overrides this: all protocol listener ports must be declared in the Dockerfile with
`EXPOSE` and mapped in `docker-compose.yml`. The `PORT` / `ADDRESS` env-var
convention from AI.md applies only to the HTTP listener; the remaining protocols
use their own env vars listed above.

**Interface binding and port mapping differ by listener type.** AI.md PART 27
only models port 80 mapped as `172.17.0.1:{randomport}:80` so it sits behind a
reverse proxy. That model does not apply to protocol ports:

- The `172.17.0.1:` bridge-only prefix breaks direct client connections —
  NNTP and SMTP clients connect to the server without a proxy.
- The `{randomport}` host-side mapping breaks protocol clients that expect a
  fixed well-known port — newsreaders hard-code 119/563; MTAs and mail clients
  use SMTP ports 25/465/587.

Protocol ports use their fixed standard port on both sides, bound to all
interfaces:

| Listener | docker-compose mapping | Reason |
|----------|----------------------|--------|
| HTTP | `172.17.0.1:{randomport}:80` | Behind reverse proxy — bridge only (AI.md default) |
| NNTP plain | `119:119` | Fixed well-known port, direct client access |
| NNTPS | `563:563` | Fixed well-known port, direct client access |
| SMTP MX | `25:25` | Fixed well-known port, direct MTA access |
| SMTP submission (STARTTLS) | `587:587` | Fixed well-known port, authenticated client submission |
| SMTP submission (implicit TLS) | `465:465` | Fixed well-known port, encrypted client submission |

The Dockerfile must `EXPOSE 80 119 563 25 465 587`. Each SMTP listener binds
its configured standard port exactly; bind failures are logged and handled
according to the non-HTTP listener failure rule above. There is no fallback to
2525 or an OS-assigned port because remote MTAs and configured mail clients
connect to the standard ports.

## SMTP inbound / outbound isolation

AI.md PART 18 covers SMTP as an outbound notification channel. usenexus adds a
full inbound SMTP listener for email-to-NNTP injection. These two SMTP paths
are independent and must never interfere:

- PART 18 outbound auto-detection (probing loopback ports 25, 465, 587) MUST
  exclude the port usenexus itself is bound to as the inbound listener; detecting
  its own inbound port as the outbound relay would cause a mail loop.
- The inbound SMTP listener uses a separate handler stack and is never fed
  through the PART 18 outbound retry queue.
- `SMTP_*` env vars (HOST, PORT, USERNAME, PASSWORD, FROM_NAME, FROM_EMAIL, TLS)
  control outbound relay only, exactly as PART 18 specifies; they have no effect
  on the inbound listener. Outbound delivery may use direct MX delivery or a
  configured relay. Relay authentication is optional: omitted credentials mean
  unauthenticated relay access, while a configured username and password enable
  SMTP AUTH using a mechanism permitted by the selected transport security.

## TLS cert reload scope

AI.md's `ssl_renewal` scheduler job renews the cert and hot-reloads it into the
HTTP/HTTPS listener. usenexus extends this: after a successful renewal the renewed
cert must also be hot-reloaded into the NNTPS listener without dropping existing
NNTP connections. New TLS handshakes use the new cert; in-progress sessions
continue with the old cert until they close naturally.

## Graceful shutdown drain scope

AI.md's shutdown sequence step 4 ("Wait for in-flight requests") is HTTP-only.
usenexus extends this step to drain all three protocol handler pools concurrently
under the same 30 s timeout:

- HTTP in-flight requests (as per AI.md)
- NNTP command handlers — finish the current command; do not start a new one
- SMTP inbound sessions — finish any DATA phase in progress; reject new MAIL FROM

Peer feed connections (active IHAVE/TAKETHIS streams) are included in the NNTP
drain. The outbound email retry queue is flushed to the database before the
database connection closes (step 5), matching IDEA.md's graceful-shutdown
guarantee.

## NNTP listener configuration

AI.md has no concept of an NNTP listener. The following config areas are
usenexus-specific additions to the PART 5 / PART 12 config model:

| Area | Description |
|------|-------------|
| Listen address | Address for plain NNTP listener; default `0.0.0.0` |
| Plain port | Default 119; `NNTP_PORT` env var overrides |
| TLS port | Default 563 for NNTPS; `NNTPS_PORT` env var overrides |
| TLS cert / key | Paths to cert and key for NNTPS; shared with HTTPS by default (same domain); independently configurable for split-domain setups |
| Auth required for read | Whether unauthenticated clients may read public groups; default false (operator opt-in per IDEA.md) |
| Auth required for post | Whether posting requires authentication; default true |
| Max connections | Total concurrent NNTP connections across plain + TLS; default 256 |
| Max connections per IP | Per-source-IP NNTP connection limit; default 10 |
| Read timeout | Idle read deadline per connection; default 5 min |
| Write timeout | Write deadline per command response; default 30 s |
| Max article size | Maximum bytes accepted for a single article via POST or IHAVE; default 1 MiB; 0 = unlimited |
| Operating mode | `reader` / `feeder` / `both`; default `both` |
| SASL mechanisms | Enabled SASL mechanism list; `PLAIN` allowed only when TLS is active |
| AUTHINFO | Whether legacy `AUTHINFO USER/PASS` is accepted alongside SASL; default true |

## Rate limiting scope

AI.md's `rate_limit.*` config block and the per-IP / per-identifier rate
limiter are HTTP middleware — they apply only to the HTTP listener. They
do not wrap NNTP or SMTP connections. Connection-level limits for those
protocols are defined in the NNTP listener configuration and SMTP inbound
listener configuration sections above.

## GeoIP country blocking scope

AI.md's GeoIP enforcement runs inside the HTTP middleware pipeline. usenexus
extends country blocking to the NNTP and SMTP inbound listeners: the GeoIP
check must run at accept time (immediately after the TCP handshake, before
the NNTP/SMTP greeting is sent). A connecting IP that would be blocked on
the HTTP side is also blocked on NNTP and SMTP. Allowlisted clearnet IPs
bypass country blocking on all three listeners, matching AI.md PART 20
behavior. Private/internal IPs (RFC 1918) are never country-blocked on any
clearnet listener. Tor and I2P ingress does not expose the original client IP
to the local SMTP listener, so do not apply clearnet GeoIP or IP allowlist
decisions to its proxy peer; apply the overlay-specific limits and policy
described below instead.

## Tor hidden service scope

AI.md PART 32's HTTP mapping remains `.onion:80` →
`localhost:{server_port}`. The product-specific Tor and I2P SMTP-ingress
extension, including virtual-port and SAM forwarding rules, is defined in the
SMTP feature requirements in `IDEA.md`.

## Protocol access logging

AI.md's `access.log` with Apache/nginx/JSON format covers HTTP requests only.
usenexus adds two protocol-specific log files alongside the existing set:

| Log | Purpose | Default format |
|-----|---------|----------------|
| `nntp.log` | NNTP session events | `text` (`text`, `json`) |
| `smtp_in.log` | Inbound SMTP session events | `text` (`text`, `json`) |

**NNTP log fields (text format — one line per command response):**

```
{datetime} {remote_ip} {command} {newsgroup_or_msgid} {response_code} {bytes}
```

Example:
```
2026-07-05T14:00:00Z 203.0.113.4 ARTICLE <abc@news.example.com> 220 4096
2026-07-05T14:00:01Z 203.0.113.4 POST - 240 1234
```

**SMTP inbound log fields (text format — one line per completed transaction):**

```
{datetime} {remote_ip} {helo_hostname} {mail_from} {rcpt_count} {size_bytes} {result}
```

`result` is one of: `accepted`, `rejected`, `deferred`, `spam_hold`.

Example:
```
2026-07-05T14:00:05Z 198.51.100.7 mail.sender.example sender@example.com 1 8192 accepted
```

**JSON format** wraps the same fields as a flat object with snake_case keys.

NNTP and SMTP log rotation follows the same schedule as `access.log` (PART 11
→ "Log Files" — monthly rotation, no compression by default).

## Article spool container path

AI.md PART 27 container paths define `/data/{project_name}/` for app data but
have no entry for the NNTP article body store. usenexus adds:

| Path | Purpose |
|------|---------|
| `/data/{project_name}/spool/` | NNTP article body store (filesystem spool) |

The spool directory falls under `/data/` which is already mounted as
`./volumes/data:/data:z` per AI.md PART 27 — no separate volume is needed.
Operators who want to mount the spool on a separate disk can bind-mount
`./volumes/data/{project_name}/spool/` individually in a custom compose
override; the default compose file does not do this. Article metadata
(headers, cross-post references, expiry) lives in the database; article
bodies live in the spool.

## SMTP inbound listener configuration

AI.md PART 18 covers outbound SMTP only. The following config areas are
usenexus-specific for the inbound listener:

| Area | Description |
|------|-------------|
| Listen address | Address for inbound SMTP listener; default `0.0.0.0` |
| Ports | MX listener 25 (`SMTP_MX_PORT`); STARTTLS submission 587 (`SMTP_SUBMISSION_PORT`); implicit-TLS submission 465 (`SMTP_SMTPS_PORT`); each defaults to its standard port and does not fall back to another port |
| HELO/EHLO hostname | Hostname announced in SMTP greeting; defaults to server FQDN |
| TLS cert / key | Paths for STARTTLS on the inbound listener; shared with HTTPS cert by default |
| Transport security | Port 25 supports STARTTLS; port 587 requires STARTTLS before authenticated submission; port 465 uses implicit TLS |
| Max message size | Maximum bytes per inbound message; default 10 MiB |
| Max recipients | Maximum `RCPT TO` addresses per transaction; default 50 |
| Auth | Public MX reception on port 25 does not use SMTP AUTH; human submission on 465/587 requires TLS and SMTP AUTH. On explicitly enabled listeners, a trusted source may bypass SMTP AUTH only for list-addressed ingress. Trusted sources never gain outbound relay permission |
| MX recipient access | Public-MX mode accepts Internet sources only for configured list posting addresses. Trusted-upstream-only mode accepts those addresses only from an explicit trusted ingress network |
| Trusted ingress networks | Postfix `mynetworks`-inspired explicit IPv4/IPv6 addresses and CIDRs for upstream MTAs forwarding to hosted lists; no remote networks are trusted by default. A matching source authenticates ingress to configured list recipient domains only and never grants arbitrary relay. This setting is separate from the general server IP allowlist |
| Authenticated user identity | On 465/587, validate SMTP AUTH against the usenexus user account; posting authorization uses that account and its verified addresses/group permissions, never the `From` header alone |
| Source IP access | Evaluate allow/deny and trusted-ingress policy using the actual network peer address, not client-supplied forwarding headers. Trusted ingress replaces SMTP AUTH only for list-addressed inbound delivery; message validation, SPF/DKIM/DMARC, spam/malware screening, moderation, and configured source controls still apply |
| SPF / DKIM / DMARC check | Whether to validate sender domain authentication on inbound; default true |
| RBL checks | Whether to query configured DNS blocklists on the connecting IP; default false until an operator selects a provider and confirms its usage terms and resolver requirements |

Outbound delivery follows PART 18 and supports direct MX delivery or a
configured relay. Relay username and password are optional; the relay may
accept unauthenticated delivery or require SMTP AUTH. The configured transport
security must protect credentials in transit.

## Built-in SMTP authentication and spam scanning

SMTP authentication and spam screening are built into the usenexus process;
they do not require an external MTA, spam-scanning daemon, or filtering
service. The implementation may use Go modules that build with `CGO_ENABLED=0`.

- Verify inbound SPF, DKIM, and DMARC results and apply the documented local
  acceptance/scoring policy. A DNS timeout or missing authentication result
  is never treated as a successful authentication result.
- Apply all list-specific message transformations before outbound DKIM
  signing. Use a domain aligned with the visible author domain where configured;
  support generated or imported private keys, custom selectors per domain/FQDN,
  and assigning a key to one domain or explicitly sharing it across several
  domains. Recommend separate per-domain keys by default; show exact selector
  DNS records and permit overlapping old/new selectors during key rotation.
- Evaluate SMTP trusted-ingress rules against the actual network peer address
  for the selected listener. A matching IPv4/IPv6 address or CIDR authenticates
  an upstream MTA or approved source to post without SMTP AUTH to configured
  hosted list addresses, inspired by Postfix `mynetworks`. Human SMTP users
  authenticate with usenexus credentials, and posting authorization follows
  the account's verified addresses and group permissions. Trusted IPs never
  authorize delivery to arbitrary recipient domains or outbound relay. Public-
  MX and trusted-upstream-only modes control whether unlisted Internet sources
  may post to local lists. Do not trust remote networks by default; keep
  submission TLS requirements and the general server IP allowlist separate.
  Do not bypass message validation, SPF/DKIM/DMARC, spam/malware screening,
  moderation, or configured source controls. Audit trust-list changes and
  matched ingress decisions; never infer trust from HELO, reverse DNS, or
  client-supplied forwarding headers.
- Implement DMARC aggregate and optional failure report behavior from the
  current RFC 9989/9990/9991 family. Bound and validate report input/output;
  keep report contents and authentication details under the sensitivity rules
  in IDEA.md.
- Use the official Apache SpamAssassin rule-update data as an open rule source
  for the built-in scorer. Verify the upstream checksums and OpenPGP signature
  before activation. Treat rule files as data: downloaded plugin code is never
  loaded or executed.
- The Go evaluator must support the active official rule syntax selected for
  this release. A rule set containing unsupported required syntax cannot
  replace the last-known-good set; report its version, failed rules, and
  reason to the operator. Record the active rule-set version with each
  decision. Local rules remain separately identifiable and operator-managed.
- Keep built-in scoring enabled for list-addressed inbound mail, with
  operator-configurable per-group score thresholds and authorized moderator
  spam/ham feedback. DNSBL checks remain disabled until a provider is selected
  and its terms and resolver requirements are confirmed. DNS lookup failures
  are indeterminate and do not create a block decision.
- Optional Milter-compatible integrations may contribute a configured
  score/hold/reject result. Their timeout or malformed response follows the
  operator's explicit failure policy and cannot bypass article validation or
  required moderation.

## SMTP activity graphs and daily summary

AI.md PART 21 defines the metrics endpoints and admin metrics page. Extend the
server-rendered `/server/{admin_path}/metrics` page with mail and service graphs;
do not require an external Mailgraph, Munin, Prometheus, or Grafana deployment to
view these built-in charts.

- Show received/submitted, delivered, deferred, permanently failed, rejected, spam, and
  malware counts/rates, plus outbound queue depth and SMTP connection activity.
  Include the applicable AI.md system and service health metrics.
- Provide day, week, month, and year ranges. Persist bounded aggregate time
  buckets long enough to render at least the preceding 365 days. Store counts
  and durations, not message bodies or sender/recipient addresses, in the graph
  aggregates. Render accessible HTML/SVG charts usable without JavaScript.
- Generate a native pflogsumm-style SMTP activity report from Usenexus's own
  structured mail events; do not parse Postfix logs or invoke `pflogsumm`.
  Summarize the previous local calendar day at 01:00 in `scheduler.timezone`;
  enable it by default and send it to the server admin's configured notification
  address. Include received/submitted, delivered, deferred, permanently failed, rejected,
  spam/malware, queue, and operational warning/error totals. Do not include
  message bodies, credentials, or individual addresses by default.
- Let server admins change recipients and schedule or disable the report through
  the existing email settings page. Deliver through the configured outbound
  SMTP path and expose generation/delivery status in the admin UI; retries must
  not send duplicate reports for the same report date.

## Email command addressing and confirmation

Subscription commands are sent as plain text in the message body to the
per-group conventional Mailman-style address `{group}-request@{server.fqdn}`.
The global `commands@{server.fqdn}` and `list+commands@{server.fqdn}` addresses
are aliases; these commands include a group name. The existing
`list+{group}@{server.fqdn}` posting address also accepts a command when the
first non-empty body line is a recognized command. A message to that address
that does not start with a recognized command continues through ordinary
article posting.

Supported commands are `SUBSCRIBE [group]`, `UNSUBSCRIBE [group]`,
`DIGEST [group]`, and `HELP`. Group-specific request addresses may omit the
group argument. `DIGEST` selects digest delivery; `SUBSCRIBE` uses the group's
default delivery mode. Commands are accepted only from the verified primary
email address of an active, verified usenexus account. A command never changes
membership or delivery settings immediately: the server emails a single-use,
expiring confirmation link to that account address, and applies the requested
operation only after the link is submitted. Unknown senders receive no response
that reveals account or subscription existence. The reply-to address is the
configured server notification sender.

## Primary administrator recovery retry journal

`admin_credential_recovery_steps` is owned by the primary Server Admin whose
credential recovery it records. It lives in `users.db` (and uses the `usr_`
prefix in a remote database), alongside the `admins` account row. Each row
stores only the SHA-256 hash of the one-time setup/recovery token, the admin
ID, and the application time. The row is committed in the same transaction as
the password and API-token changes so a retried recovery request cannot add
duplicate password history or apply credentials to a different admin.

## Optional parts
- PART 34: REQUIRED
- PART 35: REQUIRED
- PART 36: REQUIRED

## App reset

app_reset: true
set_by: specification
