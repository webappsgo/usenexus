# Security

This page describes the protections present in the current implementation.
The product plan contains additional security requirements that have not yet
been implemented.

## Administrator authentication

- Administrator passwords are hashed with Argon2id and random salts.
- Passwords with leading or trailing whitespace are rejected and are never silently trimmed.
- Sessions use random bearer values; only their SHA-256 hashes are stored.
  Administrator sessions use the HTTP-only `admin_session` cookie, expire
  absolutely after 30 days, and expire after 24 hours of inactivity. User
  sessions use the HTTP-only `user_session` cookie, expire absolutely after
  seven days, and expire after 24 hours of inactivity. Activity refreshes the
  idle timer; it does not extend the absolute lifetime. Both cookies default
  to SameSite=Strict and Secure is enabled automatically for TLS requests.
- A separate `usenexus_csrf` cookie and matching request token protect forms.
  Token comparisons use constant-time checks.
- After five failed login attempts from one client IP, further attempts are
  limited for the current fifteen-minute in-memory window. This limiter is
  process-local and does not persist across restarts.
- TOTP secrets are encrypted with AES-256-GCM using the database-backed
  `app_secrets.installation_secret` key. Enrollment produces ten one-time
  recovery keys; the database stores only their hashes.
- First-run setup prints a 128-bit random token once. Only its SHA-256 digest
  is stored in `setup_token.txt`, which is removed after setup completes.
- The built-in operator bearer token is generated on first startup, stored in
  `{config_dir}/secrets.yml` as `server.token`, and printed once. It uses the
  `adm_` prefix and is not stored in the administrator token table.
- The shared login form accepts `server.token` as an operator credential. It
  resolves to the primary Server Admin, requires that account's configured
  second factor, and stores only `auth_method=server_token` on the resulting
  persistent `admin_session`. Rotating the operator token revokes those
  sessions.

The HTTP server can terminate TLS on the HTTPS port in `server.port` dual-port
configuration, or on port 443 in single-port mode, including automatic Let's
Encrypt certificates for eligible custom domains.
Custom-domain DNS-provider credentials and issued certificates are encrypted
with AES-256-GCM using different keys: DNS credentials use
`server.security.encryption_key`, and issued certificates use the cluster-wide
`installation_secret` stored in `app_secrets`. Back up both secrets through
the application backup process; losing either key makes its corresponding
stored values unrecoverable. Session cookies receive the `Secure` attribute
for direct TLS connections and for HTTPS forwarded by a trusted proxy. Plain
HTTP and plain NNTP do not
encrypt traffic. NNTPS and STARTTLS start when enabled and a valid certificate
is available. `AUTHINFO USER/PASS` is accepted only on encrypted NNTP sessions
and validates verified, unsuspended regular-user records. Regular users can
register when `users.registration.mode` is `open`; verification is required
only when outbound SMTP is available. Posting is authentication-required by
default; if that requirement is disabled, posts to public groups follow the
group's non-member policy, which defaults to moderation. A group can reject,
silently discard, or accept non-member posts. Sender overrides require a
verified authenticated identity before they can bypass moderation.

For custom-domain HTTPS redirects behind a TLS-terminating proxy, forwarded
HTTPS is accepted only when the immediate TCP peer is loopback, private,
link-local, or listed in `proxy.additional`. Public proxy
addresses must be configured explicitly. Client IPs used for login throttling
and session records are resolved from the configured proxy header only when
the immediate peer is trusted. `auto` selects the first present supported
header and walks `X-Forwarded-For` and RFC 7239 `Forwarded` chains from right to
left, stopping after 32 hops. Direct clients cannot override their address
with a forwarding header. Resolved IPv4-mapped and IPv6 addresses are stored
in canonical form.

Inbound SMTP list posts run SPF against the connecting TCP peer and SMTP
envelope identity, then verify DKIM against the original message bytes before
article normalization. DNS checks are bounded; transient lookup failures get
an SMTP 451 response so the sender can retry. The server removes
sender-supplied `Authentication-Results` fields and adds its own SPF, DKIM,
and DMARC results to accepted articles. DMARC policy discovery and relaxed
identifier alignment use the current RFC 9989 DNS tree walk. DMARC aggregate
and failure reports, spam scoring, and malware scanning remain planned work
and are not currently performed.

## Public endpoints and data

These routes are public in the current implementation:

- Public group and article pages, `/groups`, and `/server/about`.
- Health at `/server/healthz`, `/api/v1/server/healthz`, and `/api/healthz`; `/healthz` is optional. Health output contains public-safe fields and status-only component checks.
- Public JSON reads at `/api/v1/groups`,
  `/api/v1/groups/{group}/articles`, and `/api/v1/articles/{messageID}`.
- Read-only GraphQL at `/api/v1/server/graphql` and its browser page at
  `/server/docs/graphql`.
- OpenAPI JSON at `/api/v1/server/swagger`, `/robots.txt`, and `/sitemap.xml`.
- Browser report intake at `/api/v1/server/reports/{name}`. It accepts only
  the configured report types, applies per-IP rate limiting and field
  sanitization, writes append-only log entries, and responds with 204 without
  echoing submitted data. It does not write to the application database.
- RFC 8058 subscription removal at `/users/unsubscribe/{token}`. The URL is a
  signed, subscription-scoped capability and requires no browser session or
  CSRF token. GET only renders a confirmation form; POST accepts the exact
  one-click form value and removes only that subscription. Responses are
  uncached, omit referrers, and do not reveal whether a valid token's
  subscription was already removed.

Article and group reads expose public data. The article JSON endpoint returns
metadata and a `body_available` flag, not the message body. The public archive
page renders the stored body. Public reads do not require a token. Regular-user
token management is available at `/api/v1/users/tokens`; those routes require a
regular-user bearer token. Administrator API routes currently use the admin
session cookie and CSRF protection where the route is browser-managed.
Administrator bearer tokens are accepted only by APIs that explicitly support
them. Web sign-in with the operator token creates an administrator session;
the token itself is never stored in browser-readable storage.

## Internal monitoring endpoints

Metrics endpoints are authenticated and should stay behind firewall or proxy
rules that restrict access to monitoring systems. Prometheus, Grafana, and
Loki each require their own bearer token from `secrets.yml`; query-string
tokens are rejected. The root `/metrics` aliases can be disabled while keeping
the internal `/server/metrics` routes available.

The application provides a vulnerability disclosure form and status workflow,
an administrator review page, a configured PGP key, `security.txt`, external
authentication provider settings, passkey login, and administrator token
management. The admin token page is available at
`/server/{admin_path}/security/tokens`; token secrets are shown only when
created. Browser security and network reports use the separate append-only
intake and review page documented above.

Provider settings and linked-identity management are available for OIDC, LDAP,
and SAML. LDAP linked-account login checks credentials against the configured
directory using its configured TLS mode. Native OIDC and SAML authorization
exchanges, complete identity mapping, and signed SAML logout are not yet
implemented, so enabling those providers does not provide a complete browser
sign-in flow. Configure provider mappings and administrator groups before
enabling any external-auth integration.

## Debug endpoints

The `/debug/*` routes exist only when debugging is enabled. An explicit
`--debug` value has priority over `DEBUG`; a non-empty `DEBUG` value uses the
configuration parser's full truthy/falsy vocabulary. When `DEBUG` is unset or
empty, `--mode debug` or `MODE=debug` enables debugging by default. For example,
`MODE=debug DEBUG=false` selects debug mode while leaving debug routes off.
Every route requires `Authorization: Bearer {server.token}`; enabling debug
does not disable authentication. The operator token is not accepted in a query
string. Routes include runtime variables, sanitized configuration, registered
routes, live cache counters, database and scheduler status, memory and goroutine summaries, pprof,
and `/debug/error500`, which renders the themed 500 page for E2E checks. Debug
logging records request and response headers with credentials redacted. Body
logging is separately opt-in through `debug.log_bodies` and is bounded by
`debug.max_body_log_size`. The pprof command-line endpoint returns only the
executable name. Panic responses always use the generic themed HTML or JSON
error with a request ID. Production logs only the panic type; development and
debug modes write the stack trace to the local error log file only.

## Browser protections

HTTP responses include a nonce-based Content Security Policy,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: strict-origin-when-cross-origin`, a restrictive
`Permissions-Policy`, and cross-origin opener/resource policies. Authentication
and group-management forms are server-rendered and use CSRF tokens.
Each HTTP request receives a UUID v4 request ID that is returned in
`X-Request-ID` and included in internal-error and rate-limit logs. Per-client
HTTP limits and persistent failed-authentication lockouts are configurable on
the administrator security pages. Per-IP failure counters are process-local
and reset when the server restarts; per-account failures and active locks are
stored persistently and are shared by regular users and administrators. An
allowlisted client IP bypasses account lockout tracking. Administrators can
review and unlock accounts at `/server/{admin_path}/security/locked-accounts`.

## Operational notes

The administrator security pages expose authentication providers, token
management, rate limits, IP blocks, security disclosures, and PGP key state.
The `/server/{admin_path}/security/settings` page saves account lockout
thresholds, IP block durations and escalation, trusted IP ranges, and global
blocklist policy. It is server-rendered and requires an administrator session
and CSRF token for changes.
Review the current configuration and deployment controls before exposing a
server publicly. Trusted proxy handling is active for client IP and public URL
resolution; only explicitly trusted proxies may supply forwarded client
addresses.
