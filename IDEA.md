## Project description

usenexus is a single self-contained binary that bridges the Usenet world and modern mailing-list
workflows. It speaks both NNTP (RFC 3977) and NNTPS (RFC 4642), making it a fully standards-compliant
news server, while simultaneously treating every newsgroup it hosts as a mailing list.

When a message arrives — whether posted by an NNTP client or sent via email — it is stored once in a
canonical article store and becomes available through both protocols immediately. There is no separate
"list archive" and "newsgroup": they are the same data viewed two ways. Posts fan out as email to
subscribers; inbound emails are injected back as newsgroup articles. NNTP clients see a normal
newsgroup with complete history and threading; email subscribers get standard mailing-list delivery.

Subscribers manage their membership and delivery preferences (real-time vs. digest) the way they would
with a Mailman list — via a web interface or email commands. Moderation, cross-posting, and threading
via `References` / `In-Reply-To` work uniformly regardless of how a message entered the system.

usenexus also supports standard Usenet peering, so hosted groups can propagate to and from the wider
network via server-to-server feeds — groups are not siloed unless the operator chooses isolation.

Target users are self-hosters, community operators, and organizations that want a bridge between the
classic Usenet/newsreader workflow and email-list culture, without running two separate systems that
drift out of sync.

## Project variables

project_name:     usenexus
project_org:      webappsgo
repository_url:   https://github.com/webappsgo/usenexus
# FROZEN — set once at first-time setup, never edit
internal_name:    usenexus
internal_org:     webappsgo
app_name:         usenexus
maintainer_name:  webappsgo
maintainer_email: git-admin@casjaysdev.pro

The source repository is https://github.com/webappsgo/usenexus. There is
currently no official product website.

## Business logic

### Homepage

- Title: usenexus
- Tagline: Bridge Usenet and mailing-list workflows.
- Section `groups` (Public groups): description “Browse public groups at /groups.” Link each publicly visible group to `/groups/{name}`, using its name as the label and its description as supporting text. The list is populated from the current public group catalog; private groups are never shown.

### Product scope & non-goals

**In scope:**
- NNTP server (plain + TLS) — full RFC 3977 / RFC 4642 compliance; full command set including all mandatory RFC 3977 commands: `CAPABILITIES`, `HELP`, `QUIT`, `ARTICLE`, `HEAD`, `BODY`, `STAT`, `GROUP`, `LISTGROUP`, `LAST`, `NEXT`, `POST`, `IHAVE`, `OVER`, `HDR`, `LIST`, `NEWNEWS`, `NEWGROUPS`, `MODE READER`, `DATE`, `STARTTLS`; RFC 4644 streaming extension (`STREAMING`, `CHECK`, `TAKETHIS`); RFC 2980 legacy aliases `XOVER`, `XHDR`, and `XPAT` served alongside their RFC 3977 canonical equivalents for backward compatibility with older clients (Thunderbird, slrn, tin)
- NNTP-to-email fanout: every newsgroup post is delivered to email subscribers
- Email-to-NNTP injection: inbound list email is stored as a newsgroup article
- Single canonical article store — article body on filesystem (hash-sharded by `Message-ID`); headers, metadata, and threading data in the database
- Live Message-ID deduplication: server maintains a running history of every ingested `Message-ID`; inbound NNTP POST, inbound email inject, and all peer feed paths reject already-seen IDs before storing; prevents feed loops, duplicate delivery to subscribers, and duplicate articles in the archive; history is persistent across restarts
- Mailing-list subscriber management: join, leave, digest vs. real-time, held messages
- Mailman-style web interface: subscriber self-service (public routes) + full admin panel (at `/server/{admin_path}/`)
- Project-specific admin section `/server/{admin_path}/groups`: server-rendered group lifecycle forms for creating, renaming, configuring, and deleting groups; requires the server-admin session and CSRF validation
- Project-specific admin section `/server/{admin_path}/peers`: manage NNTP peer endpoints, encrypted credentials, wildmat filters, and connection tests; requires the server-admin session and CSRF validation
- Project-specific admin section `/server/{admin_path}/peer-controls`: review held peer control messages and explicitly approve, reject, or ignore them; requires the server-admin session and CSRF validation
- Project-specific admin section `/server/{admin_path}/nodes`: inspect cluster nodes and manage node identity and join tokens through server-rendered pages; requires the server-admin session and CSRF validation
- Project-specific admin section `/server/{admin_path}/announcements`: manage scheduled site-wide notices, their visibility window, type, and dismissal behavior through server-rendered forms; requires the server-admin session and CSRF validation
- Email-command interface for subscription management (`SUBSCRIBE`, `UNSUBSCRIBE`, `DIGEST`, `HELP`) with confirmation token flow
- Moderation: post approval queue (web + email-based approve/reject), moderator promotion/demotion, rejection with reason; per-origin trust bypass — known subscribers posting via authenticated NNTP or from a whitelisted address skip the hold queue even on moderated groups; other non-members follow the per-group posting policy (default `hold`), with explicit sender overrides; emergency moderation flag forces all posts to queue regardless of trust
- Cross-posting: article appears in all target groups, duplicate delivery suppressed per-subscriber
- Threading: `References` and `In-Reply-To` headers honoured and propagated from both inbound paths
- NNTP operating mode: configurable at server level — `reader` (serve NNTP clients only, no peer feeds), `feeder` (peer feed exchange only, no direct client reading), `both` (default, all connections)
- Usenet peering: active feed (IHAVE/TAKETHIS push, RFC 4644 streaming) + passive pull (NEWNEWS-based); per-peer group filter uses INN-compatible wildmat pattern syntax (e.g. `comp.*,!comp.binaries.*`) for fine-grained feed control
- Control message handling: `newgroup`, `rmgroup`, and `checkgroups` control messages arriving via peer feeds are logged and held for admin review; never auto-applied regardless of source; PGP-signed control messages still require explicit admin approval before taking effect; admins can approve, reject, or ignore each held control message from the admin UI
- Batched feed injection: `usenexus inject` subcommand (part of the server binary) accepts RFC 4155 `rnews` batch files for UUCP/batched-feed operators; same Message-ID dedup and age-cutoff rules apply as live feeds
- Group lifecycle: create/delete/rename via `/server/{admin_path}/groups`, CLI, and API; high/low water marks tracked for NNTP `LIST ACTIVE` compliance
- Per-group configuration: public/private, moderated/unmoderated, announcement-only, peering on/off, reply-to mode, message header/footer, retention days, posting policy, default delivery mode for new subscribers
- Article expiry: per-group retention rules; scheduled expiry job purges expired articles from DB and FS
- Cancel / Supersedes: handled on inbound from both NNTP and peer feeds; restricted to original sender or group moderator
- Cancel-Lock (RFC 8315): server generates a Cancel-Lock header on all locally-posted articles; cancel and supersedes requests validated against the lock before applying; prevents forged cancels from peers or unauthenticated senders
- `Path:` header management: server's path component added to all locally-posted articles; inbound articles checked for the server's path component before peer-forwarding to prevent feed loops
- `Injection-Info` header: generated on all articles posted via this server — includes injection date, obfuscated posting host, and cancel-lock reference
- Crosspost limit: configurable max number of groups in `Newsgroups:` header; articles exceeding the limit rejected at ingest with a descriptive error
- Article age cutoff: configurable max age for accepting articles from peer feeds; articles older than the cutoff rejected silently; prevents stale-article floods from misbehaving peers
- Feed filtering hooks: pre-ingest pipe hook (external process) for spam/virus scanning; replaces INN filter_innd with a clean modern interface
- Tag-based topic filtering: admin defines tags per group; subscribers opt in to specific tags via preferences UI — delivery filtered to matching articles only; replaces Mailman topics with a simpler checkbox model
- Subscriber delivery modes: `realtime`, `digest`, `nomail` (stay subscribed, receive nothing — reads via NNTP), `announcement` (receive only moderator/admin posts); per-group configurable default for new subscribers (default: `realtime`)
- Announcement-only list type: per-group flag; non-admin posts auto-rejected with configurable response
- Per-list message header/footer: plain text appended/prepended to every outbound email per group; configurable in admin UI
- Reply-to munging: per-group, three modes — `none` (do not alter Reply-To), `list` (replace or add Reply-To with list posting address), `first_strip` (strip any existing Reply-To, then set list posting address); default `list`
- DMARC mitigation: detect strict DMARC domains on inbound `From:`; munge to `display name via list@domain` format to prevent rejection
- Ban list: block specific addresses at group or server level; banned sender posts silently discarded or bounced (configurable)
- Double opt-in: confirmation token emailed on subscribe; address not activated until confirmed
- Mass subscribe/unsubscribe: admin bulk operation via CSV upload or paste in admin UI
- Invitation flow: admin invites an address; invitee receives confirmation link; no action until accepted
- Built-in SMTP engine: inbound listener (configurable port, high-port default) + outbound delivery with optional smarthost relay; DKIM signing per domain; VERP bounce tracking; bounce classification — hard bounce (5xx permanent) triggers immediate unsubscribe; soft bounce (4xx temporary) increments a per-address counter, unsubscribe after N consecutive soft bounces (configurable); DSN messages (RFC 3461/3464) parsed for bounce classification
- Outbound smarthost relay: optional; when configured, all outbound list email routes through it; configured via YAML or standard `SMTP_*` env vars (see PART 5); when not configured, usenexus delivers directly via MX lookup; account/admin notification emails (password reset, welcome, etc.) follow PART 18 SMTP rules — disabled and hidden if no working outbound path
- DKIM key management: keys stored in DB encrypted at rest (envelope encryption, same pattern as peer credentials); managed via admin UI (upload existing PEM, generate new pair, activate/deactivate per domain); config accepts optional filesystem path as one-time import on first startup
- Digest delivery: MIME `multipart/digest` (RFC 2046); per-group configurable window (daily default, weekly option, threshold-based trigger)
- Inbound email addressed via `list+groupname@domain` subaddressing (single MX record)
- Per-group Atom/RSS feed for public groups (read-only, no auth)
- Private groups suppressed from unauthenticated listing: private groups do not appear in NNTP `LIST ACTIVE` responses for unauthenticated connections, the public web group index, or the public Atom/RSS group list; they are only visible to authenticated subscribers and admins
- Member roster visibility: per-group configurable; default `private` — only moderators and admins can view the member list; `members` option allows subscribed members to see each other; unauthenticated users never see any roster
- Public read-only web archive for public groups (Pipermail-style, no auth)
- Private group archive: members-only web archive for private groups; requires login; non-members see the group info page but not article content
- Archive address obfuscation: in web archive HTML, email addresses in headers are obfuscated by replacing `@` with ` at ` (or a configurable pattern); per-group toggle; default on for all groups to reduce address harvesting by crawlers
- Per-group info page: public landing page for each group showing description, posting address, subscribe/unsubscribe form, link to archive, moderator contact, and recent activity count; serves as the canonical URL for the group
- Prometheus metrics endpoint: peers connected, articles/sec in/out, delivery queue depth, bounce rate
- Companion CLI binary (`usenexus-cli`): group management, subscriber management, moderation queue, peer config, article inspection
- Built-in scheduler for: digest delivery, article expiry, email retry queue, peer feed retry, TLS cert renewal, GeoIP update, backup
- Full NNTP `LIST` command variants: `LIST ACTIVE [wildmat]`, `LIST ACTIVE.TIMES [wildmat]`, `LIST NEWSGROUPS [wildmat]`, `LIST OVERVIEW.FMT`, `LIST DISTRIBUTIONS`, `LIST DISTRIB.PATS`, `LIST MODERATORS`, `LIST SUBSCRIPTIONS` — all INN-standard variants with wildmat pattern support
- NNTP `DATE` command (RFC 3977 §7.1): returns current server time in UTC for client clock sync
- NNTP `AUTHINFO USER/PASS` (RFC 4643 legacy): supported in addition to SASL; TLS required before accepting plaintext credentials; maps to the same credential store as SASL
- Per-peer flood control: configurable inbound article rate limit per peer connection (articles/minute + bytes/minute); excess triggers a temporary hold and peer notification; protects against runaway feeders without dropping the connection
- SASL auth on NNTP listener: `PLAIN` (TLS-only) + `SCRAM-SHA-256`
- Built-in spam engine: Bayesian classifier trained implicitly by moderator approve/reject actions; SPF/DKIM/DMARC inbound scoring; RBL DNS blacklist checks (default: Spamhaus ZEN + SORBS, configurable); configurable header/body scoring rules; per-group score thresholds — below = deliver, above = hold, high = reject
- Built-in AV: hash-based detection against ClamAV `.hdb` signature databases; scheduler refreshes databases daily (same pattern as GeoIP); catches all known malware hashes on attachments without a daemon
- Milter hook interface for operators who want full rspamd/ClamAV daemon integration instead of or in addition to built-in engines
- RFC 2369 mailing list headers on all outbound email: `List-Id`, `List-Unsubscribe`, `List-Subscribe`, `List-Post`, `List-Archive`, `List-Help`, `List-Owner` — populated per-group; `List-Unsubscribe-Post` (RFC 8058 one-click unsubscribe) included when HTTPS public URL is configured
- Welcome email: configurable per-group plain-text message sent to new subscribers on confirmed join; template supports `{display_name}`, `{group_name}`, `{list_address}`, `{unsubscribe_url}`
- Goodbye email: configurable per-group plain-text message sent on unsubscribe; same template vars
- Autoresponse: per-group auto-reply to any posting address that is not a subscriber; configurable plain-text body, subject prefix, and enable/disable toggle; suppressed if `Precedence: bulk/list/junk` to prevent bounce loops
- Per-list message size limit: configurable maximum bytes per message (headers + body), separate from global SMTP limit; oversized messages auto-rejected with notification to sender
- Per-list MIME type policy: configurable allowed/blocked MIME content types per group; e.g. block `application/*` on announcement lists, allow `text/plain` only; rejected messages bounced with reason
- Moderator hold notification: when a message is held for moderation, an email is sent to all group moderators with a summary (From, Subject, date, short excerpt) and direct approve/reject links — no login required for one-click moderation via signed tokens
- Rejection notification to sender: when a held post is rejected by a moderator, the original sender receives an email with the rejection reason; configurable per group (enabled by default)
- Subscription request comment: a public group can enable moderated membership (`membership_moderated`, default false); the subscriber can include an optional plain-text reason up to 500 characters. Email confirmation leaves the request pending until a group moderator or administrator approves or rejects it, and the reason is shown during review. Private groups remain invite-only and do not accept membership requests.
- Non-member posting policy: per-group, four options — `hold` (send to moderation queue), `reject` (bounce with reason to sender), `discard` (silent drop, no notification), `accept` (non-members may post freely without moderation); default is `hold`
- Per-sender non-member override lists: per-group address/glob lists that override the blanket non-member policy for specific senders — `hold_senders`, `accept_senders`, `reject_senders`, `discard_senders`; matched in that order; supports exact addresses and shell-style glob patterns (e.g. `*@trusted-org.example`)
- Per-group header/content filter rules: ordered list of regex rules per group, each matching any header field (Subject, From, X-Mailer, body excerpt, etc.) with a configured action — `hold`, `reject`, or `discard`; rules evaluated before the non-member policy; allows blocking spam patterns, off-topic subjects, or abusive senders without banning them server-wide
- Max To/Cc recipients: configurable global and per-group limit on the total number of addresses in `To:` + `Cc:` headers on inbound messages; articles exceeding the limit rejected with an explanation to prevent exploder-style relay abuse
- Periodic membership reminder: configurable scheduled email to all subscribers listing their active subscriptions with unsubscribe instructions; default interval monthly; can be disabled per group or server-wide
- Password reset flow: "Forgot password" link on login page; token emailed to registered address; token valid for 1 hour; entire flow disabled and link hidden when no outbound email path is configured — follows PART 18 SMTP rules
- Email address change: authenticated user can request a new email address; confirmation token sent to the new address; change does not take effect until confirmed; old address notified as a security alert
- Group moderator web interface: focused web queue view for group moderators — shows held articles with approve/reject controls, sender history, and spam score; no access to server admin or org management; accessible via the same web server under `/groups/{name}/queue/`; also reachable via signed token in moderator hold notification emails
- Webhooks: admin-configurable HTTP callbacks for server events; per-event subscription — new article posted, article held for moderation, article approved/rejected, subscriber joined/left, peer connection state change, TLS cert renewed/expiring; payload is a signed JSON envelope; delivery retried on failure with exponential backoff; webhook log viewable in admin UI; webhook target URLs validated at save-time and delivery-time — private, loopback, and link-local address ranges (RFC 1918, 127.0.0.0/8, 169.254.0.0/16) rejected by default to prevent SSRF; override configurable for self-hosted setups where internal webhooks are intentional
- Audit log: append-only log of admin and moderation actions — group create/delete/config change, subscriber add/remove/suspend, moderator assignment change, peer add/remove, user account change, server config change; stored in DB; queryable by actor, resource type, and date range via admin UI and API; never purged automatically
- Admin email alerts: server admin receives email notifications for operational events — moderation queue depth exceeds threshold, per-group bounce rate exceeds threshold, TLS cert expiring within N days, peer offline for longer than threshold, disk space below threshold; follows PART 18 template system; disabled when no outbound email path is configured
- Graceful shutdown: on SIGTERM, server stops accepting new connections, drains the in-flight SMTP/NNTP handler pool, flushes the outbound email retry queue to DB, and then exits cleanly; scheduler jobs are checkpointed so they resume on next startup without data loss; configurable drain timeout (default 30 s) after which the process exits forcibly
- Multi-user support (PART 34): subscriber accounts with login, delivery prefs, token-based API auth; registration mode configurable as `open` or `private` per AI.md; default `open`; MFA via TOTP (see PART 11/34); active session listing and per-session revocation from subscriber account settings (see PART 34)
- Organizations (PART 35): an organization owns a set of newsgroups and has a shared moderator team; operators group related lists under a named org for delegation and billing separation
- Custom domains (PART 36): each org or the server itself can serve web/email under a custom domain; ACME cert provisioned per domain; `List-Id` and email headers use the custom domain

**Non-goals (v1):**
- Web-based newsreader UI (NNTP clients and standard email clients are the UI)
- Full Usenet hierarchy propagation at INN/Diablo scale (peering yes; backbone carrier no)
- IMAP or POP3 access
- OAuth / SSO identity providers (local accounts only in v1)
- `usenexus-cli` as a newsreader/NNTP client (group/admin management only)

### RFC compliance

usenexus implements the following RFC-defined protocols. Full compliance is mandatory — see PART 1.

**NNTP**
- RFC 3977 — Network News Transfer Protocol (core command set)
- RFC 4642 — Using TLS with NNTP (STARTTLS + NNTPS)
- RFC 4643 — NNTP Authentication (AUTHINFO)
- RFC 4644 — NNTP Extension for Streaming Feeds (CHECK / TAKETHIS)
- RFC 8315 — Cancel-Locks for Usenet Articles

**SMTP / email**
- RFC 5321 — Simple Mail Transfer Protocol
- RFC 5322 — Internet Message Format
- RFC 6531 — SMTP Extension for Internationalized Email
- RFC 4422 — SASL (Simple Authentication and Security Layer)
- RFC 4616 — PLAIN SASL mechanism (TLS-only on NNTP listener)
- RFC 5802 — SCRAM-SHA-256 (SASL mechanism)
- RFC 4954 — SMTP AUTH extension
- RFC 6376 — DKIM Signatures
- RFC 7208 — SPF (Sender Policy Framework)
- RFC 7489 — DMARC
- RFC 3461 — SMTP Service Extension for Delivery Status Notifications
- RFC 3462 — The Multipart/Report Content Type for Message Processing
- RFC 3464 — An Extensible Message Format for Delivery Status Notifications (DSN)

**MIME**
- RFC 2045 — MIME Part One: Format of Internet Message Bodies
- RFC 2046 — MIME Part Two: Media Types (including `multipart/digest` for digests)
- RFC 2047 — MIME Part Three: Message Header Extensions
- RFC 2049 — MIME Part Five: Conformance Criteria

**Mailing list**
- RFC 2369 — List-* header fields (`List-Id`, `List-Unsubscribe`, `List-Post`, etc.)
- RFC 2919 — `List-Id` header
- RFC 8058 — One-click `List-Unsubscribe`

**TLS / PKI**
- RFC 8446 — TLS 1.3
- RFC 8555 — ACME (Automatic Certificate Management Environment) for TLS cert renewal

**Other**
- RFC 2142 — Mailbox Names for Common Services (well-known role addresses: `postmaster@`, `abuse@`, `usenet@`)
- RFC 4155 — The `application/mbox` Media Type (mbox archive format, used by migration tool)
- RFC 4287 — Atom Syndication Format (per-group Atom feeds)
- RFC 9116 — `security.txt` (see PART 15)

### Configuration areas

YAML config file (see PART 5). Configurable areas:

- **Server**: listen address, ports, TLS cert paths, admin path, privilege-drop user (default `usenexus`) — see PART 24
- **NNTP**: plain/TLS ports, auth requirements, max connections, operating mode (reader / feeder / both)
- **SMTP**: inbound port, outbound smarthost relay, DKIM key import path, VERP bounce tracking
- **Peering**: per-peer hostname, direction, auth, group filter, inbound rate limits
- **Storage**: database path, article store path, per-group retention defaults — see PART 10
- **Scheduler**: digest delivery window, retry intervals, expiry scan frequency — see PART 19
- **Web**: public base URL, admin path, session secret — see PART 16/17
- **Logging**: level, format, output path — see PART 11
- **Multi-user**: enabled flag, registration mode — see PART 34
- **Organizations**: enabled flag — see PART 35
- **Custom domains**: enabled flag, per-domain TLS — see PART 36
- **Spam engine**: RBL server list, per-group score thresholds, enable flags
- **AV engine**: signature database path, update URL, enable flag
- **Env var overrides**: all runtime config values can be overridden via environment variables without editing YAML — see PART 5 for the full runtime and init-only variable table; `SMTP_*` vars (HOST, PORT, USERNAME, PASSWORD, FROM_NAME, FROM_EMAIL, TLS) override the outbound relay settings
- **Database**: SQLite (single-node default) or PostgreSQL (cluster) — see PART 10 for engine selection, idempotent schema-on-startup approach, and driver aliases; usenexus-specific additions: article body store path alongside the DB path; article metadata tables follow the same `CREATE/ALTER TABLE IF NOT EXISTS` pattern
- **Backup / restore**: `usenexus --maintenance backup [filename]` — see PART 22 for format (`.tar.gz[.enc]`), manifest, encryption, and restore procedure; usenexus-specific additions to backup contents: article store directory and DKIM key blobs
- **Config hot-reload**: SIGHUP is ignored (per PART 8); config file is watched automatically and hot-reloaded on change; settings that cannot reload without a restart set a `pending_restart` flag visible in the admin dashboard (see PART 13)
- **Security headers, CSP, HSTS, rate limiting**: see PART 11 (mandatory all projects)
- **Health endpoints**: `GET /server/healthz` (HTML/JSON) + `GET /api/{api_version}/server/healthz` (JSON) — see PART 13; usenexus-specific health stats: articles total, delivery queue depth, peer count, bounce rate 24h
- **API versioning and OpenAPI spec**: all API routes under `/api/{api_version}/`; OpenAPI spec served at `/api/{api_version}/server/swagger` — see PART 14
- **Internationalisation**: all human-readable strings (web, admin panel, CLI, emails) are translatable — see PART 31; server-default language: English; supports EN, ES, ZH, FR, AR, DE, JA
- **Service files**: systemd unit, OpenRC init script — see PART 25; generated / installed by `usenexus --service install`
- **robots.txt and sitemap**: served at `/robots.txt`; private group paths and archive routes for private groups disallowed for unauthenticated crawlers — see PART 16
- **Prometheus metrics**: mandatory `/metrics` endpoint in Prometheus exposition format — see PART 21; usenexus-specific gauges: articles total, delivery queue depth, peer connection count, bounce rate 24h, spam hold rate

### API routes

All paths below are canonical routes under `/api/{api_version}`, except the explicitly marked unversioned autodiscovery route. Template-owned route behavior is defined by AI.md. Routes required by AI.md remain authoritative; project-specific routes are listed here only when the product requires them. Every GET row declares its derived GraphQL field or `-` with the applicable exclusion reason. Contradictions or omissions in AI.md are recorded in the external TODO.SERVER.md, while project implementation gaps belong in TODO.AI.md.

| Method | Path | Auth | Purpose | Request / response summary | GraphQL field |
| -------- | ------ | ------ | --------- | ----------------------------- | --------------- |
| GET | `/groups` | Public; private groups require a session | List visible groups | Optional org and pagination filters; returns group summaries and counts | groups |
| POST | `/groups` | Server admin or org owner/admin | Create a group | Group settings; returns created group | - (write only) |
| GET | `/groups/{group}` | Public for public groups; otherwise session | Read group details | Returns settings visible to caller and article watermarks | groupsByGroup |
| PATCH | `/groups/{group}` | Server admin or owning org owner/admin | Update group settings | Partial settings object; returns updated group | - (write only) |
| DELETE | `/groups/{group}` | Server admin or owning org owner/admin | Delete a group | No body; returns deletion result | - (write only) |
| GET | `/groups/{group}/articles` | Public for public groups; otherwise session | Browse group articles | Pagination/search filters; returns article headers and IDs | groupsByGroupArticles |
| GET | `/articles/{message_id}` | Public for public groups; otherwise session | Fetch an article | Returns article headers and body metadata | articlesByMessageId |
| GET | `/articles/search` | Public | Search public articles | Optional group, sender, subject, RFC3339 time-range, and limit filters; returns public article summaries | articlesSearch |
| GET | `/orgs` | Public | List public organizations | Returns public organization profiles without caller-role metadata | orgs |
| GET | `/orgs/{slug}` | Public for public organizations | Read a public organization profile | Returns the public profile or 404 for a private organization | orgsBySlug |
| GET | `/orgs/{slug}/members` | Public for public organizations | List visible organization members | Respects the organization's member visibility preference and each member's public profile visibility | orgsBySlugMembers |
| GET | `/orgs/{slug}/repos` | Public for public organizations | List public organization repositories | Returns public repository summaries | orgsBySlugRepos |
| GET | `/users/{username}` | Public for public profiles | Read a privacy-filtered user profile | Returns only fields allowed by the profile's visibility settings | usersByUsername |
| GET | `/users/{username}/followers` | Public for public profiles | List public followers | Returns privacy-filtered public profile summaries | usersByUsernameFollowers |
| GET | `/users/{username}/following` | Public for public profiles | List public followed users | Returns privacy-filtered public profile summaries | usersByUsernameFollowing |
| GET | `/users/{username}/repos` | Public for public profiles | List public user repositories | Returns public repository summaries | usersByUsernameRepos |
| POST | `/articles/{message_id}/cancel` | Server admin | Cancel an active article | No body; returns the message ID and cancelled state | - (write only) |
| POST | `/groups/{group}/subscriptions` | Session | Subscribe to a group | Delivery mode and confirmation data; returns subscription state | - (write only) |
| GET | `/groups/{group}/subscriptions` | Session or group moderator | List subscriptions or current membership | Returns caller membership; moderator scope returns paginated membership summaries | - (Authenticated) |
| GET | `/groups/{group}/subscriptions/requests` | Assigned group moderator or server admin | List confirmed pending membership requests for a public moderated-membership group | Pagination; returns request ID, requester username, request time, and optional plain-text comment; does not expose requester email | - (Authenticated) |
| POST | `/groups/{group}/subscriptions/requests/{subscription_id}` | Assigned group moderator or server admin | Approve or reject a confirmed pending membership request | JSON `decision` is `approve` or `reject`; returns the resulting request state; decisions are audited | - (write only) |
| PATCH | `/groups/{group}/subscriptions` | Session | Change own delivery preferences | Delivery mode and tag preferences; returns updated membership | - (write only) |
| DELETE | `/groups/{group}/subscriptions` | Session or group moderator | Unsubscribe self or remove a member | Returns operation result without disclosing unrelated membership data | - (write only) |
| GET, POST, PATCH, DELETE | `/groups/{group}/subscribers` | Server admin or authorized group manager | List, add, update, or remove a subscriber | GET is paginated; POST accepts one user ID or email and delivery mode; PATCH changes a subscriber's delivery mode; DELETE accepts a user ID | - (Authenticated) |
| POST | `/groups/{group}/subscribers/import` | Server admin or authorized group manager | Import subscriber delivery settings | CSV with `user_id,delivery_mode` header; optional `dry_run`; returns imported, skipped, and invalid row counts | - (write only) |
| POST | `/groups/{group}/senders/{action}` | Server admin or authorized group manager | Add or remove a sender hold rule | Action is `hold` or `unhold`; JSON `sender_pattern`; returns the updated rule summary | - (write only) |
| GET | `/groups/{group}/moderation` | Assigned moderator or admin | List held articles | Pagination; returns pending article summaries | - (Authenticated) |
| POST | `/groups/{group}/moderation/{message_id}` | Assigned moderator or admin | Approve or reject a held article | Decision and optional reason; returns updated moderation state | - (write only) |
| GET, POST | `/server/{admin_path}/groups/{group}/moderators` | Server admin session; POST requires CSRF | List, promote, or demote a group's moderators | POST accepts `username` and `action` (`grant` or `revoke`); grants require an active, verified user | - (Authenticated) |
| GET | `/peers` | Server admin | List configured peers | Pagination/status filters; returns peer summaries without secrets | - (Authenticated) |
| POST | `/peers` | Server admin | Add a peer | Peer connection and wildmat settings; returns peer summary | - (write only) |
| GET | `/peers/{peer}` | Server admin | Read peer status | Returns configuration summary and connection status | - (Authenticated) |
| PATCH | `/peers/{peer}` | Server admin | Update a peer | Partial peer settings; returns peer summary | - (write only) |
| DELETE | `/peers/{peer}` | Server admin | Remove a peer | Returns deletion result | - (write only) |
| POST | `/peers/{peer}/test` | Server admin | Test NNTP connectivity and authentication | No body; returns bounded handshake result | - (write only) |
| GET | `/server/{admin_path}/nodes` | Server admin bearer token | List cluster nodes | Returns node identity, public URL, status, version, and heartbeat time; private IPs are omitted | - (Authenticated) |
| POST | `/server/{admin_path}/nodes/tokens` | Server admin bearer token | Generate a one-time cluster join token | Required joining hostname and optional label; returns plaintext token once and expiry | - (write only) |
| POST | `/server/{admin_path}/nodes/join` | One-time join token | Register a joining node | Requires matching application version; consumes the token atomically with node registration | - (write only) |
| POST | `/server/{admin_path}/nodes/leave` | Server admin bearer token | Remove this node from the cluster | Removes only the current node | - (write only) |
| GET | `/server/{admin_path}/nodes/{node}` | Server admin bearer token | Read cluster node details | Returns node metadata and system, database, and Tor status | - (Authenticated) |
| GET, PATCH | `/server/{admin_path}/nodes/settings` | Server admin bearer token | Read or update this node's identity settings | ID is immutable after joining; display name and validated public HTTPS URL are configurable | - (Authenticated) |
| GET, PATCH | `/server/{admin_path}/settings/cache` | Server admin bearer token | Read or update cache settings | Credential values are write-only; changes require a server restart | - (Authenticated) |
| GET | `/server/auth/ldap` | Public | List enabled LDAP login providers | Returns provider IDs and display names only | serverAuthLdap |
| POST | `/server/auth/ldap/{provider}` | Public | Authenticate against an enabled LDAP provider | Accepts username and password; returns a bearer token, a short-lived MFA challenge, or a browser username-confirmation requirement | - (write only) |
| GET | `/server/{admin_path}/users/invites` | Server admin bearer token | List user invite summaries | Returns username, status, expiration, and use limits; never returns token hashes or previously issued codes | - (Authenticated) |
| POST | `/server/{admin_path}/users/invites` | Server admin bearer token | Create a single-use user invite | JSON username and optional RFC3339 expiration; returns invite ID and raw code once | - (write only) |
| GET | `/server/{admin_path}/users/invites/{id}` | Server admin bearer token | Read a user invite summary | Returns status and expiration without the code or token hash | - (Authenticated) |
| DELETE | `/server/{admin_path}/users/invites/{id}` | Server admin bearer token | Revoke an active user invite | Marks the invite revoked and preserves its status history | - (write only) |
| GET, PATCH | `/users/settings` | Regular-user bearer token | Read or partially update the account settings fields defined by AI.md | Returns the caller's account settings; PATCH accepts only documented fields | - (Authenticated) |
| GET, PATCH | `/users/settings/privacy` | Regular-user bearer token | Read or partially update privacy preferences | Returns or updates the caller's flat privacy settings object | - (Authenticated) |
| GET, PATCH | `/users/settings/appearance` | Regular-user bearer token | Read or partially update appearance preferences | Returns or updates the caller's flat appearance settings object, including date and time formats | - (Authenticated) |
| POST | `/server/auth/password/change-required` | Restricted administrator session with CSRF token | Set a new password under the current policy, consume password history, rotate the session, and return `{ "changed": true }` |
| GET, POST | `/server/{admin_path}/roles` | Server admin | List roles or create a custom role | Custom roles use canonical permissions; built-in roles are immutable | - (Authenticated) |
| GET, PATCH, DELETE | `/server/{admin_path}/roles/{id}` | Server admin | Read, update, or delete a role | Built-ins cannot change; deletion requires a replacement role and reassigns users transactionally | - (Authenticated) |
| PUT | `/server/{admin_path}/moderation/users/{id}/role` | Server admin | Assign an existing regular-user role | Accepts `{ "role": "name" }` and audits the role change | - (write only) |
| GET, POST | `/server/client-admin/users` | Server admin | List users or create an invitation | GET is paginated; POST accepts username and email and returns a one-time invite path | - (Authenticated) |
| PATCH | `/server/client-admin/users/{user_id}` | Server admin | Suspend or unsuspend a user | JSON `suspended` boolean; returns the updated state | - (write only) |
| GET, POST | `/orgs/{slug}/invites` | Organization owner or admin | List pending invitations or send an invitation email | POST accepts email, role, and optional RFC3339 expiry; raw token is never returned | - (Authenticated) |
| DELETE | `/orgs/{slug}/invites/{invite_id}` | Organization owner or admin | Revoke a pending invitation | Returns 404 when the invitation is absent or no longer pending | - (write only) |
| GET | `/orgs/{slug}/security/sessions` | Organization owner or admin | List active member sessions | Paginated session IDs, user IDs, usernames, activity timestamps, IP addresses, and user agents; no credentials | - (Authenticated) |
| DELETE | `/orgs/{slug}/security/sessions/{session_id}` | Organization owner or admin | End a member session | An admin cannot end an owner's session | - (write only) |
| DELETE | `/orgs/{slug}/members/me` | Organization member | Leave the organization | The last owner must transfer ownership first | - (write only) |
| POST | `/orgs/invite/accept/{token}` | Verified signed-in user | Accept an organization invitation | Email must match; invalid and consumed tokens return 404 | - (write only) |
| GET, PUT | `/orgs/{slug}/email` | Organization owner or admin | Read organization email state or request an email change | GET includes verification state and notification preferences; PUT accepts `{ "email": "…" }` and returns `202` while verification is pending | - (Authenticated) |
| POST | `/orgs/{slug}/transfer` | Organization owner with password confirmation | Transfer organization ownership | JSON `user_id` and current password; returns the completed transfer state | - (write only) |
| POST | `/server/{admin_path}/orgs` | Server admin | Create an organization | Organization settings; returns the created organization | - (write only) |
| POST | `/server/{admin_path}/orgs/invites` | Server admin session with CSRF | Create an organization invite code | No body; returns a one-time creation code | - (write only) |
| GET, PATCH | `/server/{admin_path}/network/geoip` | Server admin bearer token | Read or save GeoIP country settings | GET returns settings and presets; PATCH accepts updated settings and returns the saved configuration | - (Authenticated) |
| GET | `/server/{admin_path}/reports` | Server admin session | Search sanitized browser reports | Optional type, date, and source filters; returns up to 500 sanitized entries | - (Authenticated) |
| GET | `/server/{admin_path}/reports/{type}` | Server admin session | Filter sanitized reports by type | Optional date and source filters; returns up to 500 matching entries | - (Authenticated) |
| POST | `/server/{admin_path}/moderation/users/{id}/sessions/revoke` | Server admin bearer token | Revoke a user's active sessions | No body; returns the number of revoked sessions | - (write only) |
| POST | `/server/{admin_path}/security/auth/oidc/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to an OIDC identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/server/{admin_path}/security/auth/ldap/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to an LDAP identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/server/{admin_path}/security/auth/saml/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to a SAML identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/imports/{format}` | Server admin | Import INN, Mailman 2/3, or mbox data | Format-specific source options and dry-run flags; returns counts and errors | - (write only) |
| GET | `/webhooks` | Server admin | List webhooks | Pagination; returns endpoint metadata with secrets redacted | - (Authenticated) |
| POST | `/webhooks` | Server admin | Add a webhook | URL, events, and signing secret; returns endpoint metadata | - (write only) |
| GET | `/webhooks/{webhook}` | Server admin | Read webhook status and recent deliveries | Returns metadata and bounded delivery history | - (Authenticated) |
| PATCH | `/webhooks/{webhook}` | Server admin | Update or enable a webhook | Partial settings; returns endpoint metadata | - (write only) |
| DELETE | `/webhooks/{webhook}` | Server admin | Remove a webhook | Returns deletion result | - (write only) |
| GET | `/audit-logs` | Server admin | Search audit events | Actor, resource, time, and pagination filters; returns events | - (Authenticated) |
| GET | `/audit-logs/export` | Server admin | Export audit events | Date/filter query; returns CSV or JSON download | - (Authenticated) |
| GET | `/server/status` | Server admin | Read operational status | Returns listener, queue, storage, peer, and bounce summaries | - (Authenticated) |
| POST | `/server/config/reload` | Server admin | Request config reload | No body; returns reload result and pending-restart settings | - (write only) |
| GET, PUT, DELETE | `/server/{admin_path}/security/policy` | Server admin session or bearer token | Read, replace, or reset the operator disclosure policy | JSON response contains the effective Markdown and `is_default`; PUT accepts a policy up to 65,536 UTF-8 bytes | - (Authenticated) |
| GET, POST | `/server/{admin_path}/compliance/breaches` | Server admin | List or report breaches | POST accepts the complete breach model and returns the recorded breach | - (Authenticated) |
| GET, PATCH | `/server/{admin_path}/compliance/breaches/{breach_id}` | Server admin | Read or update a breach | PATCH accepts only the next lifecycle status and containment notes | - (Authenticated) |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server admin | Start breach investigation | Records the lifecycle transition and audit event | - (write only) |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/contain` | Server admin | Mark breach contained | Records the lifecycle transition and audit event | - (write only) |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/notify` | Server admin | Send breach notifications | Queues notifications without disclosing user identities | - (write only) |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/resolve` | Server admin | Resolve a breach | Records the lifecycle transition and audit event | - (write only) |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}/affected` | Server admin | Read affected-user counts | Returns aggregate counts only | - (Authenticated) |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}/timeline` | Server admin | Read breach timeline | Returns lifecycle events and actor metadata | - (Authenticated) |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}/report` | Server admin | Read breach report | Returns a bounded report without user identities | - (Authenticated) |
| GET | `/api/autodiscover` (unversioned) | Public | Discover API version, public origins, exposed overlay addresses, and published CLI/agent versions | Standard `{ok,data}` envelope; never includes credentials, admin path, or internal node addresses | apiAutodiscover |
| GET | `/cli/binaries/{filename}` | Public | Download a published CLI binary | Release binary is served only when its SHA-256 matches the operator-provided release manifest | - (Binary) |

NNTP, NNTPS, SMTP, Tor, and I2P protocol surfaces are not HTTP API routes; their command and wire behavior is specified in the corresponding AI.md PARTs and SPEC.md overrides.
### Page routes

These explicit-method rows inventory server-rendered pages and form actions that are not fully listed in the template route tables. Their fields, CSRF rules, state changes, and responses follow the corresponding AI.md PART.

| Method | Path | Access | Behavior |
|--------|------|--------|----------|
| GET | `/server/{admin_path}/` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/admins/invite` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/announcements` | Server administrator session | Manage site-wide announcements and render the add/edit form |
| GET | `/server/{admin_path}/compliance` | Server administrator session | Compliance dashboard with no-JavaScript standard toggles and report form |
| GET | `/server/{admin_path}/compliance/breaches` | Server administrator session | Breach list and report form |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator session | Breach detail, timeline, status, and containment form |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server administrator session | Breach investigation page |
| GET | `/server/{admin_path}/groups` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/logs/download` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/nodes/remove` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/orgs/invites` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/pages` | Server administrator session | Edit About, Privacy, Contact, and Terms content; links to the Help editor |
| GET | `/server/{admin_path}/peer-controls` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/peers` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/security/keypair/public` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/security/policy` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/security/reports/{param}` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/security/settings` | Server administrator session | Security settings for account lockout, IP blocking, trusted IPs, and blocklist policy |
| GET | `/server/{admin_path}/setup` | No session; requires a one-time setup token on the form POST | Initial setup token entry or current server-rendered wizard state |
| GET | `/orgs/{param}/domains/{param}/delete` | Organization member; role checked by the action | Typed domain deletion confirmation page; see AI.md PART 36 |
| GET | `/users/domains/{param}/delete` | Regular-user session | Typed domain deletion confirmation page; see AI.md PART 36 |
| GET | `/server/{admin_path}/{param}/profile/security/totp/setup` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/{param}/profile/security/totp/setup/qr` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| HEAD | `/server/{admin_path}/security/keypair/public` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/groups/{param}/queue` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/groups/{param}/subscribe` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/orgs/create` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/delete` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/domains/add` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/email` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/email/preferences` | Organization member; role checked by the action | Organization notification preferences form; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/email/verify/{param}` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/members/invite` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/members/leave` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/members/{param}/remove` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/members/{param}/role` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/settings` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| POST | `/orgs/{param}/tokens/{param}/rotate` | Organization member; role checked by the action | Organization page form action; see AI.md PART 35 for fields and behavior |
| GET | `/server/auth/password/change-required` | Restricted administrator session with `must_change_password` | Server-rendered forced password change form; see AI.md PART 11 |
| POST | `/server/auth/password/change-required` | Restricted administrator session with `must_change_password` | CSRF-protected password update and session rotation; see AI.md PART 11 |
| POST | `/server/auth/subscriptions/confirm/{param}` | Session or one-time confirmation token, as required by the flow | Server-rendered form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/branding` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET, POST | `/server/{admin_path}/seo` | Server administrator session; POST requires CSRF | Manage validated search-engine verification codes and custom verification meta tags alongside branding and SEO settings |
| POST | `/server/{admin_path}/announcements` | Server administrator session; CSRF required | Create or update site-wide announcement settings |
| POST | `/server/{admin_path}/compliance/report` | Server administrator session; CSRF required | Queue a compliance report and redirect to the dashboard |
| POST | `/server/{admin_path}/compliance/standards` | Server administrator session; CSRF required | Save a standard toggle and redirect to the dashboard |
| POST | `/server/{admin_path}/compliance/breaches` | Server administrator session; CSRF required | Report a breach and redirect to its detail page |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator session; CSRF required | Update status and containment notes |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server administrator session; CSRF required | Start the breach investigation |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/contain` | Server administrator session; CSRF required | Mark the breach contained |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/notify` | Server administrator session; CSRF required | Send breach notifications |
| POST | `/server/{admin_path}/compliance/breaches/{breach_id}/resolve` | Server administrator session; CSRF required | Resolve the breach |
| POST | `/server/{admin_path}/domains/{param}/delete` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/email` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/email/templates` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/email/templates/{name}/test` | Server administrator session; CSRF required | Send the selected template to one address with sample data |
| POST | `/server/{admin_path}/groups` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/logs` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/moderation/users/{param}` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/network/blocklists` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/network/geoip` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/network/i2p` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/network/tor` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/network/tor/vanity/cancel` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/nodes/add` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/nodes/remove` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/nodes/settings` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/pages/help` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/pages/{page}` | Server administrator session; CSRF required | Save the About, Privacy, Contact, or Terms editor and redirect to that page |
| POST | `/server/{admin_path}/pages/{page}/delete` | Server administrator session; CSRF required | Typed confirmation resets the selected public page to its built-in content |
| POST | `/server/{admin_path}/network/blocklists/sources` | Server administrator session; CSRF required | Add a validated blocklist source and redirect to network settings |
| POST | `/server/{admin_path}/network/blocklists/sources/{id}` | Server administrator session; CSRF required | Update a source URL, format, or enabled state |
| POST | `/server/{admin_path}/network/blocklists/sources/{id}/remove` | Server administrator session; CSRF required | Typed confirmation removes the selected blocklist source |
| POST | `/server/{admin_path}/peer-controls` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/peers` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/auth` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/settings` | Server administrator session; CSRF required | Save account lockout, IP blocking, trusted IP, and blocklist settings; redirect back with a status message |
| POST | `/server/{admin_path}/security/firewall` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/policy` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/policy/reset` | Server administrator session; CSRF required | Restore the built-in disclosure policy and return to the policy editor |
| POST | `/server/{admin_path}/security/ratelimit` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/reports/{param}` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/thanks` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/security/tokens` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/setup` | One-time setup token | Verify the entered token and render the first step; token is the credential and no CSRF field is used |
| POST | `/server/{admin_path}/setup/account` | Setup token; CSRF required | Create the primary administrator and render the token step |
| POST | `/server/{admin_path}/setup/token` | Setup token; CSRF required | Create and disclose a one-time API token with an acknowledgement checkbox |
| POST | `/server/{admin_path}/setup/config` | Setup token; CSRF required | Save server configuration; token acknowledgement is required in the form |
| POST | `/server/{admin_path}/setup/security` | Setup token; CSRF required | Save backup password and two-factor choice |
| POST | `/server/{admin_path}/setup/totp/setup` | Setup token; CSRF required | Start setup-scoped authenticator enrollment |
| POST | `/server/{admin_path}/setup/totp/verify` | Setup token; CSRF required | Verify the authenticator and render one-time recovery keys |
| POST | `/server/{admin_path}/setup/totp/recovery-keys/ack` | Setup token; CSRF required | Acknowledge saved recovery keys and activate two-factor authentication |
| POST | `/server/{admin_path}/setup/services` | Setup token; CSRF required | Save optional service configuration |
| POST | `/server/{admin_path}/setup/complete` | Setup token; CSRF required | Complete setup and render the completion page at the same URL |
| POST | `/server/{admin_path}/settings` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/settings/cache` | Server administrator session; CSRF required | Save cache backend, connection, TLS, pool, prefix, TTL, and cluster settings; credential values are hidden and changes require restart |
| POST | `/server/{admin_path}/ssl` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/updates` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/web` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/web/robots` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/web/security` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/orgs/{param}/domains/{param}/delete` | Organization member; role checked by the action | Typed, CSRF-protected domain deletion form; see AI.md PART 36 |
| POST | `/users/domains/{param}/delete` | Regular-user session; CSRF required | Typed, CSRF-protected domain deletion form; see AI.md PART 36 |
| POST | `/server/{admin_path}/web/well-known` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/{param}/preferences` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/{param}/profile` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/{param}/profile/security/passkey/{param}/rename` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/{param}/profile/security/passkey/{param}/revoke` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/{param}/profile/security/totp/enable` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/domains/add` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/profile` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/security/2fa` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/security/2fa/enable` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/security/passkeys/{param}/rename` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/security/passkeys/{param}/revoke` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/sessions` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/settings/appearance` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/settings/email/account` | Regular-user session; CSRF required | Requests account email change after current-password confirmation and sends a one-time verification link |
| POST | `/users/settings/email/notification` | Regular-user session; CSRF required | Sets a notification email and sends a one-time verification link |
| POST | `/users/settings/email/notification/remove` | Regular-user session; CSRF required | Removes the notification email |
| POST | `/users/settings/email/use-account` | Regular-user session; CSRF required | Uses the verified account email for notifications |
| POST | `/users/settings/privacy` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/users/subscriptions` | Regular-user session; CSRF required for mutations | Server-rendered page form action; see the corresponding AI.md PART for fields and behavior |

### Roles & permissions

| Role | Scope | Description |
|------|-------|-------------|
| **Server admin** | Global | Full control — manage groups, users, orgs, peering, server config, TLS certs |
| **Org owner** | Org | Full control of their org's groups, members, and moderators; cannot change server config |
| **Org admin** | Org | Manage org's groups and members; cannot add/remove org owners |
| **Group moderator** | Group | Approve/reject held articles for assigned groups; accessible via email one-click or web queue |
| **Subscriber** | Group | Read via NNTP or email; post to subscribed or open-posting groups; manage own delivery prefs |
| **Peer server** | Global | Machine identity for NNTP feed exchange; limited to feed-in / feed-out operations |
| **Unauthenticated** | Public groups | Read-only NNTP access to public groups (if operator enables it) |

### Data model & sensitivity

**Article** *(metadata in SQLite; body bytes on filesystem)*
- `message_id` — globally unique; `<local-part@domain>` RFC 5322 format; immutable; used as shard key for body file path
- `newsgroups[]` — one or more groups this article belongs to
- `from`, `subject`, `date`, `references[]`, `in_reply_to`
- `body_path` — path to raw MIME body file on filesystem (hash-sharded, e.g. `store/ab/cd/abcd…`)
- `headers` — full original header block preserved verbatim in DB
- `origin` — `nntp` | `email` | `peer`
- `state` — `active` | `pending_moderation` | `rejected` | `cancelled`
- `expires_at` — optional expiry date from `Expires:` header or group default

**Newsgroup**
- `name` — dotted hierarchy name (`comp.lang.go`)
- `description`, `created_at`
- `org_id` — optional FK to owning Organization; null = server-global group
- `moderated` — bool; if true, unapproved posts held for moderator
- `membership_moderated` — bool; default false; public-group subscription requests require moderator approval when enabled
- `posting_policy` — `open` | `subscribers_only` | `moderated`
- `reply_to` — override `Reply-To` header on outbound email (list address or original)
- `peering_enabled` — bool
- `retention_days` — article retention window; 0 = indefinite
- `max_message_bytes` — per-group size limit; 0 = use global default
- `allowed_mime_types[]` — empty = allow all; non-empty = allowlist
- `welcome_template`, `goodbye_template`, `autoresponse_template` — per-group email text; null = disabled
- `announcement_only` — bool; non-moderator posts auto-rejected
- `header_prefix`, `footer_text` — prepended/appended to outbound email body

**Subscriber** *(maps to `users` table — see PART 34)*
- `email`, `display_name`
- `username` — login identity for web interface
- `groups[]` — per-group: delivery mode (`realtime` | `digest` | `nomail` | `announcement`), posting allowed, held (awaiting approval)
- `password_hash` — hashed; used for web interface login (see PART 11)
- `api_token_hash` — for `usenexus-cli` and API auth; hashed at rest (see PART 11)
- `created_at`, `last_active_at`
- `suspended` — bool; suspended users cannot post or log in

**Organization** *(PART 35)*
- `name` — URL-safe slug; unique server-wide
- `display_name`, `description`
- `custom_domain` — optional; null = use server domain (PART 36)
- `created_at`, `created_by`
- Members: join table `org_members(org_id, user_id, role)` — role: `owner` | `admin` | `moderator`

**Moderator assignment**
- `subscriber_id`, `group_name`, `granted_by`, `granted_at`

**PeerServer**
- `hostname`, `port`, `tls` — bool
- `direction` — `in` | `out` | `both`
- `auth_user`, `auth_pass_hash`
- `groups[]` — group filter for this peer; empty = all groups

**Sensitivity:**
- Subscriber email addresses are PII; never logged in plaintext, never exposed via NNTP `LIST` or article headers beyond what the original message contained
- All password and credential hash fields: never stored or logged as plaintext; see PART 11
- Peer credentials: stored encrypted at rest; see PART 11

### Trust boundaries & external services

| Integration | Trust level | Failure mode |
|-------------|-------------|--------------|
| Inbound SMTP (email → article) | Untrusted — all inbound email is adversarial input | Reject message; bounce with 5xx; never crash server |
| Inbound NNTP POST | Untrusted unless authenticated | Reject with 480/502; article not stored |
| Outbound SMTP (article → subscriber email) | Trusted delivery channel; remote MTA is untrusted relay | Retry queue with exponential backoff; dead-letter after N attempts |
| Outbound NNTP feed to peer | Trusted by mutual pre-configuration; peer MTA is untrusted | Feed stalls; backlog retained; retry on reconnect |
| Inbound NNTP feed from peer | Trusted to the extent of its credential; content still untrusted | Malformed articles rejected; peer not allowed to inject admin commands |
| ACME / Let's Encrypt (TLS cert renewal) | Trusted CA infrastructure | Fall back to existing cert until renewal succeeds; alert admin |
| Local filesystem (article store, DB) | Trusted | Startup failure with clear error if paths missing or permissions wrong |

### Threat model & abuse cases

**Primary assets:**
- Article store integrity — canonical, tamper-evident message history
- Subscriber PII — email addresses, delivery preferences
- Server availability — NNTP and SMTP listening surfaces
- Peer trust — credentials and feed relationships

**Trusted vs. untrusted inputs:**

| Input | Trust |
|-------|-------|
| Local admin API / web interface (authenticated admin) | Trusted |
| NNTP POST from authenticated subscriber | Semi-trusted (content untrusted; identity verified) |
| NNTP POST from unauthenticated client | Untrusted |
| Inbound SMTP from any sender | Untrusted |
| Inbound NNTP feed from credentialed peer | Semi-trusted (content untrusted; feed auth verified) |
| Web subscription management (authenticated subscriber) | Semi-trusted |
| Email management commands (SUBSCRIBE / UNSUBSCRIBE in email body) | Untrusted — must verify against known subscriber addresses |

**Abuse cases and required defenses:**

| Threat | Defense |
|--------|---------|
| Article spam via NNTP POST | Require authentication for posting; rate-limit per-credential; moderation queue for flagged content |
| Article spam via inbound email | SPF/DKIM/DMARC validation on inbound; reject unsigned or failing messages; moderation queue |
| Email address harvesting via NNTP `OVER`/`HDR` | Suppress or munge `From:` headers in NNTP responses for non-public groups; operator config option |
| Subscriber list enumeration | List membership endpoints require authentication; no unauthenticated roster dump |
| Mail loop (list → subscriber → list) | Loop detection via `X-Loop` header; `Precedence: list` header; reject messages with own `Message-ID` in `References` |
| Peer feed injection of forged cancels | Cancel messages from peers require matching `Message-ID` and sender; verify against article store before applying |
| Credential stuffing (web login) | Hashed passwords (see PART 11); per-IP login rate limiting; account lockout after N failures |
| SSRF via peer hostname | Peer hostnames resolved at config time with allowlist; no user-supplied URL fetch at runtime |
| Path traversal via `message_id` in filesystem store | Sanitize `message_id` before any filesystem path construction; use hash-based shard directory layout |
| Malicious MIME attachments | Store verbatim; no server-side execution or rendering; size limits enforced |
| Article expiry / cancel weaponisation | Cancel and supersede operations restricted to original sender or group moderator |

### Security decisions & exceptions

- **Unauthenticated read access** is a deliberate feature for public groups (Usenet tradition); operators must explicitly enable it. When enabled, `From:` header visibility is configurable.
- **Inbound SMTP on port 25** requires the binary to bind a privileged port; the recommended deployment is behind a MTA proxy (Postfix/Exim relay) that forwards to a high port. Running as root is explicitly a non-goal; document the proxy setup path.
- **Plaintext NNTP (port 119)** is supported for legacy clients and LAN deployments; operators are warned in the startup banner and docs that NNTPS is strongly preferred.
- **Email-command subscription management** (e.g. `SUBSCRIBE` in email body) is intentionally supported for compatibility with classic list workflows; verification is done against the `From:` address in the subscriber database, with a confirmation token sent back — no action taken on the first email alone.
- **Built-in Bayesian spam engine** is trained implicitly by moderator actions (approve = ham, reject = spam); operators who want a heavier-weight classifier can replace or supplement it via the milter hook without changing this binary.

### NNTP operating modes

usenexus can operate as a reader, a feeder, or both (configurable):

| Mode | Accepts | Use case |
|------|---------|----------|
| `both` (default) | NNTP reader clients + peer feeds | General-purpose server |
| `reader` | NNTP reader clients only | Public-facing leaf node; no peer feeds |
| `feeder` | Peer feeds only | Backbone/relay node; no direct reader clients |

Connections for the wrong mode are refused at the protocol layer.

### Organizations (PART 35)

An **organization** is an administrative boundary that owns a set of newsgroups and has a shared moderator team. Designed for:
- A company hosting internal mailing lists under a named org (`acme-internal`)
- An open-source project managing its discussion lists (`myproject`)
- A community or club grouping related groups

**What an org provides:**
- Named namespace: all groups under an org are logically grouped in the admin UI and `usenexus-cli`
- Delegated administration: org owners/admins can manage their groups without touching server-global config
- Shared moderator team: moderators assigned to an org automatically have access to all org-owned groups (in addition to per-group moderator assignments)
- Custom domain (PART 36): org can optionally serve its web interface and email under a dedicated domain
- API token scoping: a `usenexus-cli` token can be scoped to a specific org for automation

**Org creation flow:**
1. Server admin creates an org (name, display name, optional description)
2. Server admin assigns one or more users as org owners
3. Org owners can manage their own groups, members, and moderator assignments from that point on
4. Server admin retains override access to all orgs

**Group ownership:**
- Groups with `org_id` set are "org groups" — managed by org owners/admins
- Groups with `org_id = null` are "server groups" — managed only by server admin
- A group cannot belong to more than one org

### Multi-user & registration (PART 34)

**Multi-user is enabled for usenexus.** Subscribers are full user accounts with:
- Login via web interface and `usenexus-cli`
- Delivery preference management per group
- API token for CLI/API auth (scoped to the user's own groups or org membership)
- Optional display name and timezone for web interface

**Registration mode** (configurable as `open` or `private`; see AI.md PART 34):

| Mode | Behavior |
|------|----------|
| `open` (default) | Anyone can self-register; email verification required before account is active |
| `private` | No public self-registration; server admins can invite or directly create accounts |

Self-hosted deployments default to `open`.

### Migration tool (`usenexus-cli import`)

The `usenexus-cli import` commands send authenticated requests to the server's administrator import API. Import source paths and database DSNs refer to files and databases accessible to the server process. All commands are idempotent — re-running skips already-imported `Message-ID`s and member addresses.

**All import commands share:** dry-run mode (report what would change, touch nothing), a final import summary, skip-errors mode (report bad records and continue), and resume safety (Message-ID and member address deduplication means re-runs are safe). The API returns a final result; it does not stream progress.

Mailman 3 lists that normalize to the same target group name are rejected before import, including same-named lists hosted on different domains.

#### `usenexus-cli import inn`

Imports an INN spool:
1. Read INN `active` file → create newsgroups with high/low water marks
2. Read INN `newsgroups` file → set group descriptions
3. Walk tradSpool directory → parse each article, store body and metadata
4. Deduplicate by `Message-ID` — already-present articles skipped
5. Optionally import peer definitions from INN peer config files

Accepts: spool directory, active file, newsgroups file, optional peer config file, optional wildmat group filter.

#### `usenexus-cli import mailman2`

Imports a Mailman 2.x installation:
1. Parse each list's `config.pck` → create a newsgroup with supported settings (moderation, reply-to, subject prefix, footer, size limit, MIME policy, welcome/goodbye/autoresponse text); Mailman 2 has no portable announcement-only setting
2. Import member database → create subscriber records with delivery mode preserved
3. Import mbox archive → inject articles with email→article conversion and Message-ID dedup

Accepts: Mailman lists directory, optional single-list filter, option to skip archive import.

#### `usenexus-cli import mailman3`

Imports a Mailman 3.x installation:
1. Connect to Mailman 3 database (SQLite or PostgreSQL) → read list config and member records
2. Create newsgroups and subscribers as with mailman2
3. Import mbox archive export (user exports from HyperKitty separately)

Accepts: database DSN, optional mbox file, optional single-list filter.

List, domain, and site Mailman template URI overrides are imported when the
server-side staging directory contains `mailman3-template-map.json`. Mailman
resolves these scopes in list, domain, then site order. Its `templates` array
maps each `{scope, context, name, uri_sha256}` tuple to a UTF-8 body file
relative to the import root. Use `scope` `list` with the Mailman list ID,
`domain` with the mail host, or `site` with an empty context. `uri_sha256` is
the lowercase SHA-256 hex digest of the exact URI's UTF-8 bytes; the raw URI is
not copied into the sidecar. For example,
`{"templates":[{"scope":"list","context":"announce.example.test","name":"list:user:notice:welcome","uri_sha256":"<64 lowercase hex characters>","file":"templates/announce-welcome.txt"}]}`.
The importer never fetches template URLs. Body files are confined to the import
root and limited to 256 KiB each; unmapped custom templates fail the import
unless `--skip-errors` is selected. Mailman built-in welcome and goodbye
templates use the target's defaults when no custom URI is inherited.

#### `usenexus-cli import mbox`

Generic RFC 4155 mbox import into a named group. Accepts: mbox file path, target group name, option to create the group if it does not exist.

### usenexus-cli capabilities

`usenexus-cli` is the companion binary (PART 33). Follows all PART 8 and PART 33 rules: binary naming, NO_COLOR, token auth, user/org context (`--user`), flag-to-config save, and token revocation handling. TUI mode auto-detected when run with no subcommand in an interactive terminal.

**Group management:** list groups, show group detail, create/delete groups, update group config; all filterable by org

**Subscriber management:** list, add, remove, and invite subscribers per group; bulk import from CSV; set delivery mode per subscriber

**Moderation:** view held-message queue, approve or reject articles with optional reason, hold or unhold a sender

**Peer management:** list, add, remove, and show status of NNTP peer connections; test peer connection (one-click NNTP handshake to verify a peer is reachable and authenticates correctly)

**Article inspection:** show article by Message-ID, cancel an article, search articles by group/sender/subject/date

**Import / migration:** import from INN spool, Mailman 2.x, Mailman 3.x, or generic mbox — all with dry-run and progress options; see Migration tool section above

**Organization management (PART 35):** list, create, and delete orgs; manage org member roles (owner / admin / moderator)

**User management (PART 34):** list users, invite by email, suspend/unsuspend accounts, list and revoke API tokens

**Webhooks:** list configured webhook endpoints, add/remove/enable/disable webhooks, view recent delivery log

**Audit log:** query the audit log by actor, resource type, date range; export to JSON or CSV

**Server / admin:** show server status and version, trigger config reload, log in / log out (stores token per PART 33)

### Email templates

usenexus uses the PART 18 standard template system. Required standard templates (see PART 18): `welcome`, `password_reset`, `password_reset_admin`, `email_verify`, `login_alert`, `security_alert`, `mfa_reminder`, `2fa_enabled`, `2fa_disabled`, `password_changed`, `backup_complete`, `backup_failed`, `ssl_expiring`, `ssl_renewed`, `scheduler_error`, `maintenance_recovered`, `breach_notification`, `test`.

usenexus-specific additional templates (beyond the PART 18 standard set):

| Template | Trigger |
|----------|---------|
| `list_welcome` | Subscriber confirmed join to a group; uses per-group welcome text if configured, else server default |
| `list_goodbye` | Subscriber leaves a group (unsubscribe or admin removal); uses per-group goodbye text if configured |
| `moderation_hold` | Article held for moderation; sent to all group moderators with summary and approve/reject links |
| `moderation_rejection` | Held article rejected by moderator; sent to original poster with rejection reason |
| `subscription_request` | Membership request submitted to a moderated-membership group; sent to moderators for approval |
| `subscription_request_confirm` | Confirmation to the requester that their membership request was received and is pending review |
| `membership_reminder` | Periodic reminder to subscriber listing their active group subscriptions with unsubscribe instructions |
| `admin_queue_alert` | Moderation queue depth or bounce rate exceeds admin-configured threshold |
| `admin_peer_alert` | Peer server offline or TLS cert expiring; sent to server admin |
| `admin_disk_alert` | Disk space below configured threshold; sent to server admin |

All templates: plain-text + HTML variants; per-group override for list_welcome and list_goodbye; all others are server-level defaults. When no outbound email path is configured (PART 18 SMTP rules), all templates are disabled and not rendered.
