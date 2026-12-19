## Project description

usenexus is a free and open-source, self-hosted product intended to replace a complete Usenet server
and discussion mailing-list deployment with one integrated service. It implements Netnews article
exchange and NNTP (RFC 3977), with TLS governed by RFC 4642 and its updates. Hosted newsgroups can
also operate as discussion mailing lists. INN and Mailman are capability references, not required
dependencies or separate services.

When a message arrives — whether posted by an NNTP client or sent via email — it becomes one canonical
article after acceptance and is available through both protocols subject to group visibility and
retention. There is no separate "list archive" and "newsgroup": they are the same articles viewed two
ways. Accepted posts fan out as email to eligible subscribers; inbound emails become newsgroup
articles. NNTP clients see standards-based groups with article history retained under group policy
and consistent threading; email subscribers get mailing-list delivery.
List-specific email headers, footers, and subject tags apply only to delivery copies; they never
rewrite the canonical stored article. Articles carrying `Archive: no` are excluded from publicly
accessible long-term or permanent web archives, while normal NNTP serving and retention follow the
group's policy.

The product covers the discussion-list use cases of Mailman and the news serving and peering use
cases of INN and Diablo. Its built-in SMTP service accepts mail for lists directly and sends list
mail either directly via MX or
through an optional relay, with or without relay authentication. This replaces the Postfix/Sendmail
SMTP-to-list bridge topology; it does not claim to replace every general-purpose MTA integration.
The integrated product must be straightforward to install and operate without requiring a separate
mail transport agent, news server, or list manager; optional relays and peers are operator-selected.

Subscribers manage membership and delivery preferences (real-time, digest, or no mail) through a
built-in web interface or verified email commands. The built-in SMTP server accepts list mail directly
and injects it into the canonical article store; no separate Mailman service or SMTP-to-list bridge is
required.
Moderation, cross-posting, and threading via `References` / `In-Reply-To` work uniformly regardless
of how a message entered the system.

usenexus also supports standard Usenet peering, so hosted groups can propagate to and from the wider
network via server-to-server feeds — groups are not siloed unless the operator chooses isolation.

Target users are self-hosters, community operators, and organizations that want a complete Usenet
server and mailing-list product in one service, without running separate news, list, or mail-ingestion
systems that drift out of sync.

## Project variables

project_name:     usenexus
project_org:      webappsgo
repository_url:   https://github.com/webappsgo/usenexus
**Frozen internal identifiers:** set once at first-time setup and never edit during ordinary product operation.
internal_name:    usenexus
internal_org:     webappsgo
app_name:         usenexus
maintainer_name:  webappsgo
maintainer_email: git-admin@casjaysdev.pro

The source repository is https://github.com/webappsgo/usenexus. There is
currently no official product website.

## Business logic

### Homepage

- Title: Public groups
- Description: A complete Usenet server and mailing-list system.
- Section `groups` (Public groups): “Browse public groups at /groups.” Render the `Public group directory` component with each public group's name, description, and link to `/groups/{name}`. Never include private groups.

### UI components

| Name | Block and elements | Variants | States |
|------|-------------------|----------|--------|
| Public group directory | Group list; each entry shows the group name, description, and group-page link | Public catalog; organization-filtered catalog | Populated, empty, and unavailable; never includes private groups |

### JavaScript features

No project-defined JavaScript. Core reading, posting, subscription, moderation, administration, and
peer-management flows remain usable with server-rendered pages and standard forms.

### Product scope & non-goals

**In scope:**
- Full NNTP server and client-to-server reader service conforming to RFC 3977, including every command, response, state transition, access rule, article transfer rule, and capability defined there: `CAPABILITIES`, `MODE READER`, `DATE`, `HELP`, `QUIT`, `ARTICLE`, `HEAD`, `BODY`, `STAT`, `GROUP`, `LISTGROUP`, `LAST`, `NEXT`, `POST`, `IHAVE`, `OVER`, `HDR`, `LIST`, `NEWNEWS`, and `NEWGROUPS`; implement conditional behavior according to session state and access policy, and advertise only capabilities actually supported
- NNTP encrypted transport conforms to RFC 4642 as updated by RFC 8143: implicit TLS on port 563 is preferred; STARTTLS is supported on port 119; TLS version, cipher, certificate validation, hostname verification, SNI, compression, and STARTTLS command-buffer handling follow the current RFC security requirements
- NNTP authentication conforms to RFC 4643, including `AUTHINFO USER/PASS` and `AUTHINFO SASL`, response semantics, and authorization state; support PLAIN only over TLS and SCRAM-SHA-256, and never accept cleartext password authentication before TLS
- NNTP streaming feeds conform to RFC 4644, including `MODE STREAM`, `CHECK`, `TAKETHIS`, `IHAVE` interoperability, pipelining, per-article transfer results, and capability advertisement
- NNTP LIST extensions conform to RFC 3977 and RFC 6048, including all specified variants: `ACTIVE`, `ACTIVE.TIMES`, `COUNTS`, `DISTRIBUTIONS`, `DISTRIB.PATS`, `MODERATORS`, `MOTD`, `NEWSGROUPS`, `OVERVIEW.FMT`, and `SUBSCRIPTIONS`; accept wildmat only for variants whose RFC syntax defines it, and advertise supported variants accurately
- Legacy NNTP extensions documented in RFC 2980 are compatibility features, not substitutes for the current standards: support `XOVER`, `XHDR`, and `XPAT` aliases where applicable, preserve their specified legacy behavior, and advertise/implement the RFC 3977 equivalents as the primary interface
- Netnews article syntax and semantics conform to RFC 5536: validate mandatory and singleton fields, Message-ID syntax and uniqueness, `Newsgroups`, `Path`, threading fields, control fields, injection fields, MIME, and cross-posting; accept valid articles without rewriting unrelated fields and generate required server-injected fields correctly
- Netnews architecture and article handling conform to RFC 5537: implement poster, injecting-agent, serving-agent, relaying-agent, and reader roles; preserve the distinction between proto-articles and injected articles; apply moderation, control-message, cancel, supersede, and feed-propagation rules at the appropriate role boundaries
- NNTP TLS also follows current BCP 195 guidance: RFC 9325 and its updates, including RFC 10015; prefer TLS 1.3, and when TLS 1.2 is enabled, reject deprecated protocol versions, key exchanges, and cipher suites
- NNTP-to-email fanout: every accepted newsgroup article is delivered to email subscribers according to the group’s policy
- Email-to-NNTP injection: inbound list email is stored as a newsgroup article
- Single canonical article identity and history shared by NNTP, email delivery, and the web archive; honor the `Archive: no` intent in publicly accessible long-term archives
- Live Message-ID deduplication: server maintains a running history of every ingested `Message-ID`; inbound NNTP POST, inbound email inject, and all peer feed paths reject already-seen IDs before storing; prevents feed loops, duplicate delivery to subscribers, and duplicate articles in the archive; history is persistent across restarts
- Mailing-list subscriber management: join, leave, digest vs. real-time, held messages
- Discussion mailing lists: subscriber membership and delivery preferences, real-time or digest delivery, moderated or unmoderated posting, and list-specific archives
- Mailman-style web interface: subscriber self-service (public routes) + full admin panel (at `/server/{admin_path}/`)
- Project-specific admin section `/server/{admin_path}/groups`: create, rename, configure, and delete groups
- Project-specific admin section `/server/{admin_path}/peers`: manage NNTP peer relationships, feed scope, and connection status
- Project-specific admin section `/server/{admin_path}/peer-controls`: review held peer control messages and explicitly approve, reject, or ignore them
- Project-specific admin section `/server/{admin_path}/nodes`: inspect cluster nodes and manage node identity and join tokens
- Project-specific admin section `/server/{admin_path}/announcements`: manage scheduled site-wide notices, their visibility window, type, and dismissal behavior
- Email-command interface for subscription management (`SUBSCRIBE`, `UNSUBSCRIBE`, `DIGEST`, `HELP`) with confirmation token flow
- Moderation: post approval queue (web + email-based approve/reject), moderator promotion/demotion, rejection with reason; trusted origins may bypass non-member or spam holds only where group policy permits, but never bypass the approval requirement for an RFC-moderated group; other non-members follow the per-group posting policy (default `hold`), with explicit sender overrides; emergency moderation flag forces all posts to queue
- Cross-posting: article appears in all target groups, duplicate delivery suppressed per-subscriber
- Threading: `References` and `In-Reply-To` headers honoured and propagated from both inbound paths
- NNTP operating mode: configurable at server level — `reader` (serve NNTP clients only, no peer feeds), `feeder` (peer feed exchange only, no direct client reading), `both` (default, all connections)
- Usenet peering: complete standards-based relaying via RFC 3977 `IHAVE` and RFC 4644 streaming (`CHECK`/`TAKETHIS`); configurable inbound and outbound peer relationships, article selection, `Path` loop prevention, distribution and wildmat filtering, duplicate suppression, rejection handling, and retry; no hierarchy or peering feature limit (capacity is an operational sizing concern, not a protocol-scope limit)
- Control messages: recognize, parse, validate, store, and propagate RFC 5536/5537 control articles according to Netnews semantics; support `cancel` and `supersedes` processing subject to RFC 8315 Cancel-Lock/Cancel-Key validation and local authorization; `newgroup`, `rmgroup`, and `checkgroups` never change server configuration automatically and require explicit administrator approval before local application
- Batched feed injection: `usenexus inject` accepts historical `rnews` batches using the framing documented by RFC 1036 and RFC 1849, as a compatibility feature for UUCP and other batched-feed operators; generic email archives use RFC 4155 mbox import; both paths apply Message-ID deduplication and bounded-input rules
- Group lifecycle: create/delete/rename via `/server/{admin_path}/groups`, CLI, and API; high/low water marks tracked for NNTP `LIST ACTIVE` compliance
- Per-group configuration: public/private, moderated/unmoderated, announcement-only, peering on/off, reply-to mode, message header/footer, retention days, posting policy, default delivery mode for new subscribers
- Article expiry: per-group retention rules; scheduled expiry job purges expired articles from DB and FS
- Cancel / Supersedes: process RFC 5537 control articles and `Supersedes` fields received through NNTP or peers; authorize the request according to Netnews rules and local policy, and preserve propagation semantics
- Cancel-Lock / Cancel-Key (RFC 8315): generate and validate fields according to the RFC, including supported hash schemes, key handling, multiple locks, and verification against the target article; do not treat a matching lock as article-integrity protection or as a replacement for authorization
- `Path:` header management: server's path component added to all locally-posted articles; inbound articles checked for the server's path component before peer-forwarding to prevent feed loops
- Injection trace fields: generate `Injection-Info` and `Injection-Date` separately according to RFC 5536/5537; apply posting-host privacy policy to `Injection-Info`; keep `Cancel-Lock` and `Cancel-Key` as separate RFC 8315 fields
- Crosspost limit: configurable max number of groups in `Newsgroups:` header; articles exceeding the limit rejected at ingest with a descriptive error
- Article age cutoff: configurable max age for accepting articles from peer feeds; articles older than the cutoff rejected silently; prevents stale-article floods from misbehaving peers
- Pre-ingest filtering: operators can apply spam and malware screening policies before peer-fed or locally submitted articles are accepted
- Tag-based topic filtering: admin defines tags per group; subscribers opt in to specific tags via preferences UI — delivery filtered to matching articles only; replaces Mailman topics with a simpler checkbox model
- Subscriber delivery modes: `realtime`, MIME or plain-text `digest`, `nomail` (stay subscribed, receive nothing — reads via NNTP), and `announcement` (receive only moderator/admin posts); per-group configurable default for new subscribers (default: `realtime`). Members can pause delivery without leaving, choose whether to receive their own posts, set digest frequency, and select which verified account addresses receive each group's mail
- Announcement-only list type: per-group flag; non-admin posts auto-rejected with configurable response
- Per-list message header/footer: plain text appended/prepended to every outbound email per group; configurable in admin UI
- Reply-to munging: per-group, three modes — `none` (do not alter Reply-To), `list` (replace or add Reply-To with list posting address), `first_strip` (strip any existing Reply-To, then set list posting address); default `list`
- DMARC list-delivery mitigation: when per-list transformations would break authentication alignment, apply the configured mitigation to the email delivery copy only; preserve the original author and canonical Netnews article
- Ban list: block specific addresses at group or server level; reject the SMTP transaction with an error and discard the unaccepted message; never send a separate bounce or notification to the claimed sender
- Double opt-in: confirmation token emailed on subscribe; address not activated until confirmed
- Mass subscribe/unsubscribe: admin bulk operation via CSV upload or paste in admin UI
- Invitation flow: admin invites an address; invitee receives confirmation link; no action until accepted
- Built-in SMTP service: accepts inbound list mail on standard ports 25 (MX), 465 (implicit-TLS submission), and 587 (submission with STARTTLS); no external bridge is required. This is a list-ingestion and list-delivery service, never a general mail relay. SMTP AUTH on 465/587 validates the user's usenexus account; posting rights come from that account and its verified addresses/group permissions, not the `From` header alone. A configured IPv4/IPv6 address or CIDR may bypass SMTP AUTH for list-addressed ingress only, including an upstream Postfix/Sendmail server forwarding to an internal VM or separate VPS. Public-MX mode accepts messages only for configured list addresses; trusted-upstream-only mode additionally rejects unlisted sources. Authenticated users and trusted sources are always restricted to list recipients; user-to-user and arbitrary external-recipient delivery is rejected. The sole non-list exception is server-admin-originated notices to one or more managed users. No remote trusted IPs are configured by default. SMTP rejection returns an appropriate 4xx/5xx during the transaction and discards the unaccepted message; Usenexus never generates a bounce, NDR, or follow-up rejection email. Failures after list acceptance update internal delivery status and retry/suppress according to policy without notifying the original poster. Ports 465 and 587 require TLS; trusted-IP AUTH bypass never disables TLS. Trusted ingress matches the actual socket peer, not forwarding headers, and is separate from the general server `security.allowlist`. SPF/DKIM/DMARC, spam/malware checks, and moderation still apply. Inbound SMTP can also be exposed through configured Tor and I2P services; these are list-ingress endpoints, not relays. Outbound list delivery remains a separate path: direct MX or a configured relay, with relay authentication optional. No open relay or user-to-user SMTP delivery is permitted
- Outbound SMTP delivery: operators choose direct delivery to recipient-domain mail exchangers or a relay. Relay authentication is optional, supporting both unauthenticated and authenticated relays. Egress is limited to list fanout and server-admin-originated notices to managed users; authenticated SMTP users cannot send user-to-user or arbitrary-recipient mail
- SMTP failure handling: before durable acceptance, return an appropriate SMTP 4xx or 5xx during the transaction and discard its unaccepted data. Never generate DSNs, NDRs, bounce messages, or follow-up rejection email. After list acceptance, retry transient egress failures and record permanent failures internally; apply explicit delivery suppression policy where configured, expose status to administrators, and never notify the original poster about downstream failures. Moderation rejection is internal and sends no rejection email. Safely correlate inbound delivery-status notifications using recipient-bound VERP tokens and parse RFC 3462/3464 and RFC 6533 reports only to update per-address/list delivery health and suppression; never generate a reply to a DSN
- Tor/I2P SMTP ingress: optional, explicitly configured list-ingestion endpoints alongside the required overlay HTTP service. Follow AI.md PART 32's dedicated-backend model: Tor maps each configured virtual SMTP port to a dedicated random-unused loopback backend, never to the clearnet SMTP port; I2P uses persistent destinations and SAM `STREAM FORWARD`, with a separate destination/backend per SMTP transport profile because a forward targets one local host/port. Each endpoint accepts configured list recipients only. Submission ports retain TLS and SMTP AUTH; port 25 remains list-only. Overlay connections do not receive clearnet trusted-IP AUTH bypass, GeoIP, or source-IP allowlist treatment because the local proxy peer is not the original client. Apply overlay-specific connection and message limits; never grant relay or user-to-user delivery
- DKIM key management: operators can upload an existing private key or generate a key pair, assign a key to one domain/FQDN or explicitly share it across multiple domains, and choose a custom selector per domain. Signing can be activated or deactivated per domain; selector rotation supports an overlap period, and the UI shows the exact DNS records required for each domain/selector. Separate per-domain keys are the recommended default; shared-key use is an explicit operator choice
- SMTP sender authentication: verify SPF (RFC 7208), DKIM (RFC 6376 with current updates), and DMARC (RFC 9989) on inbound mail; apply DMARC policy and local spam policy separately, and provide aggregate reporting (RFC 9990) for configured managed domains. Failure reports (RFC 9991) are configurable and privacy-aware
- Domain deliverability setup: provide per-domain MX, SPF, DKIM, DMARC, and reverse-DNS guidance with observable verification state; never claim a record is published or aligned until DNS checks confirm it
- Spam rules and scoring: built-in scoring uses official open Apache SpamAssassin rule data; verify updates, retain the last valid version on failure, reject unsupported rule sets with clear status, and never execute downloaded plugin code
- Digest delivery: MIME `multipart/digest` (RFC 2046); per-group configurable window (daily default, weekly option, threshold-based trigger)
- Inbound email addressed via `list+groupname@domain` subaddressing (single MX record)
- Per-group Atom/RSS feed for public groups (read-only, no auth)
- Private groups suppressed from unauthenticated listing: private groups do not appear in NNTP `LIST ACTIVE` responses for unauthenticated connections, the public web group index, or the public Atom/RSS group list; they are only visible to authenticated subscribers and admins
- Member roster visibility: per-group configurable; default `private` — only moderators and admins can view the member list; `members` option allows subscribed members to see each other; unauthenticated users never see any roster
- Public read-only web archive for public groups (Pipermail-style, no auth), excluding articles marked `Archive: no` from publicly accessible long-term or permanent archives
- Private group archive: members-only web archive for private groups; requires login; non-members see the group info page but not article content
- Archive address obfuscation: in web archive HTML, email addresses in headers are obfuscated by replacing `@` with ` at ` (or a configurable pattern); per-group toggle; default on for all groups to reduce address harvesting by crawlers
- Per-group info page: public landing page for each group showing description, posting address, subscribe/unsubscribe form, link to archive, moderator contact, and recent activity count; serves as the canonical URL for the group
- Admin monitoring graphs at `/server/{admin_path}/metrics`: server health and service metrics plus SMTP/list mail rates and totals for received, sent, delivered, deferred, permanently failed, rejected, spam, and malware outcomes; selectable day, week, month, and year views; server-rendered accessible charts work without JavaScript
- Prometheus metrics endpoint: peers connected, articles/sec in/out, delivery queue depth, and permanent delivery failure rate
- Companion command-line interface (`usenexus-cli`): group and subscriber management, moderation, peer relationships, and article inspection
- Primary administrator recovery: the interactive `usenexus --maintenance setup` command initializes only missing first-run state; on an installed server it requires root and separately confirmed `credentials` or `mfa` recovery. Credential recovery preserves the primary administrator and other data while issuing a setup token for a web password/profile-token reset; MFA recovery removes only the primary administrator's second factors and sessions and is audited
- Built-in scheduler for: digest delivery, article expiry, email retry queue, peer feed retry, TLS cert renewal, GeoIP update, backup, and the daily SMTP activity summary at 01:00
- Full RFC-defined NNTP `LIST` variants: `ACTIVE [wildmat]`, `ACTIVE.TIMES [wildmat]`, `COUNTS [wildmat]`, `DISTRIBUTIONS`, `DISTRIB.PATS`, `MODERATORS [wildmat]`, `MOTD`, `NEWSGROUPS [wildmat]`, `OVERVIEW.FMT`, and `SUBSCRIPTIONS [wildmat]`; only variants marked with `[wildmat]` accept that argument, and return formats, status codes, other arguments, and capability declarations follow RFC 3977 and RFC 6048
- NNTP `DATE` command (RFC 3977 §7.1): returns current server time in UTC for client clock sync
- NNTP `AUTHINFO USER/PASS` (RFC 4643 legacy): supported in addition to SASL; TLS required before accepting plaintext credentials; maps to the same credential store as SASL
- Per-peer flood control: configurable inbound article rate limit per peer connection (articles/minute + bytes/minute); excess triggers a temporary hold and peer notification; protects against runaway feeders without dropping the connection
- SASL auth on NNTP listener: `PLAIN` (TLS-only) + `SCRAM-SHA-256`
- Built-in spam engine: score messages using official open Apache SpamAssassin rule data, SPF/DKIM/DMARC evaluation, configurable header/body rules, explicit moderator spam/ham training, and per-group thresholds — low = deliver, medium = hold, high = reject. Rule updates are signature- and checksum-verified; downloaded data is parsed as rules and never executed as plugin code. Provider-configurable DNSBL checks are disabled until an operator selects a provider and confirms its terms and resolver requirements
- Built-in AV: exact-hash detection against operator-configured ClamAV signature databases; signature updates are verified and freshness is visible; hash matches detect only files represented in the current database and do not guarantee detection of unknown or modified malware
- Milter hook interface for operators who want full rspamd/ClamAV daemon integration instead of or in addition to built-in engines
- RFC 2369 mailing list headers on all outbound email: `List-Id`, `List-Unsubscribe`, `List-Subscribe`, `List-Post`, `List-Archive`, `List-Help`, `List-Owner` — populated per-group; the HTTPS one-click `List-Unsubscribe` URL and `List-Unsubscribe-Post` (RFC 8058) are included only when a validated public HTTPS URL and an active DKIM key matching the configured From domain are available, and DKIM signs both headers
- Welcome email: configurable per-group plain-text message sent to new subscribers on confirmed join; template supports `{display_name}`, `{group_name}`, `{list_address}`, `{unsubscribe_url}`
- Goodbye email: configurable per-group plain-text message sent on unsubscribe; same template vars
- Per-list message size limit: configurable maximum bytes per message (headers + body), separate from global SMTP limit; oversized submissions receive an SMTP error and the unaccepted message is discarded without a follow-up email
- Per-list MIME type policy: configurable allowed/blocked MIME content types per group; e.g. block `application/*` on announcement lists, allow `text/plain` only; rejected submissions receive an SMTP error and no bounce is generated
- Moderator hold notification: when a message is held for moderation, an email is sent to group moderators with a summary (From, Subject, date, short excerpt) and direct approve/reject links — no login required for one-click moderation via random, expiring, single-use tokens whose SHA-256 hashes alone are stored
- Moderator-rejected posts remain recorded in the authenticated sender's submission history when available; no rejection or bounce email is sent to the claimed sender
- Subscription request comment: a public group can enable moderated membership (`membership_moderated`, default false); the subscriber can include an optional plain-text reason up to 500 characters. Email confirmation leaves the request pending until a group moderator or administrator approves or rejects it, and the reason is shown during review. Private groups remain invite-only and do not accept membership requests.
- Non-member posting policy: per-group, four options — `hold` (accept into the moderation queue), `reject` (return a protocol error before accepting the post), `discard` (explicitly accept and silently suppress the article), and `accept` (non-members may post without moderation); default is `hold`. A rejected SMTP transaction returns an appropriate 4xx or 5xx and discards its unaccepted data; it never causes a bounce, NDR, or follow-up email
- Per-sender non-member override lists: per-group address/glob lists that override the blanket non-member policy for specific senders — `hold_senders`, `accept_senders`, `reject_senders`, and `discard_senders`; matched in that order; supports exact addresses and shell-style glob patterns (e.g. `*@trusted-org.example`). Reject is a synchronous protocol error, never a bounce email; discard is an explicit silent suppression rule
- Per-group header/content filter rules: ordered list of regex rules per group, each matching any header field (Subject, From, X-Mailer, body excerpt, etc.) with a configured action — `hold`, `reject`, or `discard`; rules evaluated before the non-member policy; allows blocking spam patterns, off-topic subjects, or abusive senders without banning them server-wide. Rejecting SMTP input refuses it during the transaction and never creates a follow-up message
- Max To/Cc recipients: configurable global and per-group limit on the total number of addresses in `To:` + `Cc:` headers on inbound messages; articles exceeding the limit rejected with an explanation to prevent exploder-style relay abuse
- Periodic membership reminder: configurable scheduled email to all subscribers listing their active subscriptions with unsubscribe instructions; default interval monthly; can be disabled per group or server-wide
- Password reset flow: "Forgot password" link on login page; token emailed to registered address; token valid for 1 hour; entire flow disabled and link hidden when no outbound email path is configured — follows PART 18 SMTP rules
- Email address change: authenticated user can request a new email address; confirmation token sent to the new address; change does not take effect until confirmed; old address notified as a security alert
- Group moderator web interface: focused web queue view for group moderators — shows held articles with approve/reject controls, sender history, and spam score; no access to server admin or org management; accessible via the same web server under `/groups/{name}/queue/`; also reachable through single-use token links in moderator hold notification emails
- Webhooks: admin-configurable HTTP callbacks for server events; per-event subscription — new article posted, article held for moderation, article approved/rejected, subscriber joined/left, peer connection state change, TLS cert renewed/expiring; payload is a signed JSON envelope; delivery retried on failure with exponential backoff; webhook log viewable in admin UI; webhook target URLs validated at save-time and delivery-time — private, loopback, and link-local address ranges (RFC 1918, 127.0.0.0/8, 169.254.0.0/16) rejected by default to prevent SSRF; override configurable for self-hosted setups where internal webhooks are intentional
- Audit log: append-only log of admin and moderation actions — group create/delete/config change, subscriber add/remove/suspend, moderator assignment change, peer add/remove, user account change, server config change; stored in DB; queryable by actor, resource type, and date range via admin UI and API; never purged automatically
- Admin email alerts: server admin receives email notifications for operational events — moderation queue depth exceeds threshold, per-group permanent delivery failure rate exceeds threshold, TLS cert expiring within N days, peer offline for longer than threshold, disk space below threshold; follows PART 18 template system; disabled when no outbound email path is configured
- Daily SMTP log summary: a native pflogsumm-style report generated from Usenexus SMTP and delivery events for the previous local calendar day; enabled by default, sent at 01:00 in `scheduler.timezone` to the server admin's configured notification address. It summarizes accepted/received, delivered, deferred, permanently failed, rejected, spam/malware, and operational warning/error counts; it contains no message bodies or credentials. Operators can change recipients and schedule or disable it; delivery uses the configured outbound SMTP path
- Graceful shutdown: on SIGTERM, server stops accepting new connections, drains the in-flight SMTP/NNTP handler pool, flushes the outbound email retry queue to DB, and then exits cleanly; scheduler jobs are checkpointed so they resume on next startup without data loss; configurable drain timeout (default 30 s) after which the process exits forcibly
- Multi-user support (PART 34): subscriber accounts with login, delivery prefs, token-based API auth; registration mode configurable as `open` or `private` per AI.md; default `open`; MFA via TOTP (see PART 11/34); active session listing and per-session revocation from subscriber account settings (see PART 34)
- Organizations (PART 35): an organization owns a set of newsgroups and has a shared moderator team; operators group related lists under a named org for delegation and billing separation
- Custom domains (PART 36): each org or the server itself can serve web/email under a custom domain; ACME cert provisioned per domain; `List-Id` and email headers use the custom domain

**Non-goals (v1):**
- Web-based newsreader UI (NNTP clients and standard email clients are the UI)
- Backbone-carrier capacity guarantees at INN/Diablo scale (complete Usenet protocol behavior and configurable NNTP peering remain in scope)
- IMAP or POP3 access
- OAuth / SSO identity providers (local accounts only in v1)
- `usenexus-cli` as a newsreader/NNTP client (group/admin management only)

### RFC compliance

usenexus implements the following RFC-defined protocols. Full compliance is mandatory — see PART 1.

**NNTP**
- RFC 3977 — Network News Transfer Protocol (NNTP), including complete command, response, state, capability, and article-transfer behavior
- RFC 4642 — Using Transport Layer Security (TLS) with NNTP; updated by RFC 8143
- RFC 8143 — Current TLS security recommendations for NNTP
- RFC 9325 and RFC 10015 — current BCP 195 TLS security recommendations applied to NNTP transport
- RFC 4643 — NNTP Authentication (AUTHINFO USER/PASS and SASL)
- RFC 4644 — NNTP Extension for Streaming Feeds
- RFC 6048 — NNTP Additions to the LIST Command (updates RFC 2980 and RFC 3977)
- RFC 8054 — NNTP Extension for Compression (`COMPRESS DEFLATE`)
- RFC 5538 — The `news` and `nntp` URI Schemes
- RFC 5536 — Netnews Article Format
- RFC 5537 — Netnews Architecture and Protocols
- RFC 8315 — Cancel-Locks in Netnews Articles (updates RFC 5537)
- RFC 2119 and RFC 8174 — interpretation of normative requirement keywords used by the Netnews RFCs

**SMTP / email**
- RFC 5321 — Simple Mail Transfer Protocol
- RFC 5322 — Internet Message Format
- RFC 6409 — Message Submission
- RFC 3207 — SMTP Service Extension for Secure SMTP over TLS
- RFC 8314 — Cleartext Considered Obsolete: Use of TLS for Email Submission and Access
- RFC 7504 — SMTP 521 and 556 Reply Codes
- RFC 6531 — SMTP Extension for Internationalized Email
- RFC 6532 — Internationalized Email Headers
- RFC 6152 — SMTP Service Extension for 8-bit MIME Transport
- RFC 4422 — SASL (Simple Authentication and Security Layer)
- RFC 4616 — PLAIN SASL mechanism (TLS-only on NNTP listener)
- RFC 7677 — SCRAM-SHA-256 SASL mechanism
- RFC 4954 — SMTP AUTH extension
- RFC 6376 — DKIM Signatures, updated by RFC 8301 and RFC 8463
- RFC 7208 — SPF (Sender Policy Framework)
- RFC 9989 — DMARC, obsoleting RFC 7489 and RFC 9091
- RFC 9990 — DMARC Aggregate Reporting
- RFC 9991 — DMARC Failure Reporting
- RFC 3462 and RFC 3464 — multipart/report and Delivery Status Notifications, parsed only for safe internal delivery-health tracking
- RFC 6533 — Internationalized Delivery Status Notifications

**MIME**
- RFC 2045 — MIME Part One: Format of Internet Message Bodies
- RFC 2046 — MIME Part Two: Media Types (including `multipart/digest` for digests)
- RFC 2047 — MIME Part Three: Message Header Extensions
- RFC 2183 — Content-Disposition MIME Header Field
- RFC 2231 — MIME Parameter Value and Encoded Word Extensions
- RFC 3282 — Content Language Headers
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
- RFC 1036 and RFC 1849 — historical `rnews` batch framing retained only for bounded compatibility import; RFC 1849 is Historic
- RFC 4287 — Atom Syndication Format (per-group Atom feeds)
- RFC 9116 — `security.txt` (see PART 15)

### Free Usenet peering defaults

usenexus includes an optional directory of publicly documented free or
community peering opportunities. A public NNTP reader account is not a peer
agreement: directory entries are prospects, and peering stays disabled until
the operator confirms acceptance with the remote operator and configures the
agreed feed scope. No credentials, feed permission, full-hierarchy access, or
zero-cost agreement may be assumed from a public reader service.

| Peer/community | Publicly documented peering information | Default directory scope |
|----------------|------------------------------------------|--------------------------|
| [Eternal September](https://www.eternal-september.org/index.php?showpage=peering) | Publishes `feeder.eternal-september.org:433`; asks for a static IP, 24/7 availability, Cleanfeed, and preferably TOP1000 path information. Contact the operator to arrange a feed. | Text-focused/community feed prospect; exact groups, direction, costs, and approval must be confirmed. |
| [CSIPH](https://csiph.com/info) | Invites peering requests and publishes a sample INN peering card; asks for a full text-only feed and allows filtering. Contact the listed operator. | Text-only feed prospect; endpoint, scope, direction, and costs must be confirmed. |
| [PhreakNet](https://phreaknet.org/news) | Publishes peering guidelines and details for `news.phreaknet.org:433`; welcomes peers that can provide static IP, reliable feeds, spam filtering, distribution controls, and text-only traffic. It warns that its own feed is filtered and not a full feed. | Filtered text-only prospect; preserve its stated group, size, distribution, and TLS requirements. |
| [news.samoylyk.net](https://news.samoylyk.net/) | Publishes “peering requests are welcome,” contact details, and a text-only feed excluding binaries. Contact the operator to agree on endpoint and feed policy. | Text-only feed prospect; endpoint, direction, and costs must be confirmed. |
| [Open-News-Network](https://www.open-news-network.org/doc/faq) | A non-commercial text Usenet community that welcomes maintained, standards-compliant peers; it directs prospective peers to its `opennews.admin` group. | Community/network prospect; join its coordination process and confirm membership, feed scope, and costs. |

The directory records the source URL, last verification date, published
requirements, operator contact, and confirmation state for each entry. It
does not activate peers automatically. Initial local reader and posting
service defaults remain useful without a peer; an operator opts into each
remote feed and accepts that peer's scope and terms.

### Operator-facing controls

Operators decide which groups are public, private, moderated, announcement-only, or available for
peering; which users and organizations may manage them; how long articles are retained; and which
subscribers receive real-time, digest, announcement-only, or no email delivery. They also control
whether public NNTP reading is available and which article and membership policies apply to each
group.

Operators choose whether outgoing email is sent directly to recipient-domain mail exchangers or
through a relay. A relay may require authentication or allow unauthenticated delivery. Human users
submitting list posts authenticate with their usenexus username and password. Operators can also
configure public-MX or trusted-upstream-only ingress and explicit trusted IPv4/IPv6 addresses and
CIDRs so an upstream MTA can forward list-addressed mail without SMTP AUTH, inspired by Postfix
`mynetworks`. Trusted-upstream-only mode rejects unlisted sources; trusted IPs authenticate ingress
only and never grant arbitrary outbound relay. Remote trusted entries are empty by default. This
list is separate from the general server `security.allowlist`. Incoming list mail is accepted
directly by usenexus on SMTP ports 25, 465, and 587; SMTP-to-list bridge software is not required.
NNTP clients and peers use the standard NNTP service and its TLS options.

Operators control peer relationships individually, including feed direction, group scope, filters,
authentication, and the terms accepted from each remote operator. Public peering-directory entries
are suggestions only; no external peer is active until the operator has arranged and approved the
relationship.

Other operator choices include moderation and spam policies, subscriber registration, organization
delegation, custom domains, article retention, and delivery retry behavior. Project-wide runtime,
security, service, health, metrics, localization, backup, and
configuration behavior follow the corresponding AI.md PARTs and SPEC.md overrides; this document
does not redefine those implementation contracts.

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
| POST | `/server/{admin_path}/moderation/users/{id}/2fa/disable` | Server admin bearer token | Disable a user's authenticator app after the required out-of-band identity check | Requires `confirm: true`, the exact username, and a 10–500 character audit reason; removes TOTP and recovery keys, preserves passkeys, revokes sessions, and returns the remaining MFA state | - (write only) |
| POST | `/server/{admin_path}/security/auth/oidc/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to an OIDC identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/server/{admin_path}/security/auth/ldap/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to an LDAP identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/server/{admin_path}/security/auth/saml/providers/{provider}/identities` | Write-capable server admin bearer token | Link a pre-provisioned local account to a SAML identity | Accepts account type, local username, and stable external subject; rejects duplicate links | - (write only) |
| POST | `/imports/{format}` | Server admin | Import INN, Mailman 2/3, or mbox data | Format-specific source options and dry-run flags; returns counts, errors, and up to 100 source-setting warnings | - (write only) |
| GET | `/webhooks` | Server admin | List webhooks | Pagination; returns endpoint metadata with secrets redacted | - (Authenticated) |
| POST | `/webhooks` | Server admin | Add a webhook | URL, events, and signing secret; returns endpoint metadata | - (write only) |
| GET | `/webhooks/{webhook}` | Server admin | Read webhook status and recent deliveries | Returns metadata and bounded delivery history | - (Authenticated) |
| PATCH | `/webhooks/{webhook}` | Server admin | Update or enable a webhook | Partial settings; returns endpoint metadata | - (write only) |
| DELETE | `/webhooks/{webhook}` | Server admin | Remove a webhook | Returns deletion result | - (write only) |
| GET | `/audit-logs` | Server admin | Search audit events | Actor, resource, time, and pagination filters; returns events | - (Authenticated) |
| GET | `/audit-logs/export` | Server admin | Export audit events | Date/filter query; returns CSV or JSON download | - (Authenticated) |
| GET | `/server/status` | Server admin | Read operational status | Returns listener, queue, storage, peer, and permanent delivery-failure summaries | - (Authenticated) |
| POST | `/server/config/reload` | Server admin | Request config reload | No body; returns reload result and pending-restart settings | - (write only) |
| GET, PATCH | `/server/{admin_path}/email` | Server admin session or bearer token | Read or update SMTP and daily-report settings | Includes public-MX/trusted-upstream-only mode, trusted IPv4/IPv6/CIDR entries, account AUTH policy, summary enablement/time/recipients; trusted ingress is list-recipient-only and does not change outbound relay settings | - (Authenticated) |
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
| POST | `/server/{admin_path}/admins/{param}/delete` | Server administrator session; CSRF required | Delete the selected administrator after typed confirmation; primary administrator deletion is rejected |
| POST | `/server/{admin_path}/admins/manage` | Server administrator session; CSRF required | Disable, enable, or delete an administrator identified by username; disable/enable require a reason and deletion requires repeated username confirmation |
| GET | `/server/{admin_path}/announcements` | Server administrator session | Manage site-wide announcements and render the add/edit form |
| GET | `/server/{admin_path}/compliance` | Server administrator session | Compliance dashboard with no-JavaScript standard toggles and report form |
| GET | `/server/{admin_path}/compliance/breaches` | Server administrator session | Breach list and report form |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator session | Breach detail, timeline, status, and containment form |
| GET | `/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server administrator session | Breach investigation page |
| GET | `/server/{admin_path}/groups` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/email` | Server administrator session | Configure SMTP ingress modes and trusted source addresses; configure the daily mail summary and recipients |
| GET | `/server/{admin_path}/logs/download` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| GET | `/server/{admin_path}/metrics` | Server administrator session | Admin-only metrics status and accessible day/week/month/year graphs for mail flow and server/service metrics; rendered without JavaScript |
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
| POST | `/server/{admin_path}/email` | Server administrator session; CSRF required | Configure SMTP public-MX/trusted-upstream-only mode, trusted-network AUTH bypass for list-addressed ingress, SMTP user-auth settings, and daily report schedule/recipients; trusted CIDRs are separate from the general server allowlist and outbound relay settings |
| POST | `/server/{admin_path}/email/templates` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/email/templates/{name}/test` | Server administrator session; CSRF required | Send the selected template to one address with sample data |
| POST | `/server/{admin_path}/groups` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/logs` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/moderation/users/{param}` | Server administrator session | Administration page or CSRF-protected form action; see the corresponding AI.md PART for fields and behavior |
| POST | `/server/{admin_path}/moderation/users/{param}/2fa/disable` | Server administrator session; CSRF required | After the required out-of-band identity check, typed username and audit reason confirm disabling TOTP and recovery keys; passkeys remain and all sessions are revoked |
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
| POST | `/server/{admin_path}/setup/recovery` | Setup token; CSRF required | Replace the primary administrator password and profile token during credentials recovery; render the new token once |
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
| GET, POST | `/users/unsubscribe/{token}` | Public subscription-bound signed token; no browser session | GET renders a no-JavaScript confirmation page and never changes membership; POST accepts only RFC 8058 `List-Unsubscribe=One-Click`, removes that active subscription idempotently, and returns 204. Outbound headers are emitted only with a validated public HTTPS URL and an active DKIM key matching the configured From domain; both unsubscribe headers are DKIM-signed |

### Roles & permissions

| Role | Scope | Description |
|------|-------|-------------|
| **Server admin** | Global | Full control — manage groups, users, orgs, peering, server config, TLS certs |
| **Org owner** | Org | Full control of their org's groups, members, and moderators; cannot change server config |
| **Org admin** | Org | Manage org's groups and members; cannot add/remove org owners |
| **Group owner** | Group | Manage the assigned group's configuration, membership, and moderator assignments; cannot change organization or server settings |
| **Group moderator** | Group | Approve/reject held articles for assigned groups; accessible via single-use email link or web queue |
| **Subscriber** | Group | Read via NNTP or email; post to subscribed or open-posting groups; manage own delivery prefs |
| **Peer server** | Global | Machine identity for NNTP feed exchange; limited to feed-in / feed-out operations |
| **Unauthenticated** | Public groups | Read-only NNTP access to public groups (if operator enables it) |

### Data model & sensitivity

**Articles and threads:** An article has a globally unique Message-ID, its original
Netnews/MIME content, the groups in which it appears, its source (NNTP, email, or a peer), its
moderation and lifecycle state, and any expiry policy. Thread relationships use the article's
standard references. The same article identity is used in NNTP, group archives, and email delivery.

**Groups:** A group has a unique Netnews name, a description, public or private visibility, an
optional owning organization, assigned owner, posting and membership policies, moderators, peer-feed scope, article
retention, message and MIME policies, and subscriber delivery defaults. Group-specific welcome,
goodbye, autoresponse, header, and footer content belongs to that group. Membership and posting
moderation are independent policies.

**People and memberships:** A person may have multiple verified email addresses, one preferred
address, a display name, login identity, account state, and API credentials. A group membership
records its state, posting permission, and list preferences. Members choose which verified address
or addresses receive each group's mail; delivery mode and enabled/paused state are tracked per
address and membership, so pausing or removing one address does not delete the account or its other
memberships. The person may also hold moderator assignments scoped to groups or organizations.

**Organizations:** An organization has a name, display name, description, members with owner, admin,
or moderator roles, groups it owns, and optionally a custom domain. A group belongs to at most one
organization. Server administrators retain server-wide authority; organization roles do not grant
server configuration access.

**Peer relationships:** A peer has a remote identity and endpoint, an agreed inbound/outbound feed
direction, authentication details, selected groups or distribution filters, and an operator-confirmed
relationship state. Public reader-service credentials are not treated as peering credentials.

**Mail identities and filtering:** Each managed sending domain has its verified identity, DKIM
selectors and key-rotation state, SPF/DMARC DNS status, and aggregate-report preferences. Private
DKIM keys are secret material. Each received or delivered message can record authentication results,
spam score, matched rule identifiers and rule-set version, moderator disposition, and delivery
outcome, including permanent failure state. DMARC reports and spam-training evidence are
operationally sensitive.

**Sensitivity:**
- Subscriber email addresses are private personal information; access to membership data is restricted by role, and subscriber addresses are not exposed by NNTP group listings
- Article authorship and content can contain personal data; public visibility is controlled by group
  policy, and private-group content is limited to authorized members and administrators.
- Membership state, moderation history, peer identity, and delivery outcomes are sensitive
  operational data and are available only to the roles that need them.
- Authentication credentials, API tokens, and peer secrets are sensitive and must receive the
  protection required by AI.md; plaintext credentials are never exposed in logs or public views.

### Trust boundaries & external services

| Integration | Trust level | Failure mode |
|-------------|-------------|--------------|
| Inbound SMTP (email → article) | Public-MX mode accepts Internet sources only for configured list posting addresses; trusted-upstream-only mode authenticates configured MTA source IPs for those addresses. Message content and headers remain untrusted and adversarial | Enforce list-recipient restrictions and, in trusted-only mode, source matching against the actual peer address. Always run message validation, SPF/DKIM/DMARC, spam/malware screening, and moderation. Never allow this trust to relay arbitrary recipients. Return an appropriate 4xx for temporary failure or 5xx for permanent rejection; never acknowledge a message before durable acceptance or crash on input |
| Inbound NNTP POST | Untrusted unless authenticated | Reject with 480/502; article not stored |
| Outbound SMTP (article → subscriber email) | External delivery channel; remote MTA is untrusted | Retry transient failures with bounded exponential backoff; expose permanent failures and preserve delivery status |
| SPF, DKIM, DMARC, and DNSBL lookups | DNS responses and sender-controlled authentication data are untrusted | Apply bounded DNS timeouts and RFC validation; record temporary lookup failures separately; use configured local policy without treating a timeout as a pass |
| Apache SpamAssassin official rule updates | External rule data is trusted only after upstream signature and checksum verification | Keep the last valid ruleset on update/verification failure; expose version and staleness; reject rulesets with unsupported requirements; never load executable plugin updates |
| ClamAV signature updates | External signature data is trusted only after authenticity and integrity checks | Keep the last valid database on failure; report stale/unavailable scans and follow the operator's configured hold/reject policy |
| Optional Milter-compatible filter | External filter sees private message content and its verdict is untrusted policy input | Enforce configured timeout and failure policy; validate responses; apply only configured actions and never bypass article validation or required moderation |
| Configured DNSBL provider | External provider data and usage terms are provider-controlled | DNS errors produce an indeterminate result, not an automatic block; provider is disabled until configured and terms reviewed |
| Configured SMTP relay | Remote relay is outside the operator's control; credentials are sensitive | Validate TLS/auth policy; queue retryable failures and expose permanent failures without losing accepted mail |
| Configured webhooks | Target endpoint and response are untrusted | Validate targets against SSRF and redirect attacks; bound time, response, and retries; retain a bounded delivery log |
| GeoIP database update source | External location data is advisory and may be stale or wrong | Keep last valid database and report update age; no access-control decision depends solely on GeoIP |
| DNS records for managed domains | DNS is external and may be stale, misconfigured, or controlled by another party | Show unverified/temporary-error states distinctly; do not activate a domain or claim sender authentication until the required checks pass |
| Outbound NNTP feed to peer | Trusted by mutual pre-configuration; peer MTA is untrusted | Feed stalls; backlog retained; retry on reconnect |
| Inbound NNTP feed from peer | Trusted to the extent of its credential; content still untrusted | Malformed articles rejected; peer not allowed to inject admin commands |
| ACME / Let's Encrypt (TLS cert renewal) | Trusted CA infrastructure | Fall back to existing cert until renewal succeeds; alert admin |
| Server-managed durable storage | Trusted boundary under the operator's control | If unavailable, article, account, or queue data may be unavailable; the service reports the failure and does not accept work it cannot preserve |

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
| Inbound SMTP from an unlisted source | May deliver only to configured list posting addresses in public-MX mode; rejected in trusted-upstream-only mode |
| Inbound SMTP from a trusted network | Network identity authenticates an upstream MTA for list-addressed ingress only; message content remains untrusted and arbitrary relay is denied |
| Inbound NNTP feed from credentialed peer | Semi-trusted (content untrusted; feed auth verified) |
| Web subscription management (authenticated subscriber) | Semi-trusted |
| Email management commands (SUBSCRIBE / UNSUBSCRIBE in email body) | Untrusted — must verify against known subscriber addresses |

**Abuse cases and required defenses:**

| Threat | Defense |
|--------|---------|
| Article spam via NNTP POST | Require authentication for posting; rate-limit per-credential; moderation queue for flagged content |
| Article spam via inbound email | Validate SPF, DKIM, and DMARC; apply sender policy and configured scoring/moderation. Missing authentication alone is not an automatic rejection rule |
| Tampered or malicious spam rules | Verify signed rule updates and checksums; reject unsupported executable/plugin directives; retain last-known-good data and expose parser/update errors |
| DKIM key compromise or rotation error | Restrict private-key access, audit key operations, allow overlap during rotation, and show signing/DNS status per domain |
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
- **Direct email ingestion** is a core product capability: list operators can receive SMTP mail without installing a separate SMTP-to-list bridge. SMTP service is available on ports 25, 465, and 587; outgoing mail can use direct MX delivery or an optional relay, with or without relay authentication.
- **Plaintext NNTP compatibility** is supported for clients and peers that require it. Operators should prefer encrypted NNTP connections when available.
- **Email commands** are retained for classic list compatibility, but commands must be authorized and confirmed before changing account or membership state.
- **Peer acceptance is explicit.** Public documentation of a peer reader endpoint does not imply free peering, a full feed, or permission to connect. Each feed requires a confirmed agreement and scope.
- **SAML dependency:** The service-provider implementation uses `github.com/supatype/saml` v0.7.0, Supatype's maintained fork of `crewjam/saml` ([upstream fork](https://github.com/supatype/saml)). The fork carries the XML namespace-binding fix for [GO-2026-6909](https://pkg.go.dev/vuln/GO-2026-6909), which affects upstream `crewjam/saml` releases without a fixed version. Keep the selected fork subject to the `govulncheck` release gate.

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
1. Connect to the Mailman 3 database (SQLite or PostgreSQL) → read list configuration and member records. `allow_list_posts=false` maps to announcement-only posting; `true` maps to ordinary posting. A missing or NULL field leaves the target at ordinary posting and emits a warning; the importer does not infer announcement-only behavior. An unrecognized value rejects that list, or records it as skipped with `--skip-errors`.
2. Create newsgroups and subscribers as with mailman2
3. Import mbox archive export (user exports from HyperKitty separately)

Accepts: database DSN, optional mbox file, optional single-list filter.

Mailman 3 archive privacy (`archive_policy`) and source retention fields are
reported with their source values in import warnings because they do not map
to target group visibility or retention. They are never silently converted
into visibility or retention settings. Import reports include `warnings` in
both dry-run and applied results; warning output is capped at 100 entries.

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

In addition to the account and operational notices required by AI.md PART 18, usenexus provides
these product-specific messages:

| Template | Trigger |
|----------|---------|
| `list_welcome` | Subscriber confirmed join to a group; uses per-group welcome text if configured, else server default |
| `list_goodbye` | Subscriber leaves a group (unsubscribe or admin removal); uses per-group goodbye text if configured |
| `moderation_hold` | Article held for moderation; sent to all group moderators with summary and approve/reject links |
| `subscription_request` | Membership request submitted to a moderated-membership group; sent to moderators for approval |
| `subscription_request_confirm` | Confirmation to the requester that their membership request was received and is pending review |
| `membership_reminder` | Periodic reminder to subscriber listing their active group subscriptions with unsubscribe instructions |
| `admin_queue_alert` | Moderation queue depth or permanent delivery-failure rate exceeds admin-configured threshold |
| `admin_peer_alert` | Peer server offline or TLS cert expiring; sent to server admin |
| `admin_disk_alert` | Disk space below configured threshold; sent to server admin |

List welcome and goodbye content can be customized per group; moderation, membership, reminder, and
operational messages are managed as server-level notices. Delivery follows AI.md PART 18.
