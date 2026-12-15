# usenexus: RFC-complete Usenet and discussion mailing-list product

## Objective

Bring the current project into full alignment with the current `AI.md`, the
product requirements in `IDEA.md`, and the active project contracts in
`SPEC.md`. Deliver a complete, free and open-source Usenet server, discussion
mailing-list service, and built-in SMTP service. Do not infer
completion from existing code, old TODO notes, or earlier test results: inspect
the current tree and verify every requirement against current behavior.

`AI.md` is read-only. It defines the implementation baseline and wins over
`IDEA.md`; `SPEC.md` supplies the project-specific contracts and the active
PART 34–36 declarations. `IDEA.md` defines product behavior. PART 37 is
reference-only. Any actual ambiguity or contradiction inside `AI.md` is logged
only in `~/Projects/github/webappsgo/TODO.SERVER.md`; project implementation
work belongs in `TODO.AI.md`. Preserve the human-owned `TODO.md` and only mark
its entries complete when the corresponding behavior is implemented and
verified.

## Settled product requirements

- Product, app, and repository name: `usenexus`; organization: `webappsgo`.
  Repository: `https://github.com/webappsgo/usenexus`. There is no official
  product website; do not invent one or add `official_site`.
- The product is free and open source. No paid tiers or gated core features.
- Build a complete standards-based Usenet/Netnews server and reader/feeder,
  not a partial NNTP bridge. Keep client and peer interoperability as product
  requirements; web pages remain server-rendered under `AI.md`.
- Built-in SMTP accepts MX traffic and list submissions on ports 25, 465, and
  587. It converts accepted list mail into the shared article/discussion flow
  without an external SMTP-to-list bridge. Outbound mail supports direct MX
  delivery and a configured relay; relay authentication may be enabled or
  omitted. Keep inbound MX, authenticated user submission, and outbound
  relay-authentication policies distinct; prevent open relaying.
- Implement sender authentication and spam screening in the product: inbound
  SPF/DKIM/DMARC verification, aligned outbound DKIM signing, current DMARC
  reporting, and a built-in scorer using maintained open rule data such as the
  official Apache SpamAssassin rule updates. DNSBL use is separately
  configurable and respects provider terms.
- Deliver Mailman discussion-list and INN Netnews capabilities as one coherent
  service. Keep product behavior centered on discussion, membership, article
  exchange, moderation, and list delivery.
- One subscriber account supports multiple verified email addresses.
- Migration tooling covers INN, Mailman 2 and 3, and generic
  RFC 4155 mbox. Preserve unsubscribe/suppression state and never silently
  reactivate an opted-out address during import.
- Research free/community Usenet peer prospects, but never assume a free feed,
  permissions, credentials, or full hierarchy access. No peer is active until
  the operator has confirmed terms and scope with its operator.
- Separate SMTP-to-list replacement from general-purpose MTA replacement:
  usenexus removes the bridge topology for its own list ingestion, not every
  possible Sendmail/Postfix role or integration.

## Verified standards corrections and implementation constraints

`IDEA.md` now records the following corrections. Phase 1 must preserve them in
the standards matrix and tests; they are not defects in `AI.md`:

1. RFC 4155 is the `application/mbox` media type, not `rnews`. `rnews` is
   historical compatibility based on RFC 1036/RFC 1849 and uses a bounded,
   non-executable parser.
2. DMARC follows RFC 9989 and its RFC 9990 aggregate and RFC 9991 failure
   reporting specifications; RFC 7489 is obsolete.
3. `Injection-Date`, `Injection-Info`, `Cancel-Lock`, and `Cancel-Key` remain
   distinct fields with separate RFC 5536/5537/8315 rules.
4. NNTP SASL mechanisms are PLAIN over TLS and SCRAM-SHA-256. RFC 4643 defines
   the SASL profile, not a mandatory mechanism list.
5. Trusted identity alone never satisfies the `Approved` requirement for an
   RFC-moderated group; approval must represent an authorized moderator
   decision.
6. Wildmat is accepted only for `LIST` variants whose RFC syntax defines it;
   `LIST MOTD` and `LIST DISTRIBUTIONS` take no wildmat argument.
7. RFC 5536 MIME dependencies include RFC 2231, RFC 2183, and RFC 3282.
   Public long-term archives honor `Archive: no` without treating it as a
   command to delete the article from normal NNTP service.
8. SMTP roles remain distinct: port 25 MTA transport, port 587 STARTTLS
   submission, and port 465 implicit-TLS submission. Outbound relay AUTH does
   not define inbound submission authentication.
9. DKIM follows RFC 6376 updates RFC 8301/RFC 8463. Usenexus does not generate
   DSNs/NDRs; it may parse authenticated inbound delivery reports only for
   bounded delivery-health and suppression state.

No `AI.md` defect has been established by this research pass. Record an issue
in `TODO.SERVER.md` only if the implementation-phase review proves the
template itself is ambiguous, contradictory, or materially outdated.

## Authoritative research set

Use the current RFC Editor text, errata, and updates rather than secondary
summaries. Recheck status and updates before each protocol implementation.

| Area | Primary references |
|------|--------------------|
| NNTP core and compatibility | [RFC 3977](https://www.rfc-editor.org/rfc/rfc3977.html), [RFC 2980](https://www.rfc-editor.org/rfc/rfc2980.html) (legacy compatibility only) |
| NNTP security and authentication | [RFC 4642](https://www.rfc-editor.org/rfc/rfc4642.html), [RFC 8143](https://www.rfc-editor.org/rfc/rfc8143.html), [RFC 4643](https://www.rfc-editor.org/rfc/rfc4643.html), [RFC 4422](https://www.rfc-editor.org/rfc/rfc4422.html), [RFC 4616](https://www.rfc-editor.org/rfc/rfc4616.html), [RFC 7677](https://www.rfc-editor.org/rfc/rfc7677.html), [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html), [RFC 10015](https://www.rfc-editor.org/rfc/rfc10015.html) |
| NNTP feeds and extensions | [RFC 4644](https://www.rfc-editor.org/rfc/rfc4644.html), [RFC 6048](https://www.rfc-editor.org/rfc/rfc6048.html), [RFC 8054](https://www.rfc-editor.org/rfc/rfc8054.html) |
| Netnews articles and roles | [RFC 5536](https://www.rfc-editor.org/rfc/rfc5536.html), [RFC 5537](https://www.rfc-editor.org/rfc/rfc5537.html), [RFC 5538](https://www.rfc-editor.org/rfc/rfc5538.html), [RFC 8315](https://www.rfc-editor.org/rfc/rfc8315.html), with RFC 5322/MIME normative dependencies |
| SMTP and submission | [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321.html), [RFC 7504](https://www.rfc-editor.org/rfc/rfc7504.html), [RFC 6409](https://www.rfc-editor.org/rfc/rfc6409.html), [RFC 3207](https://www.rfc-editor.org/rfc/rfc3207.html), [RFC 4954](https://www.rfc-editor.org/rfc/rfc4954.html), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314.html) |
| Email, MIME, internationalization | [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322.html), [RFC 2045](https://www.rfc-editor.org/rfc/rfc2045.html), [RFC 2046](https://www.rfc-editor.org/rfc/rfc2046.html), [RFC 2047](https://www.rfc-editor.org/rfc/rfc2047.html), [RFC 2049](https://www.rfc-editor.org/rfc/rfc2049.html), [RFC 2231](https://www.rfc-editor.org/rfc/rfc2231.html), [RFC 2183](https://www.rfc-editor.org/rfc/rfc2183.html), [RFC 3282](https://www.rfc-editor.org/rfc/rfc3282.html), [RFC 6152](https://www.rfc-editor.org/rfc/rfc6152.html), [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531.html), [RFC 6532](https://www.rfc-editor.org/rfc/rfc6532.html) |
| List headers, unsubscribe, and inbound delivery reports | [RFC 2369](https://www.rfc-editor.org/rfc/rfc2369.html), [RFC 2919](https://www.rfc-editor.org/rfc/rfc2919.html), [RFC 8058](https://www.rfc-editor.org/rfc/rfc8058.html), [RFC 3462](https://www.rfc-editor.org/rfc/rfc3462.html), [RFC 3464](https://www.rfc-editor.org/rfc/rfc3464.html), [RFC 6533](https://www.rfc-editor.org/rfc/rfc6533.html) |
| Sender authentication | [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html), [RFC 8301](https://www.rfc-editor.org/rfc/rfc8301.html), [RFC 8463](https://www.rfc-editor.org/rfc/rfc8463.html), [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html), [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html), [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html), [RFC 9991](https://www.rfc-editor.org/rfc/rfc9991.html) |
| Mailing-list references | [GNU Mailman 3 member guide](https://docs.mailman3.org/en/latest/userguide.html), [Mailman processing architecture](https://docs.mailman3.org/projects/mailman/en/latest/src/mailman/docs/architecture.html), [Mailman list configuration](https://docs.mailman3.org/projects/mailman/en/latest/src/mailman/rest/docs/listconf.html), [Sympa user features](https://lists.sympa.community/help/introduction-features.html), [Sympa customization and administration](https://www.sympa.community/manual/customize.html), [mlmmj feature list](https://mlmmj.org/) |
| Spam rules and update security | [Apache SpamAssassin current documentation](https://spamassassin.apache.org/doc.html), [official rule updater and signature verification](https://spamassassin.apache.org/full/4.0.x/doc/sa-update.html), [signed downloads](https://spamassassin.apache.org/downloads.cgi) |
| Mail and server monitoring | [Mailgraph](https://mailgraph.schweikert.ch/) (received/sent, rejected, daily through yearly graphs), [Munin](https://munin-monitoring.org/) (system/resource monitoring), [pflogsumm manual](https://manpages.debian.org/unstable/pflogsumm/pflogsumm.1.en.html) (mail traffic, rejected, warnings/errors) |
| Netnews implementation references | [INN source and documentation](https://github.com/InterNetNews/inn), [INN documentation index](https://www.eyrie.org/~eagle/software/inn/docs/) |
| Peering prospects | [Eternal September](https://www.eternal-september.org/index.php?showpage=peering), [CSIPH](https://csiph.com/info), [PhreakNet](https://phreaknet.org/news), [news.samoylyk.net](https://news.samoylyk.net/), [Open-News-Network FAQ](https://www.open-news-network.org/doc/faq) |

### Mailing-list capability research synthesis

The Mailman, Sympa, and mlmmj references converge on the expected core: verified
membership lifecycle and account preferences; moderator/owner roles; configurable
posting permissions and moderation dispositions; real-time, digest, and no-mail
delivery; web archives; list-addressed help and management; message preparation;
delivery-failure visibility. Sympa adds useful expectations for a list directory,
searchable archives, delegation, and optional directory-backed membership.
mlmmj highlights practical operations such as automated delivery-failure tracking,
old-message retrieval, sender access rules, and
customizable member notices. These are usability and capability references; they
do not require a component-by-component clone or external runtime dependency.

Translate the research into one integrated operator workflow: install and configure
the SMTP, NNTP, list, archive, and moderation services as one product; expose
actionable health and delivery status in its administration surfaces; and keep
external relays, directory providers, and peers optional. The feature coverage
matrix in phase 8 is the acceptance checklist. The NNTP/Usenet product requirements
remain independently traced to the RFCs above and the protocol-specific phases.

## Dependency order and work packages

Work proceeds in this order. Each phase starts with a fresh read of its
applicable AI.md PARTs and current IDEA/SPEC sections. Existing correct work is
retained; implement only verified gaps. At each phase boundary, reconcile
`TODO.AI.md`, current docs, and the route/config/spec registries with the
observed result.

### 0. Establish the real baseline and keep tracking truthful

**Inputs:** AI.md PART 0 and FINAL; IDEA; SPEC; TODO.md; TODO.AI.md; repository
status and current source tree.

- Build a requirement-to-evidence inventory from every AI.md PART 0–36,
  applicable FINAL checkpoint, every IDEA feature, and every active SPEC
  override. PART 37 is reference-only.
- Compare each claim against current code, tests, docs, generated schemas,
  server-rendered routes, workflows, and real current validation output.
- Treat the existing TODO.AI.md progress narratives, old test results, code,
  and audit files as unverified until reproduced. Replace stale AI-owned tasks
  only after checking the actual state. Preserve TODO.md wording and entries;
  mark items only when their implementation and verification are complete.
- Separate template defects (external TODO.SERVER.md only) from project gaps
  (TODO.AI.md). Do not create generic audit/report files.

**Exit:** a current status matrix has exact AI PART/IDEA/SPEC references,
evidence paths or reproducible checks, and an ordered list of remaining work;
no completion claim relies only on historical notes.

### 1. Lock product behavior and RFC traceability

**Inputs:** this research set; AI.md PART 0; IDEA; SPEC; user decisions.

- Build a normative matrix for every protocol RFC, update, erratum, required
  dependency, optional extension, and legacy compatibility claim in IDEA.
  For each requirement, record actor/role, state, request/input, response or
  article effect, security/privacy rule, and positive, negative, boundary,
  state-transition, and interoperability test vectors.
- Define complete Netnews/NNTP scope without claiming obsolete RFC 2980
  behavior as current standards. Document which aliases remain for
  compatibility and which obsolete commands are rejected or ignored.
- Keep IDEA's corrected rnews/mbox, DMARC, injection-field, SASL, moderation,
  LIST argument, MIME dependency, and archive-policy statements consistent
  with their primary RFC text.
- Define SMTP service roles and the exact behavioral boundary among port 25
  MTA traffic, 465 implicit-TLS submission, and 587 STARTTLS submission.
  Outbound direct MX and relay modes remain available; relay AUTH is optional.
- Keep records of product decisions in IDEA and technical contracts not
  defined by AI.md in SPEC. Do not turn a reference product's incidental
  implementation into a usenexus requirement.

**Exit:** every RFC claim in IDEA maps to current primary text; no incompatible
or internally conflicting requirements remain; every open product choice is
answered or is an explicit implementation gate.

### 2. Required AI.md foundation and host-independent lifecycle

**AI.md:** PARTs 0–8, 12, 24–28; applicable FINAL checkpoint.

- Reconcile naming, source layout, license, static single-binary behavior,
  container-only toolchains, 8-platform builds, CLI/server lifecycle, modes,
  configuration precedence/defaults, OS paths, service privileges, service
  managers, Docker, Makefile, and all five CI providers.
- Preserve project config/runtime conventions and the multi-listener
  exceptions in SPEC; prove each listener's failure and shutdown behavior.
- Regenerate or repair all required root/AI rule files and docs only where
  current AI.md requires them. Keep `AI.md` untouched.

**Exit:** all required platform builds and service/container/CI contracts are
covered by reproducible checks; no host toolchain or host-executed application
binary is used.

### 3. Shared persistence, identity, security, and article domain

**AI.md:** PARTs 9–12, 10, 11; relevant PARTs 13, 14, 16, 17, 29.

- Define and implement canonical article identity, immutable Message-ID
  history, cross-post membership, threading, source, moderation/lifecycle,
  retention, and deduplicated delivery effects.
- Define people, multiple verified addresses per account, group memberships,
  role grants, peer relationships, per-domain signing identities, authentication
  results, DMARC reports, spam-rule versions and verdicts, delivery events,
  and audit evidence with sensitivity and ownership rules.
- Make article acceptance and its durable consequences atomic: article,
  groups, moderation state, dedupe history, delivery work, and audit state
  cannot diverge after retry or restart.
- Complete authentication, authorization, MFA/session controls, token
  scopes, CSRF/XSS/SSRF/IDOR/path traversal defenses, abuse/rate limits,
  privacy, logging, migrations, and backup/restore safety against AI.md.

**Exit:** invariant and migration tests cover new/old database states,
concurrency, restarts, duplicate delivery, and confidentiality boundaries;
the same article is not independently duplicated by its email and news views.

### 4. Standards-based Netnews article pipeline

**References:** RFCs 5536, 5537, 8315 and their MIME/Internet Message Format
dependencies.

- Implement role-aware posting, injecting, relaying, serving, reading, and
gateway transformations. Distinguish proto-articles from injected articles.
- Conformance-test mandatory/singleton fields, strict Message-ID syntax and
length, dates, Newsgroups, Path, references, MIME parameters and language,
injection fields, control fields, cross-posting, body octets, and preservation
of unrelated accepted content.
- Apply RFC role-specific requirements: `Injection-Date` and
`Injection-Info` remain distinct; Path records each processing agent; do not
rewrite an unacceptable article as a workaround for rejection.
- Implement authorized moderation and the RFC `Approved` semantics. A normal
subscriber is not automatically a moderator.
- Implement cancel/supersede with RFC 5537 authorization plus RFC 8315
Cancel-Lock/Cancel-Key as an additional mechanism, never as sole
authorization/integrity proof. Reject/ignore unrecognized controls by policy;
hold `newgroup`/`rmgroup`/`checkgroups` for explicit local application.
- Respect poster privacy/archive intent and product policy, including
`Archive: no`, Distribution, and local retention. Record the policy and test
public/private long-term archive behavior.

**Exit:** RFC-derived conformance vectors pass for injection and serving
roles; no command or email gateway can bypass validation, moderation,
authorization, dedupe, or loop prevention.

### 5. NNTP reader, client authentication, and complete command state machine

**References:** RFCs 3977, 4642/8143, 4643, 6048, 8054, 5538; RFC 2980
compatibility only; current TLS BCP RFCs 8996, 9325, 10015.

- Cover the greeting, syntax/line limits, UTF-8, dot-stuffing, response codes,
  multiline termination, capabilities, state, posting permissions, group
  selection and article numbering, every RFC 3977 command, and correct
  visibility of public/private groups.
- Implement RFC 4643 `AUTHINFO USER/PASS` and SASL state/capability behavior;
  permit cleartext-sensitive mechanisms only under a suitable security layer.
- Prefer implicit TLS on 563; support STARTTLS on 119 with command-buffer
  injection defenses, certificate/hostname/SNI validation, and current BCP
  195 protocol/key-exchange constraints.
- Implement `COMPRESS DEFLATE` as RFC 8054 specifies, including capability
  changes, command ordering, authentication ordering, and safe compression
  boundaries. Never advertise a capability that is not fully implemented.
- Validate each RFC 6048 LIST variant, exact arguments, wildmat support only
  where defined, output format, status, access filtering, and capability
  advertisement.
- Implement named legacy aliases with explicit conformance tests; make
  `OVER`, `HDR`, and current-standard commands the primary behavior.

**Exit:** command-level protocol tests cover every state/response branch and
boundary; independently implemented NNTP clients interoperate over cleartext
LAN mode, implicit TLS, STARTTLS, auth, private groups, and compression.

### 6. Streaming feeds, peering, controls, and historical batch ingestion

**References:** RFCs 4644, 5536, 5537, 8315, RFC 1036/1849 historical `rnews`
format, RFC 4155 for mbox only.

- Implement inbound/outbound IHAVE and streaming CHECK/TAKETHIS with
  pipelining, per-article results, duplicate handling, retry/reconnect,
  bounded queues, and correct `Path`, Distribution, wildmat, and age policy.
- Define peer direction, per-group scope, authentication, TLS identity,
  filters, state/health, and feed rejection visibility. Treat all peer
  articles as untrusted content even when the peer is authenticated.
- Support control messages and cancellation with authorization and replay
  handling. Keep group changes under explicit local operator approval.
- Preserve `rnews` only as a documented legacy format; parse byte-count
  framing safely, enforce limits, never execute input as a command, and test
  malformed/truncated/oversized batches. Keep mbox parsing separate.
- Maintain the free/community peer prospect directory as information only;
  update source URLs/dates and mark every endpoint inactive until operator
  agreement and explicit configuration. Never contact operators from this
  work.

**Exit:** two-server feed tests cover duplicate and loop convergence,
selective forwarding, retries, peer outages, backpressure, controls, and
restart recovery; historical batch import is safe and deterministic.

### 7. Built-in SMTP, email/article gateway, and outbound delivery

**References:** RFC 5321/7504, 5322, 6409, 3207, 4954, 8314, 6531/6532,
2045–2049, 2231, 2183, 3282, 6152, 3462/3464/6533.

- Implement the complete agreed SMTP server profile: transaction state,
  commands, replies, extensions, address parsing, DATA/terminators, limits,
  timeouts, concurrency, shutdown, internationalization, and truthful EHLO
  capabilities. Add an explicit standards-traceability decision for every
  advertised extension.
- Separate inbound MX acceptance on 25 from authenticated, protected message
  submission on 465 and 587. SMTP recipients are configured list addresses
  only, except server-admin-originated notices to managed users. Authenticated
  users cannot send user-to-user mail or address arbitrary external recipients.
  Verify the MSA authentication/access policy and prove there is no open relay.
- Implement public-MX and trusted-upstream-only ingress modes. In trusted-only
  mode, explicit IPv4/IPv6/CIDR entries authenticate an upstream MTA to forward
  mail without SMTP AUTH to configured list-address domains only, inspired by
  Postfix `mynetworks`; no remote source is trusted by default. Trust never
  grants arbitrary relay. Test that public-MX mode accepts unlisted sources
  only for configured list addresses, trusted-only mode rejects unlisted sources,
  trusted sources are accepted only for configured list addresses in either mode,
  and outbound recipient delivery is always separate. Keep ingress trust
  separate from the general server IP allowlist. Do not bypass message
  validation, SPF/DKIM/DMARC, spam/malware screening, moderation, or configured
  source controls. Audit list changes and matched ingress decisions; do not
  infer trust from HELO, reverse DNS, or client-supplied forwarding headers.
  On human submission ports require usenexus username/password and authorize
  posts from the authenticated account, not the `From` header alone. A
  configured trusted source may bypass SMTP AUTH only for list-addressed
  ingress; test that the exception cannot authorize other recipients or
  outbound relay. Test outbound direct-MX and relay delivery separately, with
  relay authentication optional.
- Route list-addressed messages through validation, loop detection,
  spam/abuse decisions, moderation, article injection, and delivery exactly
  once. Refuse unaccepted SMTP messages with an in-transaction 4xx/5xx and
  discard their transaction data; never emit a bounce, DSN, NDR, or follow-up
  rejection email. Track post-acceptance delivery failures internally without
  notifying the original poster, and ensure final SMTP responses cannot cause
  duplicate injection on retry.
- Outbound delivery supports direct recipient-domain MX resolution and
  configured relays with no AUTH or configured AUTH. Cover DNS outcomes,
  retry/queue behavior, idempotency, partial recipient failure, TLS policy,
  rate limits, and safe credentials.
- Implement DKIM key import/generation, private-key protection, custom
  selectors per domain/FQDN, and assignment to one domain or explicit sharing
  across multiple domains. Recommend separate per-domain keys by default; show
  exact selector publication guidance, rotate with overlap, sign after list
  transformations, and verify inbound signatures using current algorithm/key
  requirements.
- Implement SPF evaluation, DMARC alignment and policy handling, aggregate
  report generation, and configurable privacy-aware failure reports using RFC
  7208 and RFC 9989/9990/9991. Provide per-domain DNS-record readiness status;
  DNS timeouts remain indeterminate and never count as authentication success.
- Implement a built-in Go spam scoring engine using the official open
  SpamAssassin update format. Verify upstream checksums and signatures, keep a
  last-known-good ruleset, identify its version/freshness, and parse downloaded
  rules as data without executing plugin code. Define and test the supported
  upstream rule grammar in SPEC; incompatible rules make an update fail
  visibly rather than disappearing silently. CGO=0-compatible Go modules may
  be used; a separate filtering daemon is not a product prerequisite.
- Include configurable local rules, per-group thresholds and moderator
  spam/ham feedback. DNSBL providers remain optional: document current terms,
  fail indeterminately on DNS errors, and never block solely on a lookup
  timeout. Preserve scanner findings, rule versions, and moderator actions in
  the audit trail.
- Track transient and permanent delivery failures internally per address/list;
  safely correlate recipient-bound VERP tokens and parse authenticated inbound
  DSNs only to update member delivery health and configured suppression state.
  Never generate DSNs/NDRs/bounces or notify the original poster, and never
  silently delete accounts or memberships.
- Emit RFC 2369/2919 headers accurately. Implement RFC 8058 one-click
  unsubscribe as its exact HTTPS POST flow: scanners following GET links must
  not unsubscribe; only eligible messages with the required valid DKIM
  signature expose the one-click contract.
- Support the specified digest MIME structure and distinct text/plain and
  MIME digest choices after the product policy is finalized.

**Exit:** protocol conformance and hostile-input tests cover SMTP state,
open-relay prevention, SMTPUTF8, TLS/auth policy, SPF/DKIM/DMARC results,
report formats, rule update tampering/staleness/unsupported syntax, SMTP
refusal without generated DSNs/NDRs, safe inbound DSN correlation/parsing,
retries, gateway loops, signatures, post-acceptance delivery-failure tracking,
and one-click unsubscribe.
Inbound messages are not accepted until all durable acceptance work is
committed.

### 8. Discussion lists, subscribers, moderation, and archives

**References:** GNU Mailman 3, Sympa, and mlmmj user/admin documentation and
RFC 2369/2919/8058; map expected behavior by capability, not internal
architecture. Keep the NNTP core and Usenet protocols governed by their RFC
requirements, with mailing-list behavior layered on accepted group messages.

- Complete public, invitation, and operator-controlled membership flows:
  request, confirmation, approval, rejection, unsubscribe, re-subscribe,
  address verification, account closure, and auditable consent history.
  Support multiple verified addresses per account, a preferred identity, and
  per-address/per-list delivery settings without duplicating membership.
- Provide familiar member controls: delivery enabled/disabled, real-time,
  digest (MIME and plain text), no-mail, announcement-only where configured,
  receive-own-posts, preferred address, language, and per-list preferences.
  Define digest thresholds, periodic delivery, ordering, and failure/retry
  behavior; disabling delivery must not silently remove membership.
- Support list-addressed commands and confirmations by email, with
  configurable command help, localized operational messages, safe token
  handling, duplicate-command idempotency, and an equivalent accessible web
  self-service flow.
- Complete list roles and delegation: server admin, organization owner/admin,
  list owner, list moderator, subscriber/member, and public/anonymous access.
  Define who may create lists, manage members, change settings, read private
  archives, approve posts, and act on held messages.
- Implement configurable posting rules for subscribers, non-subscribers,
  authenticated posters, and selected senders/domains. Provide allowed,
  blocked, and moderated sender rules; hold/reject/discard/accept dispositions,
  with SMTP rejects returned synchronously and no bounce messages;
  per-list and emergency moderation; reasons, notifications, appeals, bulk
  decisions, expiry, and audit history.
- Track transient and permanent delivery failures per address/list, including
  bounded VERP correlation and inbound DSN processing, temporary delivery
  suspension, owner-visible diagnostics, recovery and re-enable flows, and
  bounded queue retries. Never generate a DSN/bounce or notify the original
  poster; do not remove members solely because a transient failure occurred.
- Provide list metadata and administration: description, owners, moderators,
  posting and subscription policies, welcome/goodbye/help responses, allowed
  message size/types, header/footer policy, subject tagging, reply behavior,
  rate/recipient limits, and auditable setting changes. Email-copy processing
  must not rewrite the canonical stored Netnews article.
- Complete public/private group index, archive, thread view, feeds, group
  information pages, search, pagination, archive export/deletion controls,
  roster privacy, address-harvesting defenses, retention, and `Archive:`
  header semantics. Keep private archives authorization-equivalent across web
  and NNTP views.
- Provide a documented feature-parity matrix spanning these behaviors and
  the corresponding Mailman, Sympa, and mlmmj capabilities. Optional external
  directory or identity integrations remain explicit operator choices and
  must not be required for first-run list operation.
- Make the integrated workflow materially simpler to operate than assembling
  separate SMTP, news-server, and list-manager services: one setup path,
  coherent configuration and health views, actionable DNS/TLS/delivery
  diagnostics, and sensible list defaults. Optional relays and peers remain
  configurable without becoming installation prerequisites.
- Validate every list behavior through equivalent NNTP, SMTP, email-command,
  web, API, and CLI paths; identity, authorization, dedupe, and audit must be
  consistent across them.

**Exit:** Mailman parity matrix passes for lifecycle, roles, moderation,
digest, privacy, archives, delivery-failure handling, and suppression cases;
each use case works
without JavaScript and on mobile layouts.

### 9. Server-rendered web pages, admin UI, API, GraphQL, and routes

**AI.md:** PARTs 13–17 and 29–31; IDEA route/homepage/page/component inventories.

- For every registered server page and form action, reconcile route method,
  auth, purpose, form fields, paired API route, CSRF/access rules, status,
  redirect, and no-JavaScript behavior with IDEA and the current registries.
- Complete public subscriber, group, article, archive, moderator,
  admin, peer, import, compliance, privacy, organization, and domain pages.
  Make each fully server-rendered and usable without JavaScript.
- Implement the SMTP settings page and CSRF-protected form actions for selecting
  public-MX or trusted-upstream-only ingress, managing trusted IPv4/IPv6/CIDR
  entries, list-recipient restrictions, and the trust audit history. Include
  the daily SMTP report's enablement, schedule, and recipients. Clearly
  distinguish ingress authentication from the general server IP allowlist and
  outbound relay settings.
- Extend the existing admin metrics page at `/server/{admin_path}/metrics`
  with accessible server-rendered mail and service graphs for day, week, month,
  and year ranges; retain the AI.md metrics endpoint status. Verify that charts
  render and date filters work without JavaScript.
- Keep API/OpenAPI/GraphQL/auth schemas, compatibility routes, and route
  inventory in exact sync. Test page/API authorization equivalence and
  private data non-disclosure.
- Meet AI.md accessibility, responsive layout, security-header, theme, form,
  error, localization, and component-catalog contracts on every page/error
  state. Add JavaScript only when IDEA declares a function HTML/CSS cannot
  provide and AI.md permits it.
- Source help/about content from current IDEA/docs and disclose actual
  integration behavior.

**Exit:** route-drift and generated-schema checks pass; browser tests visit
every registered route at required viewports/themes/directions, verify forms,
authorization, no-JS flows, privacy, accessibility, and zero console errors.

### 10. CLI, migration, export, and administrative workflows

**AI.md:** PARTs 7, 8, 33; product migration/import contracts.

- Complete the companion CLI for server/group/member/moderation/peer/article/
  user/org/import/export/audit tasks with correct scope and
  confirmation. Keep any remote-agent capability disabled unless IDEA
  explicitly enables it; do not infer an Agent component from the CLI.
- Complete importers for INN, Mailman 2/3, and mbox. Define
  supported version/format matrix, dry-run, collision mapping, bounded input,
  resumability, per-record errors, safe retry, secret/consent handling, and
  post-import reconciliation.
- Add independent export/backup portability for articles, groups,
  memberships, addresses, templates, and settings
  where product/data protection requirements permit.
- Verify service lifecycle, binary release/update, ownership, and rollback
  against PARTs 24/25/33.

**Exit:** every supported import has fixture-based mapping tests and a
round-trip/retry acceptance scenario; CLI behavior and help are documented
and tested in the required isolated toolchain.

### 11. Required runtime, operations, cluster, and overlay features

**AI.md:** PARTs 18–25, 32; applicable `SPEC.md` multi-listener rules.

- Complete notification delivery, built-in scheduler, GeoIP, metrics,
  health/readiness, backup/restore, self-update, configuration reload,
  privilege separation, graceful shutdown, and supported service managers.
- Persist bounded aggregate mail metrics sufficient for day/week/month/year
  graphs. Generate the native daily SMTP summary at 01:00 in
  `scheduler.timezone`, enabled by default for the server admin; make it
  idempotent by report date and deliver it through the configured outbound
  path with visible status and retry behavior.
- Complete single-node and clustered storage/cache behavior, node enrollment,
  isolation, retries, failover, and durability under peer/mail load.
- Implement required Tor and I2P support and test matrices under PART 32 while
  respecting runtime defaults and no-provider behavior.
- Add opt-in SMTP list-ingress mappings through Tor and I2P, preserving the
  overlay provider's documented port/forwarding model. Keep overlay ingress
  list-only, do not treat proxy loopback as trusted-IP AUTH bypass or as a
  clearnet identity, and test the 25/465/587 recipient and TLS/auth boundaries.
- Ensure per-peer limits, inbound SMTP abuse controls, outbound delivery
  queue limits, message sizes, retention, and disk/connection pressure are
  bounded and operator-visible.

**Exit:** failure/recovery tests cover dependencies unavailable at startup
and runtime, restart, data durability, cluster transition, scheduler retry,
service stop/start, and overlay provider absent/present cases.

### 12. Documentation, localization, security, and release completion

**AI.md:** PARTs 1, 11, 15–17, 26–31, 37 reference-only, FINAL.

- Keep README, MkDocs pages, install/upgrade, configuration, SMTP/NNTP,
  peering, migration, security/privacy, API/OpenAPI/GraphQL,
  CLI/help, and admin screenshots/flows current with the verified product.
- Complete all translations and accessibility for web, admin, CLI, and
  email; ensure screen-reader, keyboard, RTL, contrast, and mobile behavior.
- Complete the security/privacy review for unsubscribe, DMARC, archive privacy,
  peer credentials, account data, data deletion/export, and logs.
- Run the required full verification after integration: `make test` with the
  AI.md 60% coverage gate, `make build` for Linux/macOS/Windows/FreeBSD on
  amd64 and arm64, direct configured lint through the test/lint gate, strict
  documentation build, server-page/browser E2E, Docker basic tier, and
  supported VM/service lifecycle tests. Add purpose-built NNTP/SMTP
  interoperability/conformance suites and repeat on all affected changes.
- Review changed files, current TODO state, and exact commit scope; prepare the
  required `.git/COMMIT_MESS`, commit and push only through the prescribed
  `gitcommit` workflow after gates pass, then resolve real provider CI results.

**Exit:** every AI.md PART 0–36 requirement and applicable FINAL checkpoint is
verified; every IDEA feature has a passing acceptance test and current docs;
no unresolved project gap remains. Any true AI.md ambiguity is recorded in
the external SERVER template issue file, not hidden in project TODOs.

## IDEA-to-plan feature coverage

Every IDEA.md product section has a planned implementation and verification
work package. Phase 0 expands the high-level mapping into one evidence row for
each individual feature, route, field, and behavior declared in IDEA.md; this
table is a traceability map, not a claim that implementation is complete.

| IDEA.md section | Plan coverage |
|-----------------|---------------|
| Project description and variables | Phases 0, 2, 12 |
| Homepage, UI components, and JavaScript features | Phases 0, 9, 12 |
| Product scope and non-goals | Phases 1, 4–8, 11 |
| RFC compliance | Phases 1, 4–7 |
| Free Usenet peering defaults | Phases 0, 6, 12 |
| Operator-facing controls | Phases 7, 8, 11 |
| API routes | Phases 0, 9 |
| Page routes | Phases 0, 9 |
| Roles and permissions | Phases 3, 8–10 |
| Data model and sensitivity | Phases 3, 7, 11 |
| Trust boundaries and external services | Phases 1, 3, 6, 7, 11, 12 |
| Threat model and abuse cases | Phases 3–7, 11, 12 |
| Security decisions and exceptions | Phases 1, 3–7, 11, 12 |
| NNTP operating modes | Phases 5, 6, 11 |
| Organizations | Phases 3, 9–11 |
| Multi-user registration | Phases 3, 8–10 |
| Import and migration commands | Phases 6, 10 |
| CLI capabilities | Phases 10–12 |
| Product email templates | Phases 7, 8, 11, 12 |

## Settled product scope

Usenexus is a Usenet and discussion mailing-list product. Multiple verified
email addresses per subscriber account remain in scope for mailing-list
delivery.

## Completion rule

Do not mark this plan complete on code presence, compilation, or a green unit
test alone. Complete each dependency-ordered work package, verify actual
protocol and user behavior, sync documentation and tracking files, pass all
AI.md gates, and resolve the provider CI result. Then replace this file's
planning text with AI.md's required `# Fully Implemented` completion notice.
