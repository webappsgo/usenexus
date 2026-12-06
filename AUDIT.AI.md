# Project Audit

Started: 2026-12-01
Updated: 2026-12-06

This is a current findings ledger, not a completion claim. AI.md is authoritative;
the open implementation work is tracked in TODO.AI.md. Findings below were
checked against the current source and task verification output. Full PART-by-PART
compliance and code-flow audits remain pending.

## Pass 1: Security

- [ ] PART 11 external authentication parity remains incomplete: LDAP provider
  list/login API operations, native OIDC and SAML request/exchange APIs, signed
  IdP-initiated SAML logout, atomic account-plus-identity creation, linking
  pre-provisioned identities when auto-registration is disabled, complete
  account/role/group/MFA mapping, and local email verification for unverified
  external identities. Browser OIDC/LDAP/SAML flows and local user password
  reset routes exist; do not describe local password reset as absent.
- [ ] PART 11 privacy/security parity remains incomplete: user deletion cannot
  atomically cover split server/user stores or file-backed article bodies;
  organization security audit and broader breach/compliance workflows remain.
  See TODO.AI.md for the known transaction boundary and outstanding flows.

## Pass 2: Code Quality

- [x] The direct `golangci-lint run` gate passed on 2026-12-06 with zero
  findings after correcting unchecked SQL row closes and database query
  selection.
- [x] Windows elevation detection previously misclassified administrators.
  It now checks membership in the built-in Administrators SID and has a
  regression test. The Makefile gate's Windows cross-compilation passed; actual
  Windows execution remains unverified. Retain until the resolving change is
  committed.

## Pass 3: Logic and Correctness

- [ ] PART 34's current schema still defines `users.id` as TEXT while AI.md
  requires INTEGER keys for fresh databases while preserving existing TEXT
  identifiers on upgrades. Schema migration and dependent-record handling
  remain an implementation gap tracked in TODO.AI.md, not an AI.md conflict.
- [ ] PART 34 regular-user custom-role configuration/authorization and full
  cluster bootstrap, shared cache, heartbeat, telemetry, and self-removal remain
  incomplete. Node records, join-token storage, admin APIs, and server-rendered
  node pages exist.
- [ ] PART 18 notification producers and real-time delivery remain incomplete
  for login/MFA/recovery, suspension/session, update/database/disk/Tor events,
  and WebSocket delivery. Existing notification centers, preferences, several
  producers, and retention cleanup are implemented; remaining gaps are in
  TODO.AI.md.
- [ ] PART 33 agent-binary distribution routes remain absent. CLI autodiscovery
  and checksum-verified CLI binary delivery are registered; release policy and
  verification work remains in TODO.AI.md.

## Pass 4: Documentation Completeness

- [ ] API/OpenAPI, admin, installation, integrations, README, and ReadTheDocs
  content still need a final synchronization after feature work. The current
  docs include explicit feature limitations; verify each against the final
  implementation before declaring them current.
- [ ] Server-page, API, and email localization and RTL behavior are incomplete.
  The locale endpoint exists, but remaining strings and page rendering still
  need parity review.
- [ ] The full CSS/page design-system audit and responsive browser verification
  remain open in TODO.AI.md.

## Pass 5: Spec Compliance and Verification

- [ ] AI.md's canonical database configuration is `server.database.*` (PART 5,
  lines 7033, 8251, 8616, 8713, and 8764). New defaults, setup writes, runtime
  decoding, and `docs/configuration.md` use the canonical nested shape. Legacy
  root keys still load in memory with a warning but are not transactionally
  backed up or rewritten to disk; complete that migration as tracked in
  TODO.AI.md.
- [ ] AI.md 2026-12-04 adds the remote SQLite mirror, offline write journal,
  degraded health/notifications, cluster API key, and automated join flow.
  These are not implemented in `src/server/store`, `src/runtime`, or the
  cluster API. Existing Config Sync and audit mirroring do not satisfy the
  application database mirror contract; see TODO.AI.md.
- [ ] Startup still returns the `store.Open` error from `src/runtime/runtime.go`
  before creating listeners, so an unavailable database cannot leave the
  maintenance listener and health endpoint running as AI.md PART 8 requires.
  The remote-mirror start behavior is also absent.
- [ ] PART 22 restore is not implemented end to end. An offline CLI restore
  command now performs authorization, typed confirmation, archive/password
  verification, configuration and SQLite validation, operator-token preservation,
  external TLS path rewriting, local `app_secrets` import with rollback, and
  staged file application with rollback on write failures. Complete file-tree
  replacement, remote-database semantics, restore audit events, WebUI/API
  restore, maintenance mode, scheduler/writer shutdown, and in-place restart
  remain open in TODO.AI.md.
- [ ] Route/API/OpenAPI inventory parity remains an open project task. The
  2026-12-02 gate passed `TestAPIRouteDriftAgainstAIAndIDEA` and
  `TestValidateAdminRootRoutesRejectsUndeclaredSections`; router construction
  now validates registered admin root children. Continue reconciling remaining
  AI.md and IDEA.md route behavior and OpenAPI contracts.
- [x] The required overall test coverage threshold is at least 60%. The full
  2026-12-06 Makefile test gate passed at 61.1% coverage, including static
  analysis, vulnerability scanning, Windows runtime compilation, every Go
  package test, and Docker integration. Tor became healthy; optional I2P
  bootstrap remained unavailable and its health contract passed.
- [ ] PART 11 remote-log configuration, validation, secret loading, and config
  documentation and the canonical ASCII local file writer are present.
  Application/access/error/security/debug routing, JSON/text and access/security
  formats, rotation/retention, local configured-secret redaction, bounded async
  remote delivery, remote redaction, Loki status/batching, RFC 5424 syslog,
  dropped-event metrics, and referenced TLS backup/staging extraction are
  implemented. Broader event-class and remote retry verification remains.
- [ ] Cross-platform Makefile build, Docker image build and health probe, strict
  MkDocs build, and full Makefile test gate passed on 2026-12-06. The full
  browser E2E suite passed in 479 seconds, including public-only offline replay
  and recovery. A follow-up installed-mode update approval browser test also
  passed and verifies the waiting prompt, `SKIP_WAITING`, and one reload. Run
  the full browser suite again after the remaining AI.md work. CI workflow
  verification remains outstanding.
- [ ] Complete the exhaustive PART-by-PART AI.md review and implement every
  remaining mandatory or activated product requirement. TODO.AI.md is the
  current implementation backlog.

## Pass 6: Code Flow Trace

- [ ] Trace each remaining required route through authentication,
  authorization, validation, persistence, audit logging, response encoding,
  OpenAPI, IDEA.md, and user documentation after implementation.

## Completed Findings (retain until committed)

- Windows administrator detection was corrected and regression-covered; see
  Pass 2. Primary-session Windows cross-compilation passed in the Makefile gate.
- The Makefile build produced server and CLI binaries for Linux, macOS, Windows,
  and FreeBSD on 2026-12-02. Strict MkDocs build passed after CLI documentation
  changes.
- Manual updater installation now rejects symlink/non-regular targets and
  requires executable and install-directory ownership by the effective user;
  Unix additionally requires owner-write permission. Regression coverage confirms
  rejection occurs before downloads and leaves the symlink target unchanged.
- CLI update audit records are now printed to stderr and report file, encoding,
  and completion-marker failures there; the regression test passed in the latest
  Makefile test run.
- Successful scheduled and manual update checks now upsert `update_check_state`;
  the server status command reports the persisted result only when it is fresh
  and matches the running version. Store upsert/read regression tests pass.
- `update_available`, `update_staged`, and `update_failed` now create admin
  notices and use their embedded email templates for opted-in admins. Regression
  coverage verifies release versions, channel, and failed-event severity.
- Administrator token expiry and last-used timestamps now use the selected
  locale's date-time formatter; the Arabic rendering regression test passes.
- Remote log configuration and credentials are validated and loaded from
  `secrets.yml`. Application slog and audit-writer records use bounded
  asynchronous Loki or RFC 5424 syslog queues, with credential redaction, live
  Loki status, and a Prometheus dropped-event counter. Access logging, ASCII
  local files with rotation/retention and configured-secret redaction, and
  referenced TLS backup/staging extraction are implemented and regression
  covered; full remote delivery-state verification remains open.
- Audit files now default to `0600` with `0700` user-mode log directories;
  Linux system mode supports an existing configured group, `2750` setgid log
  directories, `0640` audit files, and secure fallback. Platform parity remains
  open in TODO.AI.md.
- Per-account lockout is implemented with configurable thresholds, persistent
  failure state, admin lock listing/unlock, and tests in `src/config`,
  `src/server`, and `src/server/store`.
- Local user password reset, forced password changes, password history checks,
  and administrator/user ordinary password changes are implemented. A store
  regression test verifies reset history and single-use behavior; the latest
  full Makefile test gate passed its overall coverage requirement.
- Admin router construction now validates registered versioned API and web
  root sections against the fixed/project section set; tests reject undeclared
  children and accept declared sections and admin profiles.
- Updater redirect validation now wraps caller-provided HTTP clients so custom
  redirect handlers cannot bypass the trusted-host or redirect-count checks;
  regression tests cover both guards.
