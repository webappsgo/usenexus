# Project Audit

Started: 2026-12-01
Updated: 2026-12-02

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

- [x] Windows elevation detection previously misclassified administrators.
  It now checks membership in the built-in Administrators SID and has a
  regression test. The Makefile gate's Windows cross-compilation passed; actual
  Windows execution remains unverified. Retain until the resolving change is
  committed.

## Pass 3: Logic and Correctness

- [ ] PART 34's current schema still defines `users.id` as TEXT while AI.md
  requires INTEGER keys. Migration and dependent-record preservation remain
  open; the AI.md key-preservation conflict is recorded in the external
  TODO.SERVER.md.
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

- [ ] PART 22 restore is not implemented end to end. Archive verification,
  incremental merge, configured limits, and staging extraction exist, but the
  maintenance CLI has no restore operation and there is no authorization,
  confirmation, password recovery, transactional live-file/database apply,
  online maintenance/restart flow, WebUI, or restore API. See TODO.AI.md.
- [ ] Route/API/OpenAPI inventory parity remains an open project task. The
  2026-12-02 gate passed `TestAPIRouteDriftAgainstAIAndIDEA` and
  `TestValidateAdminRootRoutesRejectsUndeclaredSections`; router construction
  now validates registered admin root children. Continue reconciling remaining
  AI.md and IDEA.md route behavior and OpenAPI contracts.
- [ ] The required overall test coverage threshold is at least 60%. The last
  complete Makefile gate on 2026-12-02 passed static, security, and package
  tests but reported 53.8% total coverage. All package tests passed; the gate
  remains failed solely because overall coverage is below the 60% threshold.
- [ ] PART 11 remote-log configuration, validation, secret loading, and config
  documentation are present. Bounded async application slog and audit-writer
  delivery, security-entry classification, redaction, Loki batching/status,
  RFC 5424 syslog, dropped-event metrics, referenced TLS-file backup/restore,
  and HTTP access records are implemented. Canonical local log files remain open.
- [ ] Cross-platform build and strict MkDocs passed earlier on 2026-12-02;
  rerun both after the current source and documentation changes. The latest
  full Makefile test run passed static/security checks and all package tests,
  but coverage is 53.8%, below the required 60%. Container, CI workflow, and
  browser checks remain to be verified.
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
  Loki status, and a Prometheus dropped-event counter; transport and audit
  regression tests pass. Access logging, local log files, and referenced TLS
  backup/restore remain open.
- Per-account lockout is implemented with configurable thresholds, persistent
  failure state, admin lock listing/unlock, and tests in `src/config`,
  `src/server`, and `src/server/store`.
- Local user password reset, forced password changes, password history checks,
  and administrator/user ordinary password changes are implemented. A store
  regression test verifies reset history and single-use behavior; the full gate
  has not passed its overall coverage requirement.
- Admin router construction now validates registered versioned API and web
  root sections against the fixed/project section set; tests reject undeclared
  children and accept declared sections and admin profiles.
- Updater redirect validation now wraps caller-provided HTTP clients so custom
  redirect handlers cannot bypass the trusted-host or redirect-count checks;
  regression tests cover both guards.
