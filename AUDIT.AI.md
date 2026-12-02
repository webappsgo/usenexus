# Project Audit

Started: 2026-12-01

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

- [ ] Route/API/OpenAPI inventory parity remains an open project task. Do not
  reuse the old claim that a recent route-drift failure is the current gate
  result: the latest run's complete diagnostic was not retained. Re-run the
  project gate after route alignment and inspect the full result.
- [ ] The required overall test coverage threshold is at least 60%. The last
  complete coverage result available to this audit was 46.6%; a later full
  Makefile test run reached package tests, including the new password-reset
  history test, but the complete summary was truncated. Coverage is therefore
  unverified and must not be reported as passing.
- [ ] Build, lint, container, CI workflow, documentation, and browser checks
  have not all been verified in the primary session. The required command is
  the project Makefile gate in the maintained Go container; see project rules.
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
- Per-account lockout is implemented with configurable thresholds, persistent
  failure state, admin lock listing/unlock, and tests in `src/config`,
  `src/server`, and `src/server/store`.
- Local user password reset, forced password changes, password history checks,
  and administrator/user ordinary password changes are implemented. A store
  regression test verifies reset history and single-use behavior; the full gate
  has not passed its overall coverage requirement.
