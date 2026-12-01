# Project Audit

Started: 2026-11-30

## Pass 1: Security
- [ ] Account recovery and auth provider flows required by AI.md PART 11 are incomplete: email verification, external username recovery, LDAP/OIDC/SAML, and server invites are absent from the registered router. Route inventory evidence: `src/server/route_drift_test.go`; run output: `/tmp/webappsgo/usenexus/test.log`.

## Pass 2: Code Quality
- [ ] Windows elevation detection in `src/runtime/privilege_windows.go` returned `false` unconditionally, so administrator startup was misclassified and automatic update installation was skipped. The implementation and a Windows regression test are added; primary verification is pending.

## Pass 3: Logic
- [ ] AI.md PART 11 privacy, security and compliance operations are not implemented: consent history, data export/deletion state, organization security audit, locked accounts, breach and compliance workflows.
- [ ] AI.md PART 14 server-admin user CRUD routes are not registered, despite multi-user being activated by IDEA.md. `src/server/route_drift_test.go` reports the missing detail, update and delete routes.
- [ ] AI.md PART 17 admin routes remain incomplete, including agents, pages, admin profile/token, backup settings, setup, restart, and status operations reported by the route inventory.
- [ ] AI.md PART 18 user/admin notification inbox operations (list, preferences, read, read-all and clear) are not registered.
- [ ] AI.md PART 32 I2P settings/regeneration/restart and Tor restart route operations are absent from the HTTP router.
- [ ] AI.md PART 33 required CLI and agent binary download routes are absent from the router.
- [ ] AI.md PART 34 activated multi-user APIs remain incomplete, including moderation, user invites, user avatar/security, organization membership/token, and server node operations.
- [ ] IDEA.md requires `POST /imports/{format}` and `POST /server/config/reload`; neither is registered.

## Pass 4: Documentation
- [ ] API, admin, installation and ReadTheDocs material still needs a full synchronization pass after the missing features and server pages are implemented.
- [ ] Server pages and API/email responses still contain untranslated strings; locale selection and RTL behavior are not consistently applied across all pages. The embedded locale endpoint itself is implemented.

## Pass 5: Spec Compliance
- [ ] The Makefile test gate fails `TestAPIRouteDriftAgainstAIAndIDEA` with missing routes across IDEA.md and AI.md PARTS 11, 14, 17, 18, 32, 33 and 34. The route inventory test must remain enforced until implementation matches the specs.
- [ ] The test gate has not reached or passed AI.md's required overall coverage threshold of 60%; package coverage output is not a substitute for the total.
- [ ] A PART-by-PART audit of AI.md lines 2566–71423 remains outstanding; confirm each PART against source, server pages, docs, CI, and build/test behavior.

## Pass 6: Code Flow Trace
- [ ] Trace remaining required HTTP route families through authentication, authorization, validation, persistence, audit events, response encoding and documentation after those routes are implemented.

## Completed
- Windows administrator detection now checks the current process token's membership in the built-in Administrators SID. Regression coverage is in `src/runtime/privilege_windows_test.go`; the primary agent must run the project gate and Windows cross-platform verification.
- Removed the stale TODO.AI.md claim that the embedded locale endpoint was missing; remaining i18n work stays tracked there.
