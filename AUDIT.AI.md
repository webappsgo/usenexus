# Project Audit

Started: 2026-11-30

## Pass 1: Security
- [ ] AI.md PART 11 authentication remains partial: local password recovery and local email-verification delivery for unverified external identities are incomplete; native LDAP/OIDC/SAML APIs, IdP-initiated SAML logout, atomic identity/account creation, and complete provider account/role/MFA mapping remain outstanding. Browser OIDC/LDAP/SAML routes, browser-bound OIDC state, external username confirmation, shared MFA challenge, admin-group revalidation, and user-invite routes are implemented. User registration, reset, activation, and invite API contracts passed the latest full test run; web-session refresh now rotates the cookie token atomically and rejects replay.

## Pass 2: Code Quality
- [x] Windows elevation detection in `src/runtime/privilege_windows.go` returned `false` unconditionally, so administrator startup was misclassified and automatic update installation was skipped. It now checks membership in the built-in Administrators SID and has a regression test. Windows execution remains unverified; primary-session cross-compilation passed.

## Pass 3: Logic
- [ ] AI.md PART 11 privacy, security and compliance operations are incomplete: consent history, account updates, cookie-snapshot import, owner-FK export, deletion requests, request audit events, and shared-database deletion are implemented but await primary-session verification. Coordinated deletion across split stores and file-backed article cleanup, organization security audit, locked accounts, breach, and remaining compliance workflows are outstanding.
- [ ] AI.md PART 14 server-admin user creation, moderation detail, update, and deletion routes remain incomplete despite multi-user being activated by IDEA.md. The paginated user-list route is now registered and tested. The existing users table uses TEXT primary keys while AI.md defines INTEGER keys, so migrate users and dependent records before activation/moderation persistence.
- [ ] AI.md PART 17 admin routes remain incomplete, including agents, pages, admin profile editing/password, restart, and SSL renewal operations reported by the route inventory. Admin status/statistics, self-profile/token, and administrator lifecycle APIs are implemented; lifecycle requires a reason, prevents disabling the final active administrator, revokes credentials, and has passing focused tests. Backup pages/APIs, network and maintenance pages, node pages, and user invite page/API are implemented and passed the latest full test run where covered.
- [ ] AI.md PART 18 notification parity is incomplete: both centers, owner-scoped read/read-all/clear APIs, regular-user and admin channel preferences, daily retention cleanup, and producers for profile/password/TOTP/token, SSL expiry/failure, backups, and scheduler failures are implemented but await primary-session verification. Login/recovery/suspension/session, update/database/disk/Tor producers, real-time delivery, and complete admin preference behavior remain outstanding.
- [ ] AI.md PART 32 I2P settings/regeneration/restart and Tor restart route operations are absent from the HTTP router.
- [ ] AI.md PART 33 agent binary downloads are absent; CLI autodiscovery and checksum-verified binary download routes are now registered. Verify release audit/configuration and finish agent distribution.
- [ ] AI.md PART 34 activated multi-user APIs remain incomplete, including moderation, user avatar/security, organization membership/token, and full cluster bootstrap/heartbeat operations. User invite and node management routes are now registered but await primary-session verification.
- [ ] IDEA.md's `POST /imports/{format}` and `POST /server/config/reload` routes are registered; verify handler behavior, authentication, OpenAPI parity, and documentation.

## Pass 4: Documentation
- [x] README API examples used `official_site` as the server endpoint. They now show route paths and a `https://YOUR_SERVER` example as required by AI.md's explicit URL Standards rule. The template also contains conflicting URL instructions; this has been reported for TODO.SERVER tracking.
- [x] README production deployment instructions omitted concrete Docker Compose, binary and service-manager steps. Added instructions using the repository Compose file, the documented binary flags, and the implemented `--service install` command.
- [ ] API, admin, installation and ReadTheDocs material still needs a full synchronization pass after the missing features and server pages are implemented.
- [ ] Server pages and API/email responses still contain untranslated strings; locale selection and RTL behavior are not consistently applied across all pages. The embedded locale endpoint itself is implemented.

## Pass 5: Spec Compliance
- [ ] The latest Makefile test gate fails `TestAPIRouteDriftAgainstAIAndIDEA` with missing routes across IDEA.md and AI.md PARTS 11, 17, 34 and 35, plus registered routes absent from the documented inventory. The route inventory test must remain enforced until implementation matches the specs. Admin lifecycle regression tests now pass.
- [ ] The latest complete Makefile test run passed the auth registration/reset/activation/invite, session-refresh, and administrator lifecycle tests; the gate remains failed at `TestAPIRouteDriftAgainstAIAndIDEA`, with missing and unlisted routes across AI.md PARTS 11, 17, 34 and 35 plus IDEA.md. Exact latest output: `/root/.local/tmp/webappsgo/gospool/runs/admin-lifecycle-test2.log`.
- [ ] The test gate has not reached or passed AI.md's required overall coverage threshold of 60%; package coverage output is not a substitute for the total.
- [ ] A PART-by-PART audit of AI.md lines 2566–71423 remains outstanding; confirm each PART against source, server pages, docs, CI, and build/test behavior.

## Pass 6: Code Flow Trace
- [ ] Trace remaining required HTTP route families through authentication, authorization, validation, persistence, audit events, response encoding and documentation after those routes are implemented.

## Completed
- Windows administrator detection now checks the current process token's membership in the built-in Administrators SID. Regression coverage is in `src/runtime/privilege_windows_test.go`; the primary agent must run the project gate and Windows cross-platform verification.
- Removed the stale TODO.AI.md claim that the embedded locale endpoint was missing; remaining i18n work stays tracked there.
