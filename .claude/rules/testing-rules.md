# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Put test databases, logs, runtime files, or generated outputs in the source tree.
- Run host-affecting tests directly on the host.
- Claim coverage, accessibility, or documentation checks without running them.
- Ship untranslated or inaccessible user-facing text and controls.

## CRITICAL - ALWAYS DO
- Run tests and direct lint commands through the required gate wrapper and project Makefile.
- Use project-scoped OS temporary directories and clean up task-owned artifacts.
- Test authentication, authorization, CSRF, no-JavaScript behavior, and critical failure paths.
- Keep `docs/` limited to MkDocs operator/user/integrator content; document shipped browser, admin, API, config, and enabled integration surfaces. Generated OpenAPI/GraphQL output does not replace prose docs.
- Phase 1 is `make test`; Phase 2 binary validation is manual, with Docker basic and Incus, VM, and browser E2E tiers explicit.
- Keep locale catalogs in parity when user-facing translation keys change; test rendered text and missing-key behavior.

## Key rules summary
- Use containers or VMs for tests that affect host services, networking, or privileges.
- Internationalization and accessibility are implementation requirements, not polish.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where do language toolchains run? | In the required isolated container or VM | PART 29 |
| What coverage is required? | The project threshold specified in AI.md | PART 29 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| No-JavaScript test | Browser verification that server-rendered routes and forms work without scripts |
| Strict docs build | Documentation build that treats warnings as errors |

## QUICK REFERENCE
Verify behavior, negative boundaries, supported platforms, locales, accessibility, and documentation; report only observed results.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 29, 30, 31.
