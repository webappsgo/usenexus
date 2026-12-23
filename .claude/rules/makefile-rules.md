# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Add Makefile targets beyond the six specified targets.
- Make a local Makefile target publish, tag, or push releases.
- Put CI-only jobs behind new Makefile targets.

## CRITICAL - ALWAYS DO
- Keep `help` as the default target; support `build`, `test`, `release`, `docker`, and `clean`.
- Build static binaries for all required platforms in the specified output directories.
- `make test` runs Phase 1 toolchain checks and the Phase 2 Docker basic binary tier; Incus, VM, and browser E2E tiers are explicitly run separately.
- Keep release artifacts local; CI/CD performs publishing.
- Run the build helper only from the `make build` target; keep CI workflows independent of Makefile targets.

## Key rules summary
- Build/test runtime artifacts use project-scoped OS temp directories where applicable.
- `clean` removes only the specified build output directories.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What is the default Make target? | `help` | PART 26 |
| May a local target publish a release? | No | PART 26 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Project-scoped temp directory | OS temporary root partitioned by project organization/name |

## QUICK REFERENCE
Keep exactly the specified targets; isolate outputs and make clean behavior narrow and predictable.

Spec snapshot: AI.md SHA-256 `adcb6235e1bb` (2026-12-23).

For complete details, see AI.md PART 26.
