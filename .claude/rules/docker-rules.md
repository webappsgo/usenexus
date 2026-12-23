# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Put the Dockerfile at the repository root or ship build tooling in the runtime image.
- Run as root in the application container.
- Bake secrets, runtime data, or local build artifacts into the image.
- Publish images from a local Makefile command.
- Never run production or development Compose deployments as an AI task; use only the test Compose file through the isolated test workflow.

## CRITICAL - ALWAYS DO
- Keep the Dockerfile at `docker/Dockerfile` and use the specified multi-stage build.
- Keep the required runtime packages and image health contract; run the application with the specified non-root identity.
- Keep `.dockerignore` synchronized with the build context and embedded assets.
- Expose and configure only the ports required by AI.md and SPEC.md overrides.

## Key rules summary
- Build reproducibly with metadata and platform support.
- CI/CD publishes images; local Docker targets build only.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where is the runtime Dockerfile? | `docker/Dockerfile` | PART 27 |
| Which user runs the application? | The specified non-root runtime user | PART 27 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Build context | Project paths available to the image build after `.dockerignore` filtering |

## QUICK REFERENCE
Keep runtime images minimal and static; never bake secrets, data, or local artifacts into the image.

Spec snapshot: AI.md SHA-256 `adcb6235e1bb` (2026-12-23).

For complete details, see AI.md PART 27.
