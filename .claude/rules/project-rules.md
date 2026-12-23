# Project Rules (PART 2, 3, 4)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Add unlisted root files or alter license/attribution without the required authority.
- Store runtime data, credentials, or generated build/test artifacts as source files.
- Hardcode host-specific filesystem paths.
- Override an unknown dependency license by guess; replace or remove dependencies with unestablished terms.

## CRITICAL - ALWAYS DO
- Follow the project structure and required file inventory in AI.md.
- Use the path resolver and OS-specific locations defined by the specification.
- Keep LICENSE.md, README attribution, and dependency licenses consistent.
- Build and test Go code with `casjaysdev/go:latest` and `CGO_ENABLED=0`; support Linux, macOS, Windows, and FreeBSD on amd64 and arm64.
- Keep Linux system config, data, cache, logs, and backups in their distinct specified roots; honor native paths on other supported operating systems.

## Key rules summary
- Project source and documentation stay in their prescribed locations; runtime data, caches, and generated artifacts stay outside the checkout. The project license is MIT, and every shipped dependency license is attributed.
- Runtime, cache, config, data, and log paths are distinct and platform-aware.
- Attribute every shipped dependency; reviewed license overrides require a maintainer note and an identified upstream license file.
- Keep project-specific product definition in IDEA.md.
- Keep implementation rules in the read-only AI.md copy and project-specific overrides or optional PART activations in SPEC.md.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which file defines product behavior? | IDEA.md, within AI.md baseline | PART 0 |
| May password inputs be trimmed? | No; reject leading or trailing whitespace | PART 3, Password Hashing |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| `{internal_name}` | Stable runtime identifier used for OS paths and service names |
| Password input | An HTML password control or request-model field explicitly tagged `secret` |

## QUICK REFERENCE
Trim ordinary text inputs before processing. Validate secret-tagged password inputs without altering them; reject surrounding whitespace.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 2, 3, 4.
