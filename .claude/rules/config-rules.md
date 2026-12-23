# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Guess configuration keys, defaults, or precedence.
- Log secret values or accept invalid values silently.
- Let a mode bypass required security, validation, or lifecycle behavior.
- Put feature configuration below `server.*`; that section is only for process identity and address.

## CRITICAL - ALWAYS DO
- Follow the canonical top-level configuration sections and exact key names, types, defaults, and validation.
- Resolve built-in defaults, `server.yml`, ordered `server.d/` files, generated cluster settings, secrets, every-start environment variables, then flags.
- Keep application modes explicit and apply their documented feature matrix.
- Normalize and validate every path and input before use. Warn once and fall through to the next lower configuration layer for invalid values unless the key has an explicit startup-failure contract.
- Let an invalid file value fall through to the next lower layer with one safe warning; a malformed `server.yml` or `secrets.yml` is handled by its explicit startup contract.
- Keep recovery lifecycle state only in the setup marker; credentials recovery preserves it through idempotent steps, while MFA reset is a separate explicitly confirmed scope.

## Key rules summary
- Config files are YAML; secrets use the specified redaction and encryption paths.
- `server.*` contains process identity and address; database, cache, logs, users, notifications, security, and feature settings each use their own top-level section.
- Drop-ins overlay `server.yml` in deterministic order, and secrets use the same canonical key paths.
- Defaults and documented legacy migrations are deterministic, preserve comments, and keep byte-for-byte backups where specified.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which setting can require regular-user MFA? | `user.auth.require_2fa` | PART 5, Configuration Key Reference |
| Can a mode disable required auth? | No | PART 6, Application Modes |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Canonical key | The current documented configuration path |
| Drop-in | A deterministic overlay file applied after the base configuration |

## QUICK REFERENCE
Preserve valid siblings on invalid configuration, warn safely, and fall through according to the specified precedence.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 5, 6, 12.
