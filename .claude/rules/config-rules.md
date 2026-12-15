# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Guess configuration keys, defaults, or precedence.
- Log secret values or accept invalid values silently.
- Let a mode bypass required security, validation, or lifecycle behavior.
- Put feature configuration below `server.*`; that section is only for process identity and address.

## CRITICAL - ALWAYS DO
- Follow the canonical top-level configuration sections and exact key names, types, defaults, and validation.
- Resolve configuration in the specified file, environment, and flag order.
- Keep application modes explicit and apply their documented feature matrix.
- Validate configuration at startup and report safe, actionable errors.
- Let an invalid file value fall through to the next lower layer with one safe warning; a malformed `server.yml` or `secrets.yml` is handled by its explicit startup contract.

## Key rules summary
- Config files are YAML; secrets use the specified redaction and encryption paths.
- `server.*` contains process identity and address; database, cache, logs, users, notifications, security, and feature settings each use their own top-level section.
- Drop-ins overlay `server.yml` in deterministic order, and secrets use the same canonical key paths.
- Defaults and documented legacy migrations are deterministic and preserve the source layer.

For complete details, see AI.md PART 5, 6, 12.
