# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Enable CGO or introduce runtime dependencies outside the documented exceptions.
- Change CLI flag names, exit codes, or output contracts without specification support.
- Leave a documented CLI operation unsupported.

## CRITICAL - ALWAYS DO
- Build static binaries with the required names, metadata, and linker settings.
- Implement the server CLI, maintenance operations, and shell integrations as specified.
- Keep the required client CLI in parity with supported server operations.
- Include help, version, status, and errors in their specified output formats; display the actual renamed executable name where required.
- Keep update checks on the configured branch and preserve the specified update privilege, origin, redirect, and re-execution checks.

## Key rules summary
- Cross-build Linux, macOS, Windows, and FreeBSD for amd64 and arm64 with `CGO_ENABLED=0`; keep output under `$PROJECT_TMP_DIR/go/bin/` or `go/release/`.
- Runtime behavior belongs in the server binary; the CLI is an API client.
- Keep completions and CLI documentation synchronized with commands.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What does non-TTY startup output use? | Plain responsive lines, never an ASCII box | PART 7, Startup Banner |
| Where does the client perform server work? | It calls the server API; server behavior stays in the server binary | PART 8, 33 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Static binary | A supported platform build with CGO disabled |
| Non-TTY | Output not attached to an interactive terminal |

## QUICK REFERENCE
Keep flags, exit codes, machine-readable output, help, completions, and docs in parity; honor `NO_COLOR`, `TERM=dumb`, TTY capability, and explicit CLI overrides.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 7, 8, 33.
