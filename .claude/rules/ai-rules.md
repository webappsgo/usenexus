# AI Rules (PART 0, 1, 37)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Modify AI.md or guess when requirements are unclear.
- Edit before reading the relevant source file and AI.md PART.
- Add unrequested behavior, placeholders, stubs, or TODO comments.
- Claim a check passed without observing its output.

## CRITICAL - ALWAYS DO
- Treat AI.md as read-only source of implementation rules; SPEC.md overrides only where explicit.
- Treat IDEA.md as product behavior and keep it synchronized with implementation.
- Search for existing code and documentation before adding new artifacts.
- Inventory every synonym, path, number, limit, and rule word across code, tests, docs, configuration, locales, templates, examples, CI, Makefiles, IDEA, TODO, and rule sheets before changing a topic; read each hit, classify it, update every statement, then search again.
- Verify every named file, key, route, role, command, owner, transaction, and step order against its definition, including failure behavior between dependent steps.
- Return to the original section after following a cross-reference.
- Keep user-facing documentation consistent with current behavior.
- Read each requested AI.md PART in bounded sections; do not assume code, docs, or tracking files are authoritative.
- Record unresolved project work in TODO.AI.md; report AI.md defects only in `~/Projects/github/claudemgr/TODO.TEMPLATES.md`. Never put AI.md defects in TODO.AI.md.
- Keep server-rendered pages fully usable without JavaScript and make the web UI responsive.
- Declare every project-specific JavaScript feature in IDEA.md with its file, page/component, user action, and reason HTML/CSS cannot perform it; use `No project-defined JavaScript.` when none exist.

## Key rules summary
- **AI.md and IDEA.md** are implementation baseline and product plan, respectively; never substitute code or tracking files for them.
- Refresh every rule sheet when AI.md is newer; include the required sections below.
- CGO stays disabled; new password hashes use Argon2id; the server renders pages with Go templates.
- The required client CLI is `{project_name}-cli`; Dockerfile belongs at `docker/Dockerfile`.
- Premium features and external cron are prohibited; use the built-in scheduler.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Where do implementation details live? | AI.md; IDEA.md remains the product WHAT | PART 0 |
| What happens when a rule sheet is older than AI.md? | Refresh all rule sheets | PART 0, Session Initialization |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Source of truth | AI.md for implementation rules; IDEA.md for product scope |
| Rule sheet | A compact, auto-loaded summary of its assigned AI.md PARTs |

## QUICK REFERENCE
Before each change, read the complete relevant PART and follow its references. Track project work in TODO.AI.md; record AI.md defects only in `~/Projects/github/claudemgr/TODO.TEMPLATES.md`.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 0, 1, 37.
