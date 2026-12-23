# Multi-User, Organization, and Custom-Domain Rules (PART 34, 35, 36)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- PARTs 34–36 are activated as REQUIRED here because SPEC.md declares all three required.
- Partially implement an activated multi-user, organization, or custom-domain feature.
- Treat client-supplied identity, role, domain, or ownership claims as authoritative.

## CRITICAL - ALWAYS DO
- Implement all three activated PARTs completely and follow their security models.
- Enforce scoped ownership, roles, authorization, and audit requirements on every route.
- Validate custom domains and certificate operations using the prescribed controls.
- Keep all user, organization, and custom-domain routes, APIs, persistence, authorization, and documentation synchronized.

## Key rules summary
- SPEC.md activates PARTs 34, 35, and 36 as REQUIRED; each entire PART is mandatory.
- Implement every account, organization, and custom-domain requirement in those PARTs completely.
- Keep the public and administrator route surfaces, APIs, persisted settings, and documentation aligned.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Who activates PARTs 34–36? | SPEC.md only | PART 0, 34–36 |
| What is the current project activation? | PARTs 34, 35, and 36 are REQUIRED | SPEC.md § Optional parts |
| What happens after activation? | The complete PART becomes mandatory | PART 34–36 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Activated optional PART | A capability declared by SPEC.md and therefore required in full |

## QUICK REFERENCE
SPEC.md activates PARTs 34–36 as REQUIRED. Enforce ownership and roles on every route and keep docs/API behavior synchronized.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 34, 35, 36.
