# Service Rules (PART 24, 25)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Change host users, groups, permissions, or service state outside the prescribed service operation.
- Run privileged operations before validating paths, ownership, and authorization.
- Assume a particular init system or service manager exists.

## CRITICAL - ALWAYS DO
- Drop privileges to the dedicated service account after privileged setup.
- Keep service install, update, restart, and removal behavior platform-specific and safe.
- Preserve user data by default; removing a service does not delete application data.
- Support each specified platform service manager; discover the active runit/s6 scan directory instead of assuming a conventional path.
- Match update execution to the active service identity and apply platform-specific readiness, finalization, and rollback supervision.

## Key rules summary
- Service lifecycle operations are explicit, idempotent, and auditable.
- Filesystem ownership and runtime directories follow the OS-specific path rules.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How is a runit service enabled? | Link `/etc/sv/{internal_name}` into the active runsvdir scan directory and wait for `supervise/ok` | PART 24, runit |
| May service removal delete user data? | No, unless the exact destructive action is explicitly requested | PART 24 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Scandir | Active runsvdir service scan directory |
| Service account | Dedicated unprivileged identity used by the application process |

## QUICK REFERENCE
Discover the running runsvdir scan directory; do not assume `/var/service`. Use `sv` operations against the discovered path and preserve service data.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 24, 25.
