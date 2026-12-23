# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Publish from untrusted pull requests or bypass required checks.
- Store credentials in workflow files or print secret values.
- Use mutable third-party actions without the specified pinning.

## CRITICAL - ALWAYS DO
- Maintain GitHub Actions, Gitea Actions, Forgejo Actions, GitLab CI, and Jenkins with equivalent build, test, security, release, and image behavior.
- Pin actions and external tools to verified immutable revisions.
- Run Go toolchain work in `casjaysdev/go:latest`; workflows use explicit commands, never Makefile targets or inline tool installation.
- Restrict publishing to prescribed trusted events; verify real provider CI after every push and fix failures.
- Verify pinned action maintenance, runner runtime support, and upstream changes whenever a pinned SHA changes.

## Key rules summary
- CI workflows are provider-native and do not add Makefile targets.
- Preserve workflow parity and keep documented checks runnable locally.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Should CI use Makefile targets? | No; workflows run prescribed CI jobs directly | PART 28 |
| How are third-party actions pinned? | Verified immutable revisions | PART 28 |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Trusted event | A release-triggering event explicitly allowed by the workflow contract |

## QUICK REFERENCE
Keep provider workflows consistent, isolated, and secret-safe; publish only from trusted events.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 28.
