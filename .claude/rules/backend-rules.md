# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Leak secrets, credentials, tokens, or sensitive user data in logs or errors.
- Build SQL from untrusted input or ignore database ownership and transaction rules.
- Treat cache state as authoritative data.
- Make Tor or I2P required for normal server operation.

## CRITICAL - ALWAYS DO
- Use typed errors, stable API errors, bounded caches, and documented timeouts.
- Apply migrations safely and preserve transactional consistency.
- Enforce authentication, authorization, CSRF, input validation, and secure headers.
- Hash or encrypt secrets as specified; redact them from all logs and outputs.
- Support the required Tor and I2P lifecycle and run without their daemons when unavailable.

## Key rules summary
- Use SQLite by default. Cluster mode requires PostgreSQL, MySQL/MariaDB, or MSSQL plus Valkey/Redis; libSQL is single-instance only. Parameterize queries; never use `SELECT *` in application code.
- Keep `srv_secrets` and `privacy_cleanup_outbox` in their specified database ownership and deletion lifecycle; store no raw API/session tokens or passwords.
- Security controls are defense-in-depth and fail according to the specified policy.
- Overlay services are supervised, bounded, and shut down gracefully.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| What satisfies required MFA? | A verified TOTP secret or a registered passkey | PART 11, Multi-Factor Authentication |
| Can recovery keys alone satisfy MFA? | No | PART 11, While MFA Is Required |
| What RP ID does a passkey use? | Host of the resolved request URL; IP literals cannot start a ceremony | PART 11, Passkeys |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Required MFA | Per-account login requirement configured for admins or regular users |
| RP ID | WebAuthn relying-party host bound to a credential |

## QUICK REFERENCE
When MFA is required, block ordinary session/token requests without an enrolled factor, but allow enrollment, acknowledgement, reauthentication, CSRF refresh, and logout. Never log secrets.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 9, 10, 11, 32.
