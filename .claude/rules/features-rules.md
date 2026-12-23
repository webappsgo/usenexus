# Feature Rules (PART 18, 19, 20, 21, 22, 23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Send notifications outside the configured provider, retry, and privacy rules.
- Use an external cron service instead of the built-in scheduler.
- Trust GeoIP data as a security boundary when lookup is unavailable.
- Expose metrics without the required access controls or labels.
- Restore unverified archives or update from untrusted release artifacts.

## CRITICAL - ALWAYS DO
- Render and deliver every configured notification through the standard channel pipeline.
- Run scheduled tasks with persistence, locking, bounded retries, and history.
- Treat GeoIP as a deny-only risk signal; never block private/internal addresses or use a lookup as authentication.
- Provide Prometheus exposition, Grafana dashboard JSON, and read-only Loki status; keep access protected and metrics bounded and low-cardinality.
- Verify backup manifests, checksums, paths, encryption, and restore preconditions.
- Verify signed update metadata and checksums before replacing a binary.
- Use configured SMTP profiles and require TLS plus SMTP AUTH on submission listeners; keep inbound MX behavior distinct from outbound direct or relay delivery.
- Gate one-click unsubscribe headers on an active valid DKIM signature covering both unsubscribe headers.

## Key rules summary
- Email templates use the documented variable syntax and embedded defaults.
- Backup and update operations are atomic, auditable, and recoverable.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| How often may a repeating task failure email? | At failure start, then no more than once per 24 hours per task | PART 19, Scheduler |
| What replaces an unset template variable? | `n/a`; literal placeholders are never sent | PART 18, Notifications |
| How does `healthcheck_self` probe health? | One loopback GET, fixed 10-second timeout; maintenance 503 succeeds | PART 19, Health Checks |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Retry budget | Bounded retries within a task run; retries do not send separate failure mail |
| Self health check | Scheduler task probing the server's bound loopback listener |

## QUICK REFERENCE
Persist every task run. A success clears repeat-failure notification state; each rendered channel must contain no unresolved `{placeholder}`.

Spec snapshot: AI.md SHA-256 `805b3928aedf` (2026-12-23).

For complete details, see AI.md PART 18, 19, 20, 21, 22, 23.
