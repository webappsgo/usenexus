# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO
- Change API route prefixes, response envelopes, status codes, or version rules ad hoc.
- Expose protected operations without the required auth scope and CSRF protections.
- Disable certificate verification or weaken TLS to make a connection succeed.

## CRITICAL - ALWAYS DO
- Keep health, readiness, liveness, metrics, and version endpoints semantically distinct.
- Implement the exact versioned route and error-response contracts.
- Publish accurate OpenAPI documentation for every API operation.
- Validate TLS certificates and use the required ACME renewal and reload lifecycle.
- Register API, page, and internal routes through the route registry; apply live mount conditions consistently to request handling and runtime OpenAPI visibility.

## Key rules summary
- Admin API routes use `/api/{api_version}/server/{admin_path}/...`.
- Responses use the documented JSON envelope and stable error codes.
- TLS configuration, minimum versions, and certificate ownership follow AI.md.

## KEY DECISIONS (pre-answered)
| Question | Answer | Spec Reference |
|----------|--------|----------------|
| Which API version prefix is used? | The configured `{api_version}` in the documented route shape | PART 13, 14 |
| Which browser report event is used for CSP? | `security.csp_violation`; other accepted reports use `security.browser_report` | PART 14, Public Reports |

## TERMINOLOGY
| Term | Meaning |
|------|---------|
| Readiness | Whether the service can safely accept normal work |
| Liveness | Whether the process is alive |

## QUICK REFERENCE
Keep reports sanitized and bounded; enforce `frame`/`iframe` fetch metadata against pages whose effective CSP forbids framing.

Spec snapshot: AI.md SHA-256 `137cee41c15e` (working tree, 2026-12-23).

For complete details, see AI.md PART 13, 14, 15.
