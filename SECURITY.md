# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please report security issues privately using GitHub Private Vulnerability Reporting on `rohanbuilds-ai/TenantGuard` (or contact the maintainer directly) rather than opening a public issue with exploit details.

Please include:
- Affected module, contract schema, or adapter component.
- Reproduction steps using synthetic data only (never submit real customer data, credentials, or unauthorized external targets).
- Expected vs observed verdict or isolation invariant violation.

## Security Design & Scope Boundaries

- **Synthetic Corpora Only:** TenantGuard is designed to test retrieval isolation using synthetic twin-document corpora and canary identifiers. Do not point TenantGuard at production customer datasets or unauthorized external endpoints.
- **Loopback Endpoint Restriction:** `QdrantPortConfig`, `OpenFGAPortConfig`, and `CachePortConfig` reject non-loopback endpoints (`127.0.0.1`, `localhost`, `::1`) unless `allow_remote_endpoints=True` is explicitly configured.
- **URL Credential Redaction:** Embedded credentials in endpoint URLs are masked (`scheme://***@host`) before CLI error output or report serialization.
- **Out-of-Scope:** TenantGuard evaluates retrieval, authorization, revocation, deletion, filtering, and cache-partitioning boundaries; it does not evaluate LLM prose generation or embedding inversion attacks.
