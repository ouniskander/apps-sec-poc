# ISO/IEC 27001:2022 Annex A — control mapping

**Important:** ISO 27001 certifies an *organisation's* information security
management system, not a codebase. A repository can supply *evidence* that
supports specific Annex A controls; it can never itself be "ISO certified".
This document maps the technical controls implemented here to the Annex A
controls they contribute evidence toward.

| Control | Title | Status | Implemented by | Evidence |
|---|---|---|---|---|
| A.5.15 | Access control | evidenced | topic 02 | ASVS V4.1.1, V4.2.1 |
| A.5.18 | Access rights | not started | topic 03 | — |
| A.8.2 | Privileged access rights | not started | topic 03 | — |
| A.8.3 | Information access restriction | evidenced | topic 02 | ASVS V4.1.2 |
| A.8.5 | Secure authentication | evidenced | topic 01, topic 03 | Keycloak OIDC, JWT signature validation, `JwtForgeryTest` |
| A.8.8 | Management of technical vulnerabilities | evidenced | topic 07 | SCA in CI (Dependency-Check + npm audit), documented upgrade path |
| A.8.9 | Configuration management | evidenced | topic 06 | restricted CORS, sanitized errors, security headers, externalized secrets |
| A.8.15 | Logging | evidenced | topic 08 | Structured audit trail over money movement and access-control decisions, admin-only, no credentials in logs |
| A.8.24 | Use of cryptography | evidenced | topic 01, topic 03 | JWT signature validation against JWKS |
| A.8.26 | Application security requirements | partial | this repository | ASVS L1 checklist |
| A.8.28 | Secure coding | evidenced | topics 02, 03, 04, 05 | ownership checks, JWT validation, parameterized queries + output encoding, transfer validation + locking |
| A.8.29 | Security testing in development and acceptance | partial | topic 02 onward | `security-tests/` |

**Status values:** `not started`, `partial` (some evidence, gaps remain),
`evidenced` (every supporting ASVS row passes).
