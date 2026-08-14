# apps-sec-poc — Banking Application Security Lab

A deliberately vulnerable mini-bank (Angular + Spring Boot + Keycloak + PostgreSQL,
all in Docker) used to learn application security hands-on, and to produce
compliance evidence against OWASP Top 10, OWASP ASVS Level 1, and ISO 27001
Annex A.

> **This code is intentionally insecure.** It exists to be attacked. Never deploy
> any part of it, and never run the attacks in this repository against a system
> you do not own.

## Design

See [`docs/superpowers/specs/2026-07-22-banking-app-security-lab-design.md`](docs/superpowers/specs/2026-07-22-banking-app-security-lab-design.md).

## How this repository is organised

Each topic is a branch in a cumulative chain: every branch starts from the
previous one, so the application grows and progressively hardens. Each topic
carries two tags — `NN-vuln` (the flaw, plus a test proving it is exploitable)
and `NN-fixed` (the patch, plus the same test asserting the attack now fails).
The `git diff` between the two tags is the lesson.

## Topics

| # | Branch | Vulnerability class | OWASP Top 10 | Status |
|---|---|---|---|---|
| 01 | `01-base-app` | *(scaffolding — no lesson)* | — | ✅ done |
| 02 | `02-broken-access-control` | IDOR on accounts and transfers | A01 | ✅ done |
| 03 | `03-auth-jwt-flaws` | unvalidated JWT signature (identity forgery) | A07 | ✅ done |
| 04 | `04-injection-xss` | SQL injection + stored XSS | A03 | ✅ done |
| 05 | `05-business-logic` | negative amounts, overdraft, transfer race | A04 | ✅ done |
| 06 | `06-secrets-and-config` | hardcoded secrets, verbose errors, CORS `*` | A05 | ✅ done |
| 07 | `07-vulnerable-dependencies` | known-CVE dependency (Text4Shell) | A06 | ✅ done |
| 08 | `08-logging-and-audit` | no audit trail, bearer tokens in logs | A09 | ✅ done |
| 09 | `09-compliance-audit` | *(report only)* | — | planned |

## Compliance evidence

- [OWASP Top 10 map](docs/compliance/owasp-top10.md)
- [OWASP ASVS Level 1 checklist](docs/compliance/asvs-checklist.md)
- [ISO 27001 Annex A mapping](docs/compliance/iso27001-mapping.md)

## Prerequisites

- Docker Desktop
- Node.js 20+ and npm
- No local JDK required — Maven runs in a container via `scripts/mvn.ps1`

## Running

```powershell
docker compose up -d --build
.\scripts\smoke.ps1
```

Then open http://localhost:4200 and log in as `alice` / `password`.
