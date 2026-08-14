# OWASP ASVS 4.0 Level 1 — checklist

**Scope:** the demo bank application in this repository. Level 1 is the target;
Level 2 is out of scope for a lab application and would produce hundreds of "n/a"
rows, which is exactly the compliance theatre that makes such documents
untrustworthy.

**The rule:** a verdict of `pass` requires a link to a test, a commit, or a
configuration file. No link, no pass.

**Verdicts:** `pass` — control implemented and evidenced. `fail` — control absent
or known broken. `n/a` — requirement does not apply to this application.

This checklist starts with the requirements touched by topics 01 and 02 and grows
as each topic lands. It is not yet the complete Level 1 set.

## V1 — Architecture

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V1.2.1 | Application components run with unique, low-privilege accounts | fail | — | Every container runs as root; deferred to topic 06 |

## V2 — Authentication

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V2.1.1 | Passwords are at least 12 characters | fail | `keycloak/realm.json` | Lab passwords are deliberately `password` |
| V2.1.7 | Passwords are checked against a breach corpus | n/a | — | Lab identities only, no real users |

## V3 — Session management

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V3.1.1 | Session tokens never appear in URL parameters | pass | `frontend/src/app/auth/token.interceptor.ts` | Token travels only in the `Authorization` header |
| V3.3.1 | Logout invalidates the session | pass | `frontend/src/app/app.component.ts` | Delegated to Keycloak `logout()` |
| V3.5.2 | Stateless tokens use a digital signature that is verified | pass | `SecurityConfig` (JWKS validation), `JwtValidationTest` | Topic 03 |
| V3.5.3 | Stateless token signatures are validated against a trusted key | pass | `application.yml` `jwk-set-uri` | Topic 03 |

## V4 — Access control

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V4.1.1 | The application enforces access control on a trusted service layer | pass | `AccountService.findById`, `TransferService.transfer` (ownership check) | Topic 02 |
| V4.1.2 | User and data attributes used for access control cannot be manipulated by the client | pass | `BrokenAccessControlTest.aliceCannotReadBobsAccount` (403) | Topic 02 |
| V4.1.3 | The principle of least privilege is enforced per function | pass | tag `02-fixed` | Topic 02 |
| V4.2.1 | Direct object references are verified against the caller's authorisation | pass | `BrokenAccessControlTest` (both attacks return 403) | Topic 02 |

## V5 — Validation and encoding

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V5.1.1 | Input is validated positively (type, range, length) | pass | `TransferRequest` (`@Positive`), `TransferServiceTest` | Topic 05 |
| V5.3.3 | Output encoding prevents cross-site scripting | pass | `frontend/src/app/transactions/transactions.component.ts` (escaped `{{ }}`) | Topic 04 |
| V5.3.4 | Data selection uses parameterized queries | pass | `AccountSearchService` (bound parameters), `SqlInjectionTest` | Topic 04 |

## V7 — Error handling and logging

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V7.1.1 | The application does not log credentials or payment details | pass | `RequestLoggingFilter` deleted at `08-fixed`, `AuditService` (actor and outcome, no secrets) | Topic 08; `08-vuln` shipped the leak that this removes |
| V7.4.1 | A generic message is shown on unexpected errors | pass | `application.yml` (`include-stacktrace: never`), `VerboseErrorTest` | Topic 06 |

## V11 — Business logic

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V11.1.1 | The application enforces business-logic limits (e.g. no negative or excessive transfers) | pass | `TransferService` (positive amount, funds check, locking) | Topic 05 |

## V14 — Configuration

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V14.2.1 | All components are up to date and free of known vulnerabilities | partial | `backend/pom.xml` (commons-text 1.10.0), Dependency-Check + `npm audit` in CI | Backend clean; Angular 19 advisories tracked (breaking upgrade), topic 07 |
| V14.4.3 | A Content Security Policy is set | pass | `frontend/nginx.conf` (`Content-Security-Policy`) | Topic 04 |
| V14.4.4 | Security headers (X-Content-Type-Options, X-Frame-Options) are set | pass | `frontend/nginx.conf`, Spring Security defaults | Topic 06 |
| V14.5.3 | CORS allows only trusted origins | pass | `SecurityConfig` (`allowedOrigins localhost:4200`), `CorsMisconfigTest` | Topic 06 |
