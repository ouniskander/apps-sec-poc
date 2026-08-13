# Topic 08: Security Logging and Audit — Design

**Date:** 2026-08-13
**Branch:** `08-logging-and-audit`
**Vulnerability class:** A09:2021 Security Logging and Monitoring Failures
**Tags:** `08-vuln` (exploitable) → `08-fixed` (patched)
**Status:** Approved design, ready for implementation planning

## 1. Purpose

Topic 08 plants the two failures that make up A09 in a banking context, then fixes
both:

1. **No audit trail.** Money moves and access is denied, and the bank cannot say
   who did either. Incident response has nothing to read.
2. **Credentials in the logs.** What the application *does* log is the one thing it
   must never log — a request-logging filter writes the full bearer token and
   request body to stdout, so anyone who can read logs holds live credentials.

The fix is a structured audit trail over money movement and access-control
decisions, exposed to back-office staff only, carrying no secrets.

### Success criteria

1. At `08-vuln`, after alice transfers money and probes bob's account, an admin
   reading the audit trail sees an empty list.
2. At `08-vuln`, a bearer token can be lifted from container logs and replayed to
   read alice's accounts.
3. At `08-fixed`, the same actions produce a `TRANSFER/SUCCESS` and an
   `ACCOUNT_READ/DENIED` event, and no token appears in the logs.
4. A non-admin reading `/api/audit` is refused, at both tags.

### Non-goals

Named here so the topic doc can state what a real bank adds next, and so the scope
stays one topic wide:

- Log shipping, aggregation, or a SIEM
- Alerting and thresholds (the "monitoring" half of A09 beyond recording)
- Log retention and rotation policy
- Tamper-evidence: append-only storage, hash-chained or signed audit records
- Any frontend change — the audit trail is API-only

## 2. What ships at `08-vuln`

The audit *surface* exists; nothing feeds it. This is deliberate: the failing
assertion is then semantic ("alice moved EUR 50 and the bank has no record") rather
than an artifact of a missing route, and the `08-vuln → 08-fixed` diff stays pure —
audit calls added, leaky filter removed. An audit table that exists and stays empty
because nobody wired it up is also the more common real-world failure.

Present at `08-vuln`:

- `audit_event` table and its entity, repository, service, and admin endpoint
- `@EnableMethodSecurity` and a `JwtAuthenticationConverter` mapping
  `realm_access.roles` to `ROLE_`-prefixed authorities — the backend has no role
  mapping today, so this is new work
- `RequestLoggingFilter`, logging the `Authorization` header and request body at
  INFO — the planted flaw, deleted by the fix

Absent at `08-vuln`: any call to `AuditService` from the service layer.

## 3. Components

| Unit | Responsibility | Depends on |
|---|---|---|
| `AuditEvent` (entity) | One immutable record: `occurredAt`, `actor`, `action`, `outcome`, `fromAccountId`, `toAccountId`, `amount`, `detail` | — |
| `AuditAction` (enum) | `TRANSFER`, `ACCOUNT_READ` | — |
| `AuditOutcome` (enum) | `SUCCESS`, `DENIED`, `REJECTED` | — |
| `AuditEventRepository` | `findTop50ByOrderByOccurredAtDesc()` | Spring Data JPA |
| `AuditService` | `recordSuccess(...)`, `recordFailure(...)`: persists the row and emits one structured JSON line via SLF4J | repository |
| `AuditEventDto` | API shape of an event | — |
| `AuditController` | `GET /api/audit`, `@PreAuthorize("hasRole('admin')")` | service |
| `SecurityConfig` (modified) | `@EnableMethodSecurity` + realm-role converter | — |
| `TransferService` (modified, fix only) | Records SUCCESS / DENIED / REJECTED at each decision point | `AuditService` |
| `AccountService` (modified, fix only) | Records ACCOUNT_READ / DENIED on the topic-02 ownership check | `AuditService` |
| `RequestLoggingFilter` | **Vuln artifact.** Logs the bearer token and body. Deleted at `08-fixed` | — |

No new dependencies: SLF4J and Jackson are already on the classpath. No frontend
change, no compose change.

### Event vocabulary

`outcome` distinguishes the two ways an attempt fails, because an investigator reads
them differently:

- `DENIED` — an authorization decision refused it (not the owner). Someone tried
  something they had no right to.
- `REJECTED` — a business rule refused it (insufficient funds, non-positive amount).
  Ordinary operation, not necessarily an attack.

`detail` carries a short fixed reason string ("not the owner of the source
account"). It never carries request bodies, tokens, passwords, emails, or names.
Account ids and amounts are recorded — they are the point of a financial audit
trail.

## 4. Transaction semantics — the core lesson

The two event kinds need opposite transaction behaviour, and either one backwards is
a silent bug that a test would not obviously catch.

**Failure events run in their own transaction (`Propagation.REQUIRES_NEW`).** A
denied transfer throws, the business transaction rolls back, and a naive audit
insert rolls back with it — erasing exactly the evidence that mattered. The
attempted attack must outlive its own rejection.

**Success events join the business transaction (default propagation).** If a success
event committed separately it would survive a later rollback of the money movement,
leaving a `SUCCESS` row for a transfer that never happened. An audit trail that lies
is worse than one that is empty: the empty one at least tells the truth about
itself.

**Audit failure is fail-closed.** If the audit write throws, the exception
propagates and the transfer fails. Accountability outranks availability here: a bank
that cannot record a payment should not make it. The trade-off is stated in the
topic doc rather than hidden — the audit store becomes a dependency of the payment
path, and in production that argues for a highly available audit store, not for
swallowing the error.

## 5. Data flow

```
POST /api/transfers  (alice's JWT)
   → TransferController: username from preferred_username claim
   → TransferService.transfer(...)   [@Transactional]
        ├─ amount invalid            → recordFailure(TRANSFER, REJECTED)   [REQUIRES_NEW] → 400
        ├─ caller is not the owner   → recordFailure(TRANSFER, DENIED)     [REQUIRES_NEW] → 403
        ├─ insufficient funds        → recordFailure(TRANSFER, REJECTED)   [REQUIRES_NEW] → 422
        └─ balances updated          → recordSuccess(TRANSFER, SUCCESS)    [joins tx]     → 204

GET /api/accounts/{id}  (alice's JWT, bob's account)
   → AccountService ownership check  → recordFailure(ACCOUNT_READ, DENIED) [REQUIRES_NEW] → 403

GET /api/audit  (admin's JWT)
   → AuditController                 → 200, 50 most recent events, newest first
   → (alice's JWT)                   → 403
```

Every audit call sits next to the decision that caused it, so a reader of
`TransferService` can see what gets recorded without leaving the file.

`AccountService.findById` is not itself transactional, so `REQUIRES_NEW` changes
nothing there today. It is used anyway, for one rule at every failure site rather
than a rule that depends on whether the caller happens to hold a transaction — the
day that method is wrapped in one, the audit behaviour must not change silently.

## 6. Testing

`security-tests/src/test/java/local/bank/security/AuditTrailTest.java`, black-box
REST-assured against the running stack, consistent with topics 02–07.

| Test | `08-vuln` | `08-fixed` |
|---|---|---|
| `transferLeavesNoAuditTrail()` → flipped to `transferAndDenialAreAudited()` | alice transfers, alice probes bob's account (403), admin reads the trail → `[]` | the same two actions produce `TRANSFER/SUCCESS` and `ACCOUNT_READ/DENIED`; no field contains `Bearer` |
| `auditTrailIsAdminOnly()` | alice → 403 | alice → 403 (unchanged) |

`auditTrailIsAdminOnly()` does not flip. It guards a control shipped correct from the
start: an audit log every customer can read is its own finding, and the test is the
ASVS evidence for that.

The credential leak is proven manually in the exploit PoC rather than asserted,
following the topic-07 precedent (RCE documented, `dns` lookup asserted). The proof
shows impact, not just a log line: lift the token from `docker logs` and replay it.

```powershell
docker logs bank-backend | Select-String "Bearer"
# 08-vuln: the full JWT is printed. Replay it:
curl -H "Authorization: Bearer <token from logs>" http://127.0.0.1:8081/api/accounts
# 08-fixed: no matches.
```

Anyone with log access — an SRE, a log aggregator, a misconfigured bucket — is
holding live customer credentials for the token's lifetime.

## 7. Compliance impact

| Framework | Row | From | To |
|---|---|---|---|
| OWASP Top 10 | A09 Security Logging and Monitoring Failures | pending | covered, PoC + tag `08-fixed` |
| ASVS L1 | V7.1.1 — does not log credentials or payment details | fail | **pass** (leaky filter removed; `AuditService` records no secrets) |
| ISO 27001 | A.8.15 Logging | not started | **evidenced** (audit trail over money movement and access decisions, admin-only) |

V7.1.1 can honestly move to `pass` only because `08-vuln` ships a real
credential-logging behaviour that the fix removes — a requirement you never violated
is a requirement you never demonstrated.

The topic doc states plainly that ASVS **Level 1 carries almost no logging
requirements**: the substantive ones — V7.2.1 (log authentication decisions) and
V7.2.2 (log access-control decisions) — are Level 2, which this lab scopes out. The
work done here exceeds what L1 can evidence. That gap is worth naming rather than
inventing rows for, and it is a useful lesson about compliance checklists: passing
the level is not the same as being well instrumented.

## 8. Implementation shape

Three tasks, matching the topic-07 rhythm:

1. **Task 1 — plant the flaw (tag `08-vuln`).** Audit infrastructure, role mapping,
   admin endpoint, leaky request filter. `AuditTrailTest` asserts the empty trail and
   admin-only access. Exploit PoC written.
2. **Task 2 — fix (tag `08-fixed`).** Flip the test (red), add the audit calls with
   the propagation rules from §4, delete the filter, green. Full suite for
   regressions.
3. **Task 3 — document and merge.** Topic doc, three compliance matrices, README row,
   clean-slate verification, merge to `main`.

### Risks

- **Role mapping is the fiddly part.** Spring's default converter reads `scope`, not
  `realm_access.roles`, so `hasRole('admin')` silently denies everyone until the
  converter is right. It ships in Task 1 and `auditTrailIsAdminOnly()` proves it
  works before any audit logic depends on it. The plan must verify admin gets 200
  and not merely that alice gets 403 — both users failing looks identical to a
  working control.
- **`ddl-auto: create-drop`** rebuilds the schema on every backend restart, so the
  audit table appears without migration work, and the trail is empty after each
  restart. Tests must therefore act first and read the trail in the same run, never
  assume events from an earlier run.
