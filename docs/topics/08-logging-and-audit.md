# Topic 08 — Security Logging and Audit

**Branch:** `08-logging-and-audit`
**Vulnerability class:** A09:2021 Security Logging and Monitoring Failures
**Tags:** `08-vuln` (exploitable) → `08-fixed` (patched)

## The flaw

Two failures, opposite in shape.

The bank recorded **nothing** security-relevant. Alice could move money and walk the
account ids probing balances she had no right to, and an administrator reading the
back-office trail saw an empty list. Every other topic in this lab assumes someone
would eventually notice an attack; this is the topic where nobody can.

And what the application *did* log was the one thing it must never log. A
request-logging filter wrote the `Authorization` header and request body to stdout,
so every bearer token the bank issued sat in the container logs. A token is a live
credential: read access to logs was read access to customer accounts.

## Why it matters in banking

An audit trail is not paperwork — it is the only way to answer "who moved this
money?" after the fact. A bank that cannot answer that question cannot investigate
fraud, cannot satisfy a regulator, and cannot tell a customer what happened to their
balance. Meanwhile logs are widely readable inside an organisation: SRE dashboards,
aggregators, backups. Credentials in logs quietly hand out access to everyone who can
read them.

## Proof

`AuditTrailTest` has alice move EUR 1 and probe bob's account, then reads the trail
as admin. At `08-vuln` it is empty; at `08-fixed` it holds a `TRANSFER`/`SUCCESS` and
an `ACCOUNT_READ`/`DENIED`, both attributed to alice, with no token in any field. The
token leak is shown in the [PoC](../exploits/08-logging-and-audit.md) by lifting a
JWT out of `docker logs` and replaying it to read alice's accounts.

## The fix

`AuditService` records one row and emits one structured JSON line per event, called
from the decision points in `TransferService` and `AccountService`. The leaky filter
is deleted.

```json
{"occurredAt":"2026-08-14T07:57:48.152Z","actor":"alice","action":"TRANSFER",
 "outcome":"SUCCESS","fromAccountId":1001,"toAccountId":2002,"amount":1.00}
{"occurredAt":"2026-08-14T07:57:48.214Z","actor":"alice","action":"ACCOUNT_READ",
 "outcome":"DENIED","fromAccountId":2002,"detail":"not the owner of the account"}
```

### The transaction detail that makes or breaks it

The two kinds of event need opposite transaction semantics:

- **Failures** (`DENIED`, `REJECTED`) are written with `Propagation.REQUIRES_NEW`.
  The service is about to throw and the business transaction is about to roll back —
  a denial recorded inside it would vanish along with the attempt it describes.
- **Successes** join the business transaction. Written separately they would survive
  a later rollback, leaving a `SUCCESS` row for money that never moved. A trail that
  lies is worse than one that is empty.

The rule is verifiable at `08-fixed`: the trail contains a `TRANSFER`/`DENIED` row
from alice's attempt to debit bob's account, an operation whose transaction was
rolled back. Had that row joined the business transaction, it would not exist.

Auditing is fail-closed: if the audit write fails, the transfer fails. That makes the
audit store a dependency of the payment path — a deliberate trade of availability for
accountability, and the reason a real bank runs that store highly available rather
than swallowing the error.

### What is recorded, and what is not

Actor, action, outcome, account ids, amount, and a fixed reason string. Never tokens,
passwords, request bodies, emails, or names. The transfer `description` is excluded
on purpose: it is attacker-controlled free text (topic 04's stored-XSS vector) and
has no business in an audit record. Successful account reads are excluded too — every
customer checking their balance would bury the signal.

The trail is admin-only from the start (`@PreAuthorize("hasRole('admin')")`), since it
discloses who banks here and what they move. This required mapping Keycloak's
`realm_access.roles` claim into Spring authorities: the default converter reads
`scope`, so `hasRole('admin')` refuses everyone until the mapping exists — a failure
mode that looks exactly like a working access control, because admin and customer are
both denied. Verify such a control in both directions or you have verified nothing.

### Known gap: rejections at the validation layer

`TransferRequest` carries `@NotNull @Positive`, so a negative amount is rejected by
bean validation in the controller and never reaches `TransferService`. The audit call
on that branch is therefore unreachable in practice, and a malformed request leaves
no trace — visible in the trail, where topic 05's negative-amount attack produces no
event while its overdraft attack does.

The service-layer call is kept as defence in depth (the service is callable from
other entry points), but closing this properly means auditing validation failures at
the web boundary too. Recorded here rather than papered over: an audit trail with an
undocumented blind spot is how investigations reach the wrong conclusion.

## What a real bank adds next

Out of scope here, and worth naming: shipping logs to a SIEM, alerting on thresholds
(the "monitoring" half of A09), retention policy, and tamper-evidence — append-only
storage or hash-chained records, so an attacker with database access cannot edit the
trail that incriminates them.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A09 → covered |
| ASVS L1 | V7.1.1 (does not log credentials) → pass |
| ISO 27001 | A.8.15 (Logging) → evidenced |

ASVS **Level 1 barely covers logging**: the substantive requirements — V7.2.1 (log
authentication decisions) and V7.2.2 (log access-control decisions) — are Level 2,
which this lab scopes out. The work here exceeds what L1 can evidence, which is worth
naming: passing the level is not the same as being well instrumented.
