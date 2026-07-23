# Topic 05 — Business-Logic Flaws

**Branch:** `05-business-logic`
**Vulnerability class:** A04:2021 Insecure Design
**Tags:** `05-vuln` (exploitable) → `05-fixed` (patched)

## The flaws

1. **Negative amount.** The transfer accepted a negative `amount`, reversing the
   money flow: alice sent `-500` from her own account to bob and her balance rose
   by 500 (5000 → 5500) while his fell by 500.
2. **Overdraft.** No sufficient-funds check, so an account could be drawn far
   below zero (observed: -994499) — money created from nothing.
3. **Race condition.** The balance read-modify-write was not atomic and the rows
   were not locked. Six concurrent 1000-transfers from a 5000 balance all reported
   success, yet the balance settled at an inconsistent value (1000, not the -1000
   implied) — a lost-update race that corrupts the books.

## Why it matters in banking

These are logic errors a scanner cannot find — the code "works", it just permits
transactions that must never be allowed. This is where real fraud lives.

## The fixes

- `@Positive` on the amount plus a service check reject non-positive amounts (400).
- A sufficient-funds check rejects overdrafts (422).
- Both accounts are read with a pessimistic write lock (`SELECT ... FOR UPDATE`),
  in ascending-id order to avoid deadlock, so the balance check is atomic under
  concurrency. Verified: six concurrent 1000-transfers → exactly five succeed, the
  sixth returns 422, balance settles at exactly 0.
- A database `CHECK (balance >= 0)` constraint is a last line of defence.

See `git diff 05-vuln 05-fixed`. `NegativeAmountTest` and `OverdraftTest` prove
the API rejections; `TransferServiceTest` pins the rules at the unit level; the
race fix is verified with a parallel-transfer demonstration.

## Note on the race test

A strict pass/fail race test is inherently timing-dependent. This topic proves the
deterministic flaws (negative, overdraft) automatically and demonstrates the
concurrency fix with a re-seeded parallel script, rather than shipping a flaky
timing assertion.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A04 → covered |
| ASVS L1 | V5.1.1 (input validation), V11.1.1 (business-logic limits) → pass |
| ISO 27001 | A.8.28 (secure coding) reinforced |
