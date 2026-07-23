# Topic 02 — Broken Access Control (IDOR)

**Branch:** `02-broken-access-control`
**Vulnerability class:** A01:2021 Broken Access Control
**Tags:** `02-vuln` (exploitable) → `02-fixed` (patched)

## The flaw

`GET /api/accounts/{id}` and `POST /api/transfers` verified that the caller held
a valid token, but never that the caller owned the account. Alice, logged in
normally, read Bob's balance by changing `1001` to `2002` in the URL — and moved
money out of his account the same way. This is an Insecure Direct Object
Reference (IDOR).

## Why it matters in banking

Account enumeration exposes and drains every customer account from a single
missing check. It is the most common serious flaw in real banking APIs.

## The fix

Ownership is enforced in the service layer: the account's owner must equal the
caller's `preferred_username` from the JWT, otherwise `403 Forbidden`. See the
`git diff 02-vuln 02-fixed`. The black-box suite `BrokenAccessControlTest` proves
both that the attack is blocked and that legitimate access still works; two
backend unit tests pin the ownership rule at the service layer.

## Reproduce

See [`docs/exploits/02-broken-access-control.md`](../exploits/02-broken-access-control.md).

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A01 → covered |
| ASVS L1 | V4.1.1, V4.1.2, V4.1.3, V4.2.1 → pass |
| ISO 27001 | A.5.15, A.8.3 → evidenced |
