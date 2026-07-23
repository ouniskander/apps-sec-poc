# Topic 04 — Injection & Stored XSS

**Branch:** `04-injection-xss`
**Vulnerability class:** A03:2021 Injection
**Tags:** `04-vuln` (exploitable) → `04-fixed` (patched)

## The flaws

1. **SQL injection.** `GET /api/accounts/search?iban=` built its query by string
   concatenation. Alice sent `%' OR '1'='1' OR a.iban LIKE '%` and broke out of the
   `WHERE username = 'alice'` filter, reading every account.
2. **Stored XSS.** The transaction list rendered the transfer description through
   `DomSanitizer.bypassSecurityTrustHtml`. A description of `<img src=x
   onerror="...">` executed arbitrary JavaScript in the viewer's authenticated
   session — verified in a browser, where the payload changed the tab title to
   `XSS-PWNED`.

## Why it matters in banking

Injection turns a text field into code — a query that reads every customer's
balance, or a script that acts inside a logged-in customer's browser.

## Angular note

Angular's *plain* `[innerHTML]` binding is already safe: its `DomSanitizer` strips
event handlers such as `onerror`. The flaw here is the explicit
`bypassSecurityTrustHtml` call — the real-world anti-pattern developers reach for
when they want to render raw HTML. The fix is simply to not bypass: escaped
interpolation (`{{ }}`) renders the description as text.

## The fixes

- The search query is parameterized: the fragment is bound as a value, so an
  injection string matches nothing.
- Descriptions are rendered with escaped interpolation; the payload is shown as
  literal text.
- A Content-Security-Policy header (`script-src 'self'`) blocks inline event
  handlers as defence in depth.

See `git diff 04-vuln 04-fixed`. `SqlInjectionTest` proves the SQLi is closed;
`AccountSearchServiceTest` pins it at the unit level; the XSS fix is verified in a
browser (title unchanged, payload shown as text) plus the CSP-header check.

## Note on token storage

This app keeps the access token in keycloak-js memory, not `localStorage`, so the
XSS lesson demonstrates arbitrary code execution in the victim's session rather
than a `localStorage` token theft.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A03 → covered |
| ASVS L1 | V5.3.3 (output encoding), V5.3.4 (parameterized queries), V14.4.3 (CSP) → pass |
| ISO 27001 | A.8.28 → evidenced |
