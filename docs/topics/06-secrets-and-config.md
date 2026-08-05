# Topic 06 — Security Misconfiguration

**Branch:** `06-secrets-and-config`
**Vulnerability class:** A05:2021 Security Misconfiguration
**Tags:** `06-vuln` (exploitable) → `06-fixed` (patched)

## The flaws

1. **Wildcard CORS.** The API allowed any origin (`allowedOriginPatterns("*")`), so
   any website could call it with the victim's browser session.
2. **Verbose errors.** `include-stacktrace: always` leaked full Java stack traces
   (internal classes, framework versions) to clients.
3. **Hardcoded secrets.** The database password and Keycloak admin credentials sat
   in plaintext in `docker-compose.yml`, committed to the repository.
4. **Missing security headers.** The frontend served no `X-Content-Type-Options`,
   `X-Frame-Options`, or `Referrer-Policy`.

## Why it matters in banking

Misconfiguration is the most common breach cause because it needs no clever
exploit — a permissive default left in production is enough.

## The fixes

- CORS is restricted to the real frontend origin (`http://localhost:4200`).
- `server.error.include-stacktrace`/`include-message` are `never`; errors are
  generic.
- Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer`) are added at nginx; the backend keeps Spring
  Security's defaults.
- Secrets move to a git-ignored `.env` (documented by `.env.example`); the compose
  file interpolates them with safe defaults for a clean clone.

See `git diff 06-vuln 06-fixed`. `CorsMisconfigTest` and `VerboseErrorTest` prove
the CORS and error fixes; the header and secret changes are verified by response
headers and repository inspection.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A05 → covered |
| ASVS L1 | V14.5.3 (CORS), V7.4.1 (generic errors), V14.4.x (headers) → pass |
| ISO 27001 | A.8.9 (configuration management) → evidenced |
