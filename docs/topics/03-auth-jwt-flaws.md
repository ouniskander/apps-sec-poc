# Topic 03 — Authentication / JWT Validation Flaws

**Branch:** `03-auth-jwt-flaws`
**Vulnerability class:** A07:2021 Identification and Authentication Failures
**Tags:** `03-vuln` (exploitable) → `03-fixed` (patched)

## The flaw

The backend decoded the JWT and trusted its claims without verifying the
signature. An `alg:none` token with `preferred_username: bob` was accepted as bob.
Because topic 02's ownership check trusts `preferred_username`, forging that claim
walked straight past it — the two flaws compose.

## Why it matters in banking

Signature verification is the whole basis of token trust. Without it there is no
authentication at all: anyone forges any identity, including an administrator.

## The fix

The permissive decoder is deleted; Spring validates the token against Keycloak's
published JWKS (signature + issuer + expiry). See `git diff 03-vuln 03-fixed`.
`JwtForgeryTest` proves the forged token is rejected; `JwtValidationTest` pins it
at the unit level. A real login is unaffected.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A07 → covered |
| ASVS L1 | V3.5.2, V3.5.3 → pass |
| ISO 27001 | A.8.5, A.8.24 → evidenced |

## Follow-up (optional hardening)

Access tokens in this realm carry an empty `aud` claim, so the backend does not
bind the token to a specific audience. A future hardening step: add a Keycloak
audience protocol-mapper so tokens carry `aud: bank-api`, then enable
`spring.security.oauth2.resourceserver.jwt.audiences: [bank-api]`.
