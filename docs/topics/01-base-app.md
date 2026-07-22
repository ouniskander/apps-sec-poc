# Topic 01 — Base application

**Branch:** `01-base-app`
**Vulnerability class:** none — this is scaffolding
**Status:** complete

## What this branch builds

A minimal retail-banking application: log in through Keycloak, see your accounts
and balances, transfer money between accounts. Four Docker services — PostgreSQL,
Keycloak, a Spring Boot resource server, and an Angular single-page app behind
nginx.

## Why it is built this way

Spring Boot never sees a password. Keycloak authenticates the user and issues a
JWT; the backend validates that JWT and reads the caller's identity from the
`preferred_username` claim. This is the standard OIDC resource-server pattern and
it is what topics 02 and 03 attack.

One configuration detail is worth remembering, because getting it wrong produces
a 401 with no useful message. Inside the Docker network the backend reaches
Keycloak at `keycloak:8080`, but the token the browser holds was issued with
`iss: http://localhost:8080/realms/bank`. So `application.yml` sets two separate
properties: `jwk-set-uri` (where to fetch signing keys — the internal address)
and `issuer-uri` (what the `iss` claim must equal — the external address).

## Deliberately insecure

This branch ships the application working, not hardened. The following flaws are
planted on purpose and are the raw material for later topics:

| Flaw | Where | Topic that fixes it |
|---|---|---|
| `GET /api/accounts/{id}` performs no ownership check | `AccountService.findById` | 02 |
| `POST /api/transfers` does not verify the caller owns the source account | `TransferService.transfer` | 02 |
| No validation that the transfer amount is positive | `TransferService.transfer` | 05 |
| No locking, so concurrent transfers race | `TransferService.transfer` | 05 |
| CORS allows every origin | `SecurityConfig.corsConfigurationSource` | 06 |
| Database and Keycloak admin credentials hardcoded | `docker-compose.yml` | 06 |
| The access token is kept in browser memory but the app has no CSP | frontend | 04 |

Two unit tests — `AccountServiceTest.findByIdReturnsAnyAccountRegardlessOfOwner`
and `TransferServiceTest.allowsTransferFromAnAccountTheCallerDoesNotOwn` —
deliberately assert the insecure behaviour. Topic 02 replaces them. Pinning the
flaw in a test means the fix shows up as an intentional change rather than an
accident.

## Running it

```powershell
docker compose up -d --build
.\scripts\smoke.ps1
```

Open http://localhost:4200 and log in as `alice` / `password`.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | none — baseline established |
| ASVS L1 | V2.1.1 (Keycloak enforces password policy), V3.1.1 (tokens are not placed in URLs) |
| ISO 27001 | A.8.5 partially — authentication is delegated to an identity provider |
