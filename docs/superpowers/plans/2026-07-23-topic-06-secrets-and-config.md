# Topic 06: Security Misconfiguration — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrate and fix OWASP A05 security misconfigurations — wildcard CORS, verbose error responses that leak stack traces, hardcoded secrets in the compose file, and missing HTTP security headers.

**Architecture:** Branch `06-secrets-and-config` from `main` (topics 01–05). CORS is already wildcarded (planted in topic 01); this topic adds a verbose-error misconfiguration to make the leak explicit, proves both, tags `06-vuln`. Then it restricts CORS, sanitizes errors, adds security headers, and externalizes secrets to a git-ignored `.env`; tags `06-fixed`.

**Tech Stack:** unchanged — Spring Boot config, Spring Security headers, nginx headers, Docker Compose env interpolation, REST-assured. No new dependencies.

## Global Constraints

- Inherits all prior constraints: PowerShell, host Java 8 (Maven in a container via `scripts/mvn.ps1`), ports, seed users, Conventional Commits, Keycloak issuer pinned via `KC_HOSTNAME`.
- Capture Maven output with `Start-Process docker ... -RedirectStandardOutput`/`-RedirectStandardError`.
- Tags `06-vuln` and `06-fixed` are mandatory.
- `.env` must be git-ignored (already covered by `.gitignore`); a committed `.env.example` documents the required variables without real values.
- The compose stack must still come up with `docker compose up` after externalization — provide safe defaults so a clean clone works without creating `.env` first.

## File Structure

| Path | Responsibility |
|---|---|
| `backend/.../config/SecurityConfig.java` | CORS origins (wildcard → localhost); adds security headers |
| `backend/src/main/resources/application.yml` | error-response config (stacktrace/message); externalized DB password |
| `frontend/nginx.conf` | adds `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` |
| `docker-compose.yml` | reads secrets from env with safe defaults |
| `.env.example` | documents required secret variables (committed) |
| `security-tests/.../security/CorsMisconfigTest.java` | cross-origin acceptance |
| `security-tests/.../security/VerboseErrorTest.java` | stack-trace leakage |
| `docs/topics/06-secrets-and-config.md`, `docs/exploits/06-secrets-and-config.md` | lesson + PoC |
| `docs/compliance/*` | move A05 / V14 rows |

---

## Task 1: Prove the misconfigurations (tag `06-vuln`)

**Files:**
- Modify: `backend/src/main/resources/application.yml` (plant verbose errors)
- Create: `security-tests/src/test/java/local/bank/security/CorsMisconfigTest.java`, `security-tests/src/test/java/local/bank/security/VerboseErrorTest.java`
- Create: `docs/exploits/06-secrets-and-config.md`

**Interfaces:**
- Consumes: the running stack.
- Produces: two black-box tests asserting the misconfigurations are present.

- [ ] **Step 1: Branch and bring the stack up**

```powershell
git checkout main
git checkout -b 06-secrets-and-config
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.`

- [ ] **Step 2: Plant the verbose-error misconfiguration in `application.yml`**

Under the existing `management:` block (or anywhere at the root), add a `server.error` section. Insert at the top level of `application.yml`:

```yaml
server:
  port: 8081
  error:
    # TOPIC 06 (A05): DELIBERATELY VERBOSE — leaks stack traces and messages to
    # clients. Fixed in 06-fixed.
    include-stacktrace: always
    include-message: always
    include-binding-errors: always
```

(Merge this with the existing `server: port: 8081` block — do not create a second `server:` key.)

- [ ] **Step 3: Rebuild the backend and observe a leaked error by hand**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 22
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
# Malformed JSON (fromAccountId is not a number) triggers a parse error.
try {
  Invoke-RestMethod -Method Post http://localhost:8081/api/transfers `
    -Headers @{ Authorization = "Bearer $token"; 'Content-Type'='application/json' } `
    -Body '{"fromAccountId":"abc","toAccountId":2002,"amount":10}'
} catch {
  $resp = $_.Exception.Response
  $reader = New-Object System.IO.StreamReader($resp.GetResponseStream())
  $reader.ReadToEnd()
}
```

Expected: the response JSON contains a `trace` field with a full Java stack trace
(and a detailed `message`). Record which fields appear — the `VerboseErrorTest`
assertion in Step 5 must match the observed body (`trace` for the stack trace).

- [ ] **Step 4: Write `CorsMisconfigTest.java`**

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 06 — A05. At tag 06-vuln the backend allows any cross-origin caller,
 * echoing an arbitrary Origin in Access-Control-Allow-Origin. Task 2 restricts it.
 */
class CorsMisconfigTest {

    @Test
    void anyOriginIsAllowed() {
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Origin", "http://evil.example")
                .when()
                .get("/api/me")
                .then()
                .header("Access-Control-Allow-Origin", equalTo("http://evil.example"));
    }
}
```

- [ ] **Step 5: Write `VerboseErrorTest.java`**

Adjust the asserted field to match what Step 3 actually returned (it should be
`trace`).

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.notNullValue;

/**
 * Topic 06 — A05. At tag 06-vuln an error response leaks a Java stack trace to
 * the client. Task 2 sanitizes it.
 */
class VerboseErrorTest {

    @Test
    void errorResponseLeaksStackTrace() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"fromAccountId\":\"abc\",\"toAccountId\":2002,\"amount\":10}")
                .when()
                .post("/api/transfers")
                .then()
                .body("trace", notNullValue());   // FLAW: stack trace leaked
    }
}
```

- [ ] **Step 6: Run the two tests — they must PASS (misconfigurations present)**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=CorsMisconfigTest,VerboseErrorTest
```

Expected: `Tests run: 2, Failures: 0`. If `CorsMisconfigTest` fails because the
disallowed origin is rejected rather than echoed, inspect the actual
`Access-Control-Allow-Origin` header and adjust — but with
`allowedOriginPatterns("*")` the origin is echoed.

- [ ] **Step 7: Write `docs/exploits/06-secrets-and-config.md`**

```markdown
# Exploit — security misconfiguration

**Topic:** 06 — Security Misconfiguration (OWASP A05:2021)
**Tags:** exploitable at `06-vuln`, fixed at `06-fixed`

## A. Wildcard CORS

```powershell
curl.exe -s -i -H "Origin: http://evil.example" http://localhost:8081/api/me | Select-String "Access-Control-Allow-Origin"
```

Expected at `06-vuln`: `Access-Control-Allow-Origin: http://evil.example` — any
website can call the API with the victim's session.
Expected at `06-fixed`: the header is absent / the request is rejected; only
`http://localhost:4200` is allowed.

## B. Verbose errors leak stack traces

```powershell
$body='{"fromAccountId":"abc","toAccountId":2002,"amount":10}'
curl.exe -s -H "Authorization: Bearer $token" -H "Content-Type: application/json" -d $body http://localhost:8081/api/transfers
```

Expected at `06-vuln`: the JSON body contains a `trace` field with a full Java
stack trace, revealing internal classes and framework versions.
Expected at `06-fixed`: a generic error with no `trace` and no detailed `message`.

## C. Hardcoded secrets

At `06-vuln` the database password and Keycloak admin credentials are in plaintext
in `docker-compose.yml`. At `06-fixed` they come from a git-ignored `.env`
(documented by `.env.example`), so secrets are not committed to the repository.

## The fix

Restrict CORS to the real frontend origin; set `server.error.include-stacktrace`
and `include-message` to `never`; add HTTP security headers; and move secrets to
`.env`. See `git diff 06-vuln 06-fixed`.
```

- [ ] **Step 8: Commit and tag `06-vuln`**

```powershell
git add backend/src/main/resources/application.yml security-tests/src/test/java/local/bank/security/CorsMisconfigTest.java security-tests/src/test/java/local/bank/security/VerboseErrorTest.java docs/exploits/06-secrets-and-config.md
git commit -m "test: prove wildcard CORS and stack-trace leakage (A05)"
git tag 06-vuln
```

---

## Task 2: Harden the configuration (tag `06-fixed`)

**Files:**
- Modify: `backend/.../config/SecurityConfig.java`, `backend/src/main/resources/application.yml`, `frontend/nginx.conf`, `docker-compose.yml`
- Create: `.env.example`
- Modify: `security-tests/.../CorsMisconfigTest.java`, `security-tests/.../VerboseErrorTest.java`

- [ ] **Step 1: Restrict CORS and add security headers in `SecurityConfig.java`**

Change the CORS origins from a wildcard to the real frontend, and add a headers
config to the filter chain.

In `filterChain`, add `.headers(...)` before `.oauth2ResourceServer(...)`:

```java
            .headers(headers -> headers
                .contentTypeOptions(cto -> {})
                .frameOptions(fo -> fo.deny())
                .referrerPolicy(rp -> rp.policy(
                    org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter
                        .ReferrerPolicy.NO_REFERRER)))
```

Replace the CORS bean body:

```java
    // TOPIC 06 FIX (A05): only the real frontend origin is allowed.
    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(List.of("http://localhost:4200"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
```

- [ ] **Step 2: Sanitize error responses in `application.yml`**

Change the `server.error` block to:

```yaml
server:
  port: 8081
  error:
    include-stacktrace: never
    include-message: never
    include-binding-errors: never
```

- [ ] **Step 3: Externalize the datasource password in `application.yml`**

Change the datasource password line to read from an environment variable with the
existing value as a safe default:

```yaml
  datasource:
    url: jdbc:postgresql://postgres:5432/bankdb
    username: bank
    password: ${SPRING_DATASOURCE_PASSWORD:bankpass}
```

- [ ] **Step 4: Externalize secrets in `docker-compose.yml`**

Replace the literal secrets with env interpolation and safe defaults so a clean
clone still runs:

- postgres: `POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-bankpass}`
- keycloak: `KC_BOOTSTRAP_ADMIN_PASSWORD: ${KEYCLOAK_ADMIN_PASSWORD:-admin}`
- backend: add under its `environment:` (create the key if absent)
  `SPRING_DATASOURCE_PASSWORD: ${POSTGRES_PASSWORD:-bankpass}`

- [ ] **Step 5: Write `.env.example`**

```dotenv
# Copy to .env and set real values. .env is git-ignored.
POSTGRES_PASSWORD=change-me
KEYCLOAK_ADMIN_PASSWORD=change-me
```

- [ ] **Step 6: Add security headers to `frontend/nginx.conf`**

Inside the `server` block (alongside the CSP header from topic 04), add:

```nginx
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "no-referrer" always;
```

- [ ] **Step 7: Flip `CorsMisconfigTest`**

```java
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.equalTo;
```

```java
    @Test
    void foreignOriginIsNotAllowed() {
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Origin", "http://evil.example")
                .when()
                .get("/api/me")
                .then()
                .header("Access-Control-Allow-Origin", not(equalTo("http://evil.example")));
    }
```

(Spring rejects the disallowed origin, so the header is absent — REST-assured reads
an absent header as `null`, which is `not(equalTo("http://evil.example"))`.)

- [ ] **Step 8: Flip `VerboseErrorTest`**

```java
import static org.hamcrest.Matchers.nullValue;
```

```java
    @Test
    void errorResponseHidesStackTrace() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"fromAccountId\":\"abc\",\"toAccountId\":2002,\"amount\":10}")
                .when()
                .post("/api/transfers")
                .then()
                .body("trace", nullValue());   // no stack trace leaked
    }
```

- [ ] **Step 9: Rebuild and run the full black-box suite**

```powershell
docker compose up -d --build backend frontend
Start-Sleep -Seconds 26
.\scripts\mvn.ps1 security-tests test
```

Expected: `BUILD SUCCESS`. CORS foreign origin blocked, no stack trace, and all
prior topics' attack tests still pass.

- [ ] **Step 10: Verify the frontend security headers and that the app still works**

```powershell
$h = (Invoke-WebRequest http://localhost:4200 -UseBasicParsing).Headers
$h['X-Content-Type-Options']; $h['X-Frame-Options']; $h['Referrer-Policy']
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
(Invoke-RestMethod http://localhost:8081/api/accounts -Headers @{Authorization="Bearer $token"}).Count
```

Expected: `nosniff`, `DENY`, `no-referrer`, and alice still sees `1` account (the
restricted CORS does not affect the real frontend origin or non-browser calls).

- [ ] **Step 11: Commit and tag `06-fixed`**

```powershell
git add backend/src frontend/nginx.conf docker-compose.yml .env.example security-tests/src
git commit -m "fix: restrict CORS, sanitize errors, add headers, externalize secrets (A05)"
git tag 06-fixed
```

---

## Task 3: Documentation, compliance, and merge

**Files:**
- Create: `docs/topics/06-secrets-and-config.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

- [ ] **Step 1: Write `docs/topics/06-secrets-and-config.md`**

```markdown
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
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

```markdown
| A05 | Security Misconfiguration | `06-secrets-and-config` | [PoC](../exploits/06-secrets-and-config.md) | tag `06-fixed` |
```

- [ ] **Step 3: Update `docs/compliance/asvs-checklist.md`**

Change the V7.4.1 and V14.5.3 rows to `pass`:

```markdown
| V7.4.1 | A generic message is shown on unexpected errors | pass | `application.yml` (`include-stacktrace: never`), `VerboseErrorTest` | Topic 06 |
```

```markdown
| V14.5.3 | CORS allows only trusted origins | pass | `SecurityConfig` (`allowedOrigins localhost:4200`), `CorsMisconfigTest` | Topic 06 |
```

Add a header row under V14:

```markdown
| V14.4.4 | Security headers (X-Content-Type-Options, X-Frame-Options) are set | pass | `frontend/nginx.conf`, Spring Security defaults | Topic 06 |
```

- [ ] **Step 4: Update `docs/compliance/iso27001-mapping.md`**

Change the A.8.9 row to:

```markdown
| A.8.9 | Configuration management | evidenced | topic 06 | restricted CORS, sanitized errors, security headers, externalized secrets |
```

- [ ] **Step 5: Update the topic 06 row in `README.md`**

```markdown
| 06 | `06-secrets-and-config` | wildcard CORS, stack-trace leak, hardcoded secrets | A05 | ✅ done |
```

- [ ] **Step 6: Final verification from a clean slate**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

Expected: `Stack is healthy.` and `BUILD SUCCESS` — all attack tests green.

- [ ] **Step 7: Commit and merge to main**

```powershell
git add docs README.md
git commit -m "docs: document topic 06 and update compliance matrices"
git checkout main
git merge --no-ff 06-secrets-and-config -m "merge: topic 06 security misconfiguration"
git push origin main --tags
git push origin 06-secrets-and-config
```

---

## Self-Review

**Spec coverage (topic 06 row):** "hardcoded secrets, verbose errors, CORS * → env/secret handling, error sanitization, security headers."
- hardcoded secrets → Task 2 Steps 3–5 (`.env` externalization) ✓
- verbose errors → Task 1 (plant + prove) + Task 2 Step 2 (fix) ✓
- CORS * → Task 1 (prove) + Task 2 Step 1 (restrict) ✓
- env/secret handling → `.env` + compose interpolation ✓
- error sanitization → `include-stacktrace: never` ✓
- security headers → Task 2 Steps 1 & 6 ✓

**Placeholder scan:** none. `TOPIC 06` comments are deliberate markers.

**Type consistency:** `CorsConfigurationSource corsConfigurationSource()` bean name unchanged. Status/header assertions consistent between tests and docs.

**Empirical-verification note:** the exact error-body field (`trace`) and the CORS
rejection behaviour (absent header vs 403) are confirmed by hand in Task 1 Step 3
and Step 6 before finalizing the assertions, because Spring Boot 3.4's error
rendering and CORS processor details are easy to get wrong from memory.

**Clean-clone safety:** compose uses `${VAR:-default}` interpolation, so the stack
still starts without a `.env` file; `.env.example` documents the variables and the
real `.env` stays git-ignored.
