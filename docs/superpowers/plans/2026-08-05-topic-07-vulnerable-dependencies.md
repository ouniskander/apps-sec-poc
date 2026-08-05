# Topic 07: Vulnerable and Outdated Components — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrate and fix OWASP A06 by shipping Apache Commons Text 1.9 (CVE-2022-42889, "Text4Shell"), proving the injection is reachable through a template-preview endpoint, then removing it via the upstream fix (upgrade to 1.10.0) — and land the repository's first CI (GitHub Actions) running OWASP Dependency-Check and `npm audit`.

**Architecture:** Branch `07-vulnerable-dependencies` (already created off `main`, topics 01–06). Task 1 adds a vulnerable dependency and a new `/api/notifications/preview` endpoint that renders user templates through `StringSubstitutor.createInterpolator()`, proves the flaw with a black-box test, and tags `07-vuln`. Task 2 adds CI while the library is still vulnerable (first run is red). Task 3 upgrades the library and flips the test, tagging `07-fixed` (CI green). Task 4 documents, updates compliance matrices, and merges.

**Tech Stack:** unchanged — Spring Boot 3.4.1, Java 21 (Maven in a container via `scripts/mvn.ps1`), REST-assured 5.5.0, Angular 19/npm, plus `org.owasp:dependency-check-maven` and GitHub Actions. New runtime dependency: `org.apache.commons:commons-text`.

## Global Constraints

- PowerShell host; host Java 8, so Maven runs in a JDK 21 container via `scripts/mvn.ps1`. Capture long Maven output with background tasks (`run_in_background`).
- All HTTP checks use `127.0.0.1`, never `localhost` — on this Windows host `localhost` resolves to `::1` first and Docker Desktop's IPv6 loopback proxy accepts then drops the connection (topic-06 fix in `scripts/smoke.ps1`).
- Ports, seed users (`alice`/`password`), Keycloak issuer pinned via `KC_HOSTNAME` — unchanged.
- Conventional Commits. Co-author trailer: `Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>`.
- Tags `07-vuln` and `07-fixed` are mandatory and go on the runtime-exploit pair.
- The demonstrated, fixed-in-this-topic CVE is the **backend** commons-text one (clean one-line upgrade). Frontend Angular 19 advisories are real but require a breaking Angular 21 upgrade — out of scope; tracked, not silenced.
- CVE reference values, verbatim: `commons-text` vulnerable range 1.5–1.9, fixed in **1.10.0**; CVE **CVE-2022-42889**, CVSS **9.8**.
- The automated proof asserts the `dns` lookup (`${dns:address|localhost}` → `127.0.0.1`) — Java 21 has no script engine, so literal `${script:...}` RCE is documented but not asserted.

---

## Task 1: Prove the flaw (tag `07-vuln`)

**Files:**
- Modify: `backend/pom.xml` (add commons-text 1.9)
- Create: `backend/src/main/java/local/bank/web/dto/TemplatePreviewRequest.java`
- Create: `backend/src/main/java/local/bank/web/dto/TemplatePreviewResponse.java`
- Create: `backend/src/main/java/local/bank/web/NotificationController.java`
- Create: `security-tests/src/test/java/local/bank/security/Text4ShellTest.java`
- Create: `docs/exploits/07-vulnerable-dependencies.md`

**Interfaces:**
- Consumes: the running four-container stack; `TokenClient.tokenFor("alice")` and `TokenClient.BANK_BASE_URL` (existing, in `security-tests`).
- Produces: `POST /api/notifications/preview` accepting `{"template": String}` and returning `{"preview": String}`. `Text4ShellTest.templateInjectionResolvesDnsLookup()` asserts the flaw is present.

- [ ] **Step 1: Confirm the branch and bring the stack up**

```powershell
git branch --show-current          # must print: 07-vulnerable-dependencies
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.` (If already up from an earlier session, the smoke check alone is enough.)

- [ ] **Step 2: Write the failing black-box test (vulnerable assertion)**

Create `security-tests/src/test/java/local/bank/security/Text4ShellTest.java`:

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.containsString;

/**
 * Topic 07 — A06. At tag 07-vuln the notification-preview endpoint renders user
 * templates through Commons Text 1.9's interpolating substitutor (CVE-2022-42889).
 * A ${dns:...} lookup is resolved server-side, proving the injection primitive is
 * live. Task 3 upgrades the library so the same placeholder renders inertly.
 */
class Text4ShellTest {

    @Test
    void templateInjectionResolvesDnsLookup() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"template\":\"${dns:address|localhost}\"}")
                .when()
                .post("/api/notifications/preview")
                .then()
                .statusCode(200)
                .body("preview", containsString("127.0.0.1"));   // FLAW: lookup fired
    }
}
```

- [ ] **Step 3: Run the test to confirm it fails (endpoint absent)**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=Text4ShellTest
```

Expected: FAIL — the endpoint does not exist yet, so the POST returns 404 (assertion on status 200 fails). This proves the test exercises the real route.

- [ ] **Step 4: Add the vulnerable dependency to `backend/pom.xml`**

Add inside `<dependencies>`, after the `postgresql` dependency block (before the `test`-scoped block):

```xml
    <!-- TOPIC 07 (A06): commons-text 1.9 carries CVE-2022-42889 (Text4Shell).
         Its StringSubstitutor.createInterpolator() enables dns/url/script lookups
         by default. Upgraded to 1.10.0 at tag 07-fixed. -->
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.9</version>
    </dependency>
```

- [ ] **Step 5: Create the request and response DTOs**

Create `backend/src/main/java/local/bank/web/dto/TemplatePreviewRequest.java`:

```java
package local.bank.web.dto;

import jakarta.validation.constraints.NotNull;

public record TemplatePreviewRequest(@NotNull String template) {
}
```

Create `backend/src/main/java/local/bank/web/dto/TemplatePreviewResponse.java`:

```java
package local.bank.web.dto;

public record TemplatePreviewResponse(String preview) {
}
```

- [ ] **Step 6: Create the vulnerable endpoint**

Create `backend/src/main/java/local/bank/web/NotificationController.java`:

```java
package local.bank.web;

import jakarta.validation.Valid;
import local.bank.web.dto.TemplatePreviewRequest;
import local.bank.web.dto.TemplatePreviewResponse;
import org.apache.commons.text.StringSubstitutor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * TOPIC 07 (A06): renders a user-supplied notification template with Apache
 * Commons Text's interpolating substitutor. At commons-text 1.9 the default
 * lookups include dns/url/script (CVE-2022-42889), so a crafted ${...} placeholder
 * is a server-side injection primitive. Fixed by upgrading to 1.10.0.
 */
@RestController
@RequestMapping("/api/notifications")
public class NotificationController {

    @PostMapping("/preview")
    public TemplatePreviewResponse preview(@Valid @RequestBody TemplatePreviewRequest request,
                                           @AuthenticationPrincipal Jwt jwt) {
        String rendered = StringSubstitutor.createInterpolator().replace(request.template());
        return new TemplatePreviewResponse(rendered);
    }
}
```

- [ ] **Step 7: Rebuild the backend image**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 22
```

- [ ] **Step 8: Verify the flaw by hand, then run the test — it must PASS**

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
Invoke-RestMethod -Method Post http://127.0.0.1:8081/api/notifications/preview `
  -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
  -Body '{"template":"${dns:address|localhost}"}'
```

Expected: `preview` = `127.0.0.1`. Then:

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=Text4ShellTest
```

Expected: `Tests run: 1, Failures: 0`. If `preview` came back as the literal `${dns:address|localhost}`, the commons-text version resolved wrong — confirm `mvn dependency:tree` shows `commons-text:1.9` and rebuild.

- [ ] **Step 9: Write the exploit PoC**

Create `docs/exploits/07-vulnerable-dependencies.md`:

```markdown
# Exploit — vulnerable and outdated components

**Topic:** 07 — Vulnerable and Outdated Components (OWASP A06:2021)
**Tags:** exploitable at `07-vuln`, fixed at `07-fixed`
**CVE:** CVE-2022-42889 (Apache Commons Text "Text4Shell"), CVSS 9.8

## The vulnerable component

`backend/pom.xml` pins `commons-text` 1.9. Its `StringSubstitutor.createInterpolator()`
enables the `script`, `dns`, and `url` lookups by default, so any user-controlled
string passed to `.replace()` is a server-side injection primitive. The
`/api/notifications/preview` endpoint renders a caller-supplied template with it.

## A. Server-side lookup injection (deterministic proof)

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
Invoke-RestMethod -Method Post http://127.0.0.1:8081/api/notifications/preview `
  -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' `
  -Body '{"template":"${dns:address|localhost}"}'
```

Expected at `07-vuln`: `preview` = `127.0.0.1` — the server resolved a DNS lookup
chosen by the attacker.
Expected at `07-fixed`: `preview` = `${dns:address|localhost}` — the placeholder is
returned literally; the dangerous lookups are gone.

## B. Wider impact of the same injection point

The `dns` lookup is the safe, deterministic proof. On commons-text 1.9 the identical
injection point also exposes:

- `${url:UTF-8:http://169.254.169.254/latest/meta-data/}` — SSRF: the server fetches
  an attacker-chosen URL (cloud metadata, internal services).
- `${script:javascript:...}` — remote code execution on any JVM that ships a script
  engine (JDK <= 14 with Nashorn, or Nashorn on the classpath). This stack runs
  JDK 21 with no script engine, so this exact payload does not execute here, but the
  class of flaw is RCE.

## C. Detection

OWASP Dependency-Check (backend, in CI) flags CVE-2022-42889 on commons-text 1.9 and
fails the build at CVSS >= 7. `npm audit` gates the frontend's production
dependencies.

## The fix

Upgrade `commons-text` to 1.10.0, which removes `script`, `dns`, and `url` from the
interpolator's default lookups. One line; the endpoint keeps working for benign
templates. See `git diff 07-vuln 07-fixed`.
```

- [ ] **Step 10: Commit and tag `07-vuln`**

```powershell
git add backend/pom.xml backend/src/main/java/local/bank/web/NotificationController.java backend/src/main/java/local/bank/web/dto/TemplatePreviewRequest.java backend/src/main/java/local/bank/web/dto/TemplatePreviewResponse.java security-tests/src/test/java/local/bank/security/Text4ShellTest.java docs/exploits/07-vulnerable-dependencies.md
git commit -m @'
test: prove Commons Text template injection (A06, CVE-2022-42889)

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git tag 07-vuln
```

---

## Task 2: Add CI while the library is still vulnerable (first run red)

**Files:**
- Modify: `backend/pom.xml` (add the `dependency-check-maven` plugin)
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `backend/pom.xml`, `frontend/package-lock.json`.
- Produces: a GitHub Actions workflow with `backend` (build + Dependency-Check) and `frontend` (`npm audit`) jobs. Red at this commit (commons-text 1.9); green after Task 3.

- [ ] **Step 1: Add the Dependency-Check plugin to `backend/pom.xml`**

Add inside `<build><plugins>`, after the existing `spring-boot-maven-plugin`:

```xml
      <!-- TOPIC 07 (A06): software-composition analysis. Fails the build on any
           dependency with CVSS >= 7. Runs in CI (see .github/workflows/ci.yml)
           with an NVD API key; catches commons-text CVE-2022-42889 at 07-vuln. -->
      <plugin>
        <groupId>org.owasp</groupId>
        <artifactId>dependency-check-maven</artifactId>
        <version>11.1.0</version>
        <configuration>
          <failBuildOnCVSS>7</failBuildOnCVSS>
          <formats>
            <format>HTML</format>
            <format>JSON</format>
          </formats>
        </configuration>
      </plugin>
```

- [ ] **Step 2: Verify the plugin is resolvable and the pom still builds**

```powershell
.\scripts\mvn.ps1 backend help:describe -Dplugin=org.owasp:dependency-check-maven -Ddetail=false
```

Expected: the plugin descriptor prints (goals include `check`) — confirms the coordinates and version resolve. Do **not** run the full `check` goal locally; it downloads the multi-hundred-MB NVD database and needs an API key. The scan runs in CI.

- [ ] **Step 3: Create the CI workflow**

Create `.github/workflows/ci.yml`:

```yaml
name: CI

on:
  push:
  pull_request:

jobs:
  backend:
    name: Backend build + SCA
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '21'
          cache: maven
      - name: Build and unit-test
        working-directory: backend
        run: mvn -B package
      - name: OWASP Dependency-Check (fails on CVSS >= 7)
        working-directory: backend
        run: mvn -B org.owasp:dependency-check-maven:check -Dnvd.api.key=${{ secrets.NVD_API_KEY }}

  frontend:
    name: Frontend audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '20'
          cache: npm
          cache-dependency-path: frontend/package-lock.json
      - name: Install
        working-directory: frontend
        run: npm ci
      - name: Audit production dependencies (fails on critical)
        working-directory: frontend
        run: npm audit --omit=dev --audit-level=critical
      - name: Full audit (informational)
        working-directory: frontend
        run: npm audit || true
```

- [ ] **Step 4: Verify the frontend gate is green locally**

```powershell
Push-Location frontend
npm audit --omit=dev --audit-level=critical
Write-Output "exit: $LASTEXITCODE"
Pop-Location
```

Expected: `exit: 0` — no critical advisories in production dependencies. (The `high`-severity Angular 19 advisories are handled in Task 4's topic doc.)

- [ ] **Step 5: Commit (do not tag)**

```powershell
git add backend/pom.xml .github/workflows/ci.yml
git commit -m @'
ci: add GitHub Actions with OWASP Dependency-Check and npm audit (A06)

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
```

At this commit the pipeline is red: Dependency-Check fails on commons-text 1.9. That red state is the demonstration; Task 3 turns it green.

---

## Task 3: Fix the vulnerability (tag `07-fixed`)

**Files:**
- Modify: `backend/pom.xml` (commons-text 1.9 → 1.10.0)
- Modify: `security-tests/src/test/java/local/bank/security/Text4ShellTest.java` (flip the assertion)

**Interfaces:**
- Consumes: the endpoint and test from Task 1.
- Produces: `Text4ShellTest.templateInjectionIsInert()` asserting the placeholder renders literally.

- [ ] **Step 1: Flip the test to the fixed assertion (red first)**

Replace the body of `security-tests/src/test/java/local/bank/security/Text4ShellTest.java` with:

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 07 — A06. At tag 07-fixed commons-text 1.10.0 removes the dns/url/script
 * lookups from the interpolator's defaults, so the preview endpoint returns the
 * placeholder literally instead of resolving it.
 */
class Text4ShellTest {

    @Test
    void templateInjectionIsInert() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body("{\"template\":\"${dns:address|localhost}\"}")
                .when()
                .post("/api/notifications/preview")
                .then()
                .statusCode(200)
                .body("preview", equalTo("${dns:address|localhost}"));   // inert
    }
}
```

- [ ] **Step 2: Run the flipped test against the still-vulnerable stack — it must FAIL**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=Text4ShellTest
```

Expected: FAIL — the running backend still has commons-text 1.9, so `preview` is `127.0.0.1`, not the literal placeholder. This confirms the test detects the fix.

- [ ] **Step 3: Upgrade commons-text in `backend/pom.xml`**

Change the version in the commons-text dependency from `1.9` to `1.10.0`, and update the comment:

```xml
    <!-- TOPIC 07 FIX (A06): commons-text 1.10.0 removes dns/url/script from the
         interpolator's default lookups, closing CVE-2022-42889. -->
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-text</artifactId>
      <version>1.10.0</version>
    </dependency>
```

- [ ] **Step 4: Rebuild the backend and run the test — it must PASS**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 22
.\scripts\mvn.ps1 security-tests test -Dtest=Text4ShellTest
```

Expected: `Tests run: 1, Failures: 0` — the placeholder now renders literally.

- [ ] **Step 5: Run the full black-box suite (no regressions)**

```powershell
.\scripts\mvn.ps1 security-tests test
```

Expected: `BUILD SUCCESS` — all prior topics' attack tests still pass (10 tests: the 9 from topic 06 plus `Text4ShellTest`).

- [ ] **Step 6: Commit and tag `07-fixed`**

```powershell
git add backend/pom.xml security-tests/src/test/java/local/bank/security/Text4ShellTest.java
git commit -m @'
fix: upgrade Commons Text to 1.10.0, closing CVE-2022-42889 (A06)

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git tag 07-fixed
```

---

## Task 4: Documentation, compliance, and merge

**Files:**
- Create: `docs/topics/07-vulnerable-dependencies.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

- [ ] **Step 1: Write the topic lesson**

Create `docs/topics/07-vulnerable-dependencies.md`:

```markdown
# Topic 07 — Vulnerable and Outdated Components

**Branch:** `07-vulnerable-dependencies`
**Vulnerability class:** A06:2021 Vulnerable and Outdated Components
**Tags:** `07-vuln` (exploitable) → `07-fixed` (patched)

## The flaw

The backend depended on Apache Commons Text 1.9, which carries CVE-2022-42889
("Text4Shell", CVSS 9.8). Its interpolating `StringSubstitutor` enables `script`,
`dns`, and `url` lookups by default, so the `/api/notifications/preview` endpoint —
which renders a user-supplied template — let a caller run server-side lookups with a
crafted `${...}` placeholder.

## Why it matters in banking

Most breaches exploit known, unpatched CVEs in third-party code, not novel bugs. A
dependency is code you ship without reading; software-composition analysis is how you
find out you are shipping a public exploit.

## Proof

`Text4ShellTest` posts `${dns:address|localhost}` to the preview endpoint. At
`07-vuln` the server resolves it to `127.0.0.1` (the injection fired); at `07-fixed`
the placeholder is returned literally. The same injection point also enables
`${url:...}` SSRF and, on a JVM with a script engine, `${script:...}` RCE — see the
[PoC](../exploits/07-vulnerable-dependencies.md).

## The fix

Upgrade commons-text to 1.10.0 (removes the dangerous default lookups). The fix is
the upgrade — no application code changes.

## Continuous integration

Topic 07 adds the repository's first CI (`.github/workflows/ci.yml`):

- **Backend:** build, unit tests, then OWASP Dependency-Check failing on any
  dependency with CVSS >= 7. It flags CVE-2022-42889 at `07-vuln` and passes at
  `07-fixed`. Requires an `NVD_API_KEY` repository secret (free from NVD) and Actions
  enabled on the repository.
- **Frontend:** `npm audit --omit=dev --audit-level=critical` gates production
  dependencies (currently green), plus an informational full audit.

### Known, accepted frontend advisories

`npm audit` reports high-severity advisories in Angular 19 runtime packages
(GHSA-rgjc-h3x7-9mwg, GHSA-jj27-h5hq-8x99) and in dev-only build tooling
(webpack-dev-server, vite). Their only fix is a breaking upgrade to Angular 21, which
is out of scope for this topic. They are tracked here, not silenced; the CI gate is
set at `critical` for production dependencies so the lesson's clean backend upgrade is
not masked by an unrelated framework migration.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A06 → covered |
| ASVS L1 | V14.2.1 (no known-vulnerable components) → partial (backend clean; frontend tracked) |
| ISO 27001 | A.8.8 (management of technical vulnerabilities) → evidenced |
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

Change the A06 row to:

```markdown
| A06 | Vulnerable and Outdated Components | `07-vulnerable-dependencies` | [PoC](../exploits/07-vulnerable-dependencies.md) | tag `07-fixed` |
```

- [ ] **Step 3: Update `docs/compliance/asvs-checklist.md`**

Change the V14.2.1 row to:

```markdown
| V14.2.1 | All components are up to date and free of known vulnerabilities | partial | `backend/pom.xml` (commons-text 1.10.0), Dependency-Check + `npm audit` in CI | Backend clean; Angular 19 advisories tracked (breaking upgrade), topic 07 |
```

- [ ] **Step 4: Update `docs/compliance/iso27001-mapping.md`**

Change the A.8.8 row to:

```markdown
| A.8.8 | Management of technical vulnerabilities | evidenced | topic 07 | SCA in CI (Dependency-Check + npm audit), documented upgrade path |
```

- [ ] **Step 5: Update the topic 07 row in `README.md`**

```markdown
| 07 | `07-vulnerable-dependencies` | known-CVE dependency (Text4Shell) | A06 | ✅ done |
```

- [ ] **Step 6: Final verification from a clean slate**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

Expected: `Stack is healthy.` and `BUILD SUCCESS` — all attack tests green, including `Text4ShellTest` asserting the injection is inert.

- [ ] **Step 7: Commit, merge to main, and push**

```powershell
git add docs README.md
git commit -m @'
docs: document topic 07 and update compliance matrices

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git checkout main
git merge --no-ff 07-vulnerable-dependencies -m @'
merge: topic 07 vulnerable and outdated components

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git push origin main --tags
git push origin 07-vulnerable-dependencies
```

Expected: `main` fast-forwards on the remote, tags `07-vuln`/`07-fixed` are pushed, and the topic branch is published. After the push, confirm the GitHub Actions run: the pipeline should be **green** on `main` (commons-text 1.10.0). If the backend job errors on a missing `NVD_API_KEY`, set the repository secret — this is one-time environment setup, noted in the topic doc, not a code fix.

---

## Self-Review

**Spec coverage:**
- Vulnerable dependency + CVE-2022-42889 → Task 1 (commons-text 1.9) ✓
- Reachable endpoint (`/api/notifications/preview`, `StringSubstitutor.createInterpolator()`) → Task 1 Steps 5–6 ✓
- Deterministic `dns` proof (`${dns:address|localhost}` → `127.0.0.1`) → Task 1 Step 2/8, flipped Task 3 ✓
- Java-21/Nashorn nuance (RCE documented, not asserted) → exploit doc §B, topic doc Proof ✓
- The fix is the upgrade (1.10.0) → Task 3 Step 3 ✓
- CI: GitHub Actions, Dependency-Check (CVSS ≥ 7) + npm audit → Task 2 ✓
- `NVD_API_KEY` secret + Actions-enabled prerequisites documented → Task 4 Step 1 topic doc, Step 7 note ✓
- security-tests NOT in CI (need the stack) → Task 2 workflow omits them ✓
- Compliance: A06 covered, V14.2.1, A.8.8 → Task 4 Steps 2–4 ✓

**Deviation from spec (deliberate, discovered in planning):** the spec's compliance table said V14.2.1 fail→**pass**. Planning found real high-severity Angular 19 runtime advisories (fixable only by a breaking Angular 21 upgrade), so a flat "pass" would be inaccurate. This plan sets V14.2.1 to **partial** (backend clean, frontend tracked) and gates CI's `npm audit` at `critical` for production deps rather than `high`. This is the honest reading of A06 and is documented in the topic doc's "Known, accepted frontend advisories" section.

**Placeholder scan:** none. `TOPIC 07` comments are deliberate markers. The `|| true` on the informational audit step is intentional (non-gating visibility).

**Type consistency:** `TemplatePreviewRequest(String template)` / `TemplatePreviewResponse(String preview)` used consistently across controller, test JSON (`template` in, `preview` out), and docs. Test class `Text4ShellTest` and method names are consistent between Task 1 (vuln) and Task 3 (fixed). Tag names `07-vuln`/`07-fixed` consistent throughout.

**Empirical-verification notes:** the `dns` lookup resolving `localhost` to `127.0.0.1` is deterministic and offline (JVM resolver); confirmed by hand in Task 1 Step 8 before the assertion is trusted. The production-scoped `npm audit --omit=dev --audit-level=critical` gate was verified green (exit 0) during planning. Dependency-Check is verified only in CI (its NVD download makes local runs impractical); Task 2 Step 2 confirms the plugin resolves without running the full scan.
