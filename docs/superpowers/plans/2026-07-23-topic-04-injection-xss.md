# Topic 04: Injection & Stored XSS — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrate and fix two OWASP A03 injection flaws — SQL injection in an account-search endpoint, and stored XSS in the transaction list — then fix them with parameterized queries, output escaping, and a Content-Security-Policy header.

**Architecture:** Branch `04-injection-xss` from `main` (topics 01–03). Add a raw-SQL search endpoint and a frontend transactions view that renders descriptions as live HTML; prove both exploits (SQLi via REST-assured, XSS via Playwright); tag `04-vuln`. Then parameterize the query, switch the view to escaped interpolation, add a CSP header; tag `04-fixed`.

**Tech Stack:** unchanged — Spring Boot 3.4 (`JdbcTemplate`, already on the classpath via data-jpa), Angular 19, nginx, REST-assured, Playwright for the browser proof. No new dependencies.

## Global Constraints

- Inherits all constraints from the topic 01–02 and topic 03 plans: PowerShell, host Java 8 (Maven in a container via `scripts/mvn.ps1`), ports 8080/8081/4200/5432, seed users, Conventional Commits, Keycloak issuer pinned via `KC_HOSTNAME`.
- To capture Maven output reliably from PowerShell, run the container with `Start-Process docker ... -RedirectStandardOutput`/`-RedirectStandardError`.
- Tags `04-vuln` and `04-fixed` are mandatory.
- Planted flaws are deliberately insecure; the topic doc must say so.
- Honesty constraint: the app keeps the access token in keycloak-js memory, not `localStorage`. The XSS lesson demonstrates arbitrary JavaScript execution in the victim's session; it does not claim a `localStorage` token theft.

## File Structure

| Path | Responsibility |
|---|---|
| `backend/.../web/AccountSearchController.java` | `GET /api/accounts/search?iban=` |
| `backend/.../service/AccountSearchService.java` | the query — raw concat (vuln) → parameterized (fix) |
| `backend/src/test/java/local/bank/service/AccountSearchServiceTest.java` | unit test pinning injection behaviour |
| `security-tests/.../security/SqlInjectionTest.java` | black-box SQLi attack |
| `frontend/src/app/transactions/transactions.component.ts` | renders descriptions — `[innerHTML]` (vuln) → `{{ }}` (fix) |
| `frontend/nginx.conf` | gains a Content-Security-Policy header (fix) |
| `docs/topics/04-injection-xss.md`, `docs/exploits/04-injection-xss.md` | lesson + PoC |
| `docs/compliance/*` | move A03 / V5 rows |

---

## Task 1: SQL injection — raw-concat search endpoint (part of `04-vuln`)

**Files:**
- Create: `backend/src/main/java/local/bank/service/AccountSearchService.java`, `backend/src/main/java/local/bank/web/AccountSearchController.java`
- Test: `backend/src/test/java/local/bank/service/AccountSearchServiceTest.java`
- Create: `security-tests/src/test/java/local/bank/security/SqlInjectionTest.java`

**Interfaces:**
- Consumes: `JdbcTemplate` (auto-configured), the JWT principal.
- Produces:
  - `AccountSearchService.search(String username, String ibanFragment) : List<Map<String,Object>>` — **raw string concatenation in topic 01→04; the injection point.** Each row has keys `id`, `iban`, `balance`, `owner`.
  - `GET /api/accounts/search?iban=<fragment>` → the caller's matching accounts (intended), any account (via injection).

- [ ] **Step 1: Branch and bring the stack up**

```powershell
git checkout main
git checkout -b 04-injection-xss
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.`

- [ ] **Step 2: Write `AccountSearchService.java` (the vulnerable version)**

```java
package local.bank.service;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;

@Service
public class AccountSearchService {

    private final JdbcTemplate jdbc;

    public AccountSearchService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /**
     * TOPIC 04 (A03 Injection): DELIBERATELY VULNERABLE. Builds SQL by string
     * concatenation, so an attacker can break out of the username filter and read
     * every account. The topic 04 fix parameterizes this query.
     */
    public List<Map<String, Object>> search(String username, String ibanFragment) {
        String sql = "SELECT a.id AS id, a.iban AS iban, a.balance AS balance, c.username AS owner "
                + "FROM account a JOIN customer c ON c.id = a.owner_id "
                + "WHERE c.username = '" + username + "' AND a.iban LIKE '%" + ibanFragment + "%'";
        return jdbc.queryForList(sql);
    }
}
```

- [ ] **Step 3: Write `AccountSearchController.java`**

```java
package local.bank.web;

import local.bank.service.AccountSearchService;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/accounts/search")
public class AccountSearchController {

    private final AccountSearchService searchService;

    public AccountSearchController(AccountSearchService searchService) {
        this.searchService = searchService;
    }

    @GetMapping
    public List<Map<String, Object>> search(@RequestParam("iban") String iban,
                                            @AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        return searchService.search(username, iban);
    }
}
```

Note: `/api/accounts/search` is declared before `/{id}` matching in Spring MVC path resolution — `search` is a literal segment and takes precedence over the `{id}` variable in `AccountController`, so no conflict.

- [ ] **Step 4: Write the failing unit test `AccountSearchServiceTest.java`**

The second test asserts the flaw (injection reads bob's account) so the fix is a visible change.

```java
package local.bank.service;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
class AccountSearchServiceTest {

    @Autowired
    AccountSearchService searchService;

    @Test
    void plainSearchReturnsOnlyTheCallersAccounts() {
        List<Map<String, Object>> results = searchService.search("alice", "FR76");
        assertThat(results).allSatisfy(row -> assertThat(row.get("owner")).isEqualTo("alice"));
    }

    // TOPIC 04: documents the SQL-injection flaw. Topic 04 fix replaces this test.
    @Test
    void injectionBreaksOutOfTheUsernameFilter() {
        List<Map<String, Object>> results =
                searchService.search("alice", "%' OR '1'='1' OR a.iban LIKE '%");
        assertThat(results).anySatisfy(row -> assertThat(row.get("owner")).isEqualTo("bob"));
    }
}
```

- [ ] **Step 5: Run the unit test to verify it fails, then passes**

```powershell
.\scripts\mvn.ps1 backend test -Dtest=AccountSearchServiceTest
```

Expected: fails first with `cannot find symbol: class AccountSearchService`. After Steps 2–3 are in place it passes: `Tests run: 2, Failures: 0`.

- [ ] **Step 6: Write `SqlInjectionTest.java` (black-box, against the live stack)**

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.hasItem;

/**
 * Topic 04 — A03 SQL Injection. At tag 04-vuln the injection payload exposes
 * bob's account to alice, so this asserts the attack SUCCEEDS. Task 3 flips it.
 */
class SqlInjectionTest {

    private static final String INJECTION = "%' OR '1'='1' OR a.iban LIKE '%";

    @Test
    void aliceLeaksBobsAccountViaInjection() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .queryParam("iban", INJECTION)
                .when()
                .get("/api/accounts/search")
                .then()
                .statusCode(200)
                .body("owner", hasItem("bob"));   // FLAW: injection leaks bob's row
    }
}
```

- [ ] **Step 7: Rebuild the backend and run the black-box test — it must PASS**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 22
.\scripts\mvn.ps1 security-tests test -Dtest=SqlInjectionTest
```

Expected: PASS — alice's injected search returned bob's account.

- [ ] **Step 8: Commit (the SQLi half of `04-vuln`)**

```powershell
git add backend/src security-tests/src/test/java/local/bank/security/SqlInjectionTest.java
git commit -m "test: prove SQL injection in account search leaks other accounts (A03)"
```

---

## Task 2: Stored XSS — unescaped transaction descriptions (completes `04-vuln`)

**Files:**
- Create: `frontend/src/app/transactions/transactions.component.ts`
- Modify: `frontend/src/app/accounts/account.service.ts` (add `accountDetail`), `frontend/src/app/app.component.ts` (show the view)
- Create: `docs/exploits/04-injection-xss.md`

**Interfaces:**
- Consumes: `GET /api/accounts/{id}` from topic 01 (returns `transactions[].description`).
- Produces: a transactions list that renders each `description` via `[innerHTML]` (the XSS sink). `AccountService.accountDetail(id)` → `Observable<AccountDetail>` with `transactions: {description, amount, direction}[]`.

- [ ] **Step 1: Add `accountDetail` to `account.service.ts`**

Add the interface and method:

```ts
export interface Transaction {
  description: string;
  amount: number;
  direction: string;
}

export interface AccountDetail {
  id: number;
  iban: string;
  balance: number;
  ownerUsername: string;
  transactions: Transaction[];
}
```

and inside `AccountService`:

```ts
  accountDetail(id: number): Observable<AccountDetail> {
    return this.http.get<AccountDetail>(`${API}/accounts/${id}`);
  }
```

- [ ] **Step 2: Write `transactions.component.ts` (the vulnerable version)**

IMPORTANT: Angular's plain `[innerHTML]` binding is **safe** — its built-in
`DomSanitizer` strips event handlers like `onerror`, so `<img onerror>` renders
inert. The real-world XSS anti-pattern is calling
`DomSanitizer.bypassSecurityTrustHtml()`, which disables that protection. That is
what a developer writes when they "just want to render some HTML". The vulnerable
component must use the bypass, or there is no XSS to demonstrate.

```ts
import { Component, Input, OnChanges, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';
import { AccountService } from '../accounts/account.service';

interface RenderedTx {
  safeDescription: SafeHtml;
  amount: number;
  direction: string;
}

@Component({
  selector: 'app-transactions',
  standalone: true,
  imports: [CommonModule],
  template: `
    <h2>Transactions for account {{ accountId }}</h2>
    <ul>
      <li *ngFor="let t of transactions()">
        <span [innerHTML]="t.safeDescription"></span>
        — {{ t.amount | number: '1.2-2' }} ({{ t.direction }})
      </li>
    </ul>
  `,
})
export class TransactionsComponent implements OnChanges {
  private accountService = inject(AccountService);
  private sanitizer = inject(DomSanitizer);

  @Input() accountId = 1001;
  transactions = signal<RenderedTx[]>([]);

  ngOnChanges(): void {
    this.accountService.accountDetail(this.accountId).subscribe({
      next: (detail) =>
        this.transactions.set(
          detail.transactions.map((t) => ({
            // TOPIC 04 (A03 XSS): bypassSecurityTrustHtml disables Angular's built-in
            // sanitizer, so an onerror payload in the description executes. The topic 04
            // fix removes the bypass.
            safeDescription: this.sanitizer.bypassSecurityTrustHtml(t.description),
            amount: t.amount,
            direction: t.direction,
          })),
        ),
    });
  }
}
```

- [ ] **Step 3: Show the transactions view and expose a refresh in `app.component.ts`**

Replace the component with one that includes the transactions list and reloads it after a transfer:

```ts
import { Component, ViewChild } from '@angular/core';
import { AccountsComponent } from './accounts/accounts.component';
import { TransferComponent } from './transfer/transfer.component';
import { TransactionsComponent } from './transactions/transactions.component';
import { currentUsername, keycloak } from './auth/keycloak';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [AccountsComponent, TransferComponent, TransactionsComponent],
  template: `
    <header style="display:flex;justify-content:space-between;align-items:center">
      <h1>Demo Bank <small style="color:crimson">(intentionally insecure)</small></h1>
      <div>
        Signed in as <strong>{{ username }}</strong>
        <button (click)="logout()">Log out</button>
      </div>
    </header>
    <app-accounts #accountList />
    <app-transfer (completed)="accountList.reload(); txns.ngOnChanges()" />
    <app-transactions #txns [accountId]="1001" />
  `,
})
export class AppComponent {
  @ViewChild('accountList') accountList!: AccountsComponent;

  username = currentUsername();

  logout(): void {
    keycloak.logout({ redirectUri: 'http://localhost:4200' });
  }
}
```

- [ ] **Step 4: Rebuild the frontend**

```powershell
docker compose up -d --build frontend
Start-Sleep -Seconds 8
```

- [ ] **Step 5: Store an XSS payload as a transfer description**

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
$payload = '{"fromAccountId":1001,"toAccountId":2002,"amount":1.00,"description":"<img src=x onerror=\"document.title=1337+String.fromCharCode(58)+document.body.dataset.pwned='"'"'yes'"'"'\">"}'
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $payload
```

(Any `onerror` payload works; this one sets `document.title` and a data attribute so a test can detect execution. If the quoting is awkward in your shell, store the transfer through the UI instead: log in as alice and enter `<img src=x onerror="document.title='XSS'">` as the description.)

- [ ] **Step 6: Prove the XSS executes, using Playwright**

Drive a browser (the login flow is the same as topic 01): navigate to `http://localhost:4200`, log in as `alice`/`password`, wait for the transactions list, then read `document.title`.

Expected at `04-vuln`: the page title has been altered by the injected `onerror` handler (e.g. contains `1337:` / `document.body.dataset.pwned === 'yes'`), proving arbitrary JavaScript ran in alice's authenticated session. Record the observed title in the exploit doc.

If you cannot run Playwright, open `http://localhost:4200` manually, log in as alice, and confirm the browser tab title changes / a scripted effect fires when the transactions list renders.

- [ ] **Step 7: Write `docs/exploits/04-injection-xss.md`**

```markdown
# Exploit — SQL injection and stored XSS

**Topic:** 04 — Injection (OWASP A03:2021)
**Tags:** exploitable at `04-vuln`, blocked at `04-fixed`

## A. SQL injection — read any account

`GET /api/accounts/search?iban=` builds SQL by string concatenation.

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$inj = "%' OR '1'='1' OR a.iban LIKE '%"
Invoke-RestMethod ("http://localhost:8081/api/accounts/search?iban=" + [uri]::EscapeDataString($inj)) -Headers @{ Authorization = "Bearer $token" }
```

Expected at `04-vuln`: results include bob's account (owner `bob`).
Expected at `04-fixed`: results contain only alice's accounts (the payload is a literal IBAN fragment that matches nothing).

## B. Stored XSS — arbitrary JavaScript in the victim's session

The transaction list renders the transfer description with Angular `[innerHTML]`,
so a description of `<img src=x onerror="...">` executes when viewed.

1. Store the payload as a transfer description (via the transfer form or the API).
2. Load the app and open the transactions list.

Expected at `04-vuln`: the `onerror` handler runs (the tab title changes).
Expected at `04-fixed`: the description is shown as literal text; no script runs.

Note: this app keeps the access token in keycloak-js memory, so the payload
demonstrates code execution in the victim's origin (which can act as the user or
exfiltrate data), not a `localStorage` token read.

## The fix

Parameterize the search query; render descriptions with escaped interpolation
(`{{ }}`); and set a Content-Security-Policy header that blocks inline script.
See `git diff 04-vuln 04-fixed`.
```

- [ ] **Step 8: Commit and tag `04-vuln`**

```powershell
git add frontend/src docs/exploits/04-injection-xss.md
git commit -m "feat: render transaction descriptions as HTML, enabling stored XSS (A03)"
git tag 04-vuln
```

---

## Task 3: Fix both injections (tag `04-fixed`)

**Files:**
- Modify: `backend/src/main/java/local/bank/service/AccountSearchService.java`, `backend/src/test/java/local/bank/service/AccountSearchServiceTest.java`
- Modify: `security-tests/src/test/java/local/bank/security/SqlInjectionTest.java`
- Modify: `frontend/src/app/transactions/transactions.component.ts`, `frontend/nginx.conf`

- [ ] **Step 1: Parameterize the search query**

Replace the `search` method body in `AccountSearchService.java`:

```java
    /**
     * TOPIC 04 FIX (A03): parameterized query. The fragment is bound as a value, so
     * an injection string is treated as a literal IBAN fragment.
     */
    public List<Map<String, Object>> search(String username, String ibanFragment) {
        String sql = "SELECT a.id AS id, a.iban AS iban, a.balance AS balance, c.username AS owner "
                + "FROM account a JOIN customer c ON c.id = a.owner_id "
                + "WHERE c.username = ? AND a.iban LIKE ?";
        return jdbc.queryForList(sql, username, "%" + ibanFragment + "%");
    }
```

- [ ] **Step 2: Flip the unit test**

Replace `injectionBreaksOutOfTheUsernameFilter` in `AccountSearchServiceTest.java`:

```java
    @Test
    void injectionIsNeutralizedByParameterization() {
        List<Map<String, Object>> results =
                searchService.search("alice", "%' OR '1'='1' OR a.iban LIKE '%");
        assertThat(results).noneSatisfy(row -> assertThat(row.get("owner")).isEqualTo("bob"));
    }
```

- [ ] **Step 3: Run the backend unit tests**

```powershell
.\scripts\mvn.ps1 backend test
```

Expected: `BUILD SUCCESS`; the injection test now asserts bob is not leaked.

- [ ] **Step 4: Escape the transaction description**

In `transactions.component.ts`, replace the `[innerHTML]` line with escaped interpolation:

```html
        <span>{{ t.description }}</span>
```

Angular interpolation HTML-escapes by default, so the payload is shown as text.

- [ ] **Step 5: Add a Content-Security-Policy header (defence in depth)**

In `frontend/nginx.conf`, inside the `server` block, add:

```nginx
    add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' http://localhost:8081 http://localhost:8080; frame-ancestors 'none'" always;
```

`script-src 'self'` (no `'unsafe-inline'`) blocks inline event handlers such as
`onerror`, so even if an unescaped sink reappeared, the payload could not run.
`style-src` keeps `'unsafe-inline'` because Angular injects component styles inline.

- [ ] **Step 6: Flip the SQLi black-box test**

In `SqlInjectionTest.java`, rename and invert the assertion:

```java
import static org.hamcrest.Matchers.not;
```

```java
    @Test
    void injectionNoLongerLeaksBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .queryParam("iban", INJECTION)
                .when()
                .get("/api/accounts/search")
                .then()
                .statusCode(200)
                .body("owner", not(hasItem("bob")));   // injection neutralized
    }
```

- [ ] **Step 7: Rebuild and run the black-box suite**

```powershell
docker compose up -d --build backend frontend
Start-Sleep -Seconds 24
.\scripts\mvn.ps1 security-tests test
```

Expected: `BUILD SUCCESS`; SQLi neutralized, and topics 02/03 attack tests still pass.

- [ ] **Step 8: Confirm the XSS is neutralized with Playwright**

Re-run the browser check from Task 2 Step 6 (the payload is still stored in the DB).

Expected at `04-fixed`: the tab title is unchanged (no script ran) and the
transaction row shows the literal text `<img src=x onerror=...>`. Confirm the
response carries the `Content-Security-Policy` header:

```powershell
(Invoke-WebRequest http://localhost:4200 -UseBasicParsing).Headers['Content-Security-Policy']
```

Expected: the CSP string is present.

- [ ] **Step 9: Commit and tag `04-fixed`**

```powershell
git add backend/src security-tests/src frontend/src frontend/nginx.conf
git commit -m "fix: parameterize search, escape descriptions, add CSP (A03)"
git tag 04-fixed
```

---

## Task 4: Documentation, compliance, and merge

**Files:**
- Create: `docs/topics/04-injection-xss.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

- [ ] **Step 1: Write `docs/topics/04-injection-xss.md`**

```markdown
# Topic 04 — Injection & Stored XSS

**Branch:** `04-injection-xss`
**Vulnerability class:** A03:2021 Injection
**Tags:** `04-vuln` (exploitable) → `04-fixed` (patched)

## The flaws

1. **SQL injection.** `GET /api/accounts/search?iban=` built its query by string
   concatenation. Alice sent `%' OR '1'='1' OR a.iban LIKE '%` and broke out of the
   `WHERE username = 'alice'` filter, reading every account.
2. **Stored XSS.** The transaction list rendered the transfer description with
   `[innerHTML]`. A description of `<img src=x onerror="...">` executed arbitrary
   JavaScript in the viewer's authenticated session.

## Why it matters in banking

Injection turns a text field into code — a query that reads every customer's
balance, or a script that acts inside a logged-in customer's browser.

## The fixes

- The search query is parameterized: the fragment is bound as a value, so an
  injection string matches nothing.
- Descriptions are rendered with escaped interpolation (`{{ }}`); the payload is
  shown as literal text.
- A Content-Security-Policy header (`script-src 'self'`) blocks inline event
  handlers as defence in depth.

See `git diff 04-vuln 04-fixed`. `SqlInjectionTest` proves the SQLi is closed;
`AccountSearchServiceTest` pins it at the unit level; the XSS fix is verified in a
browser (Playwright) plus the CSP header check.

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
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

Change the A03 row to:

```markdown
| A03 | Injection | `04-injection-xss` | [PoC](../exploits/04-injection-xss.md) | tag `04-fixed` |
```

- [ ] **Step 3: Update `docs/compliance/asvs-checklist.md`**

Change the V5.3.3 row and add two rows:

```markdown
| V5.3.3 | Output encoding prevents cross-site scripting | pass | `frontend/src/app/transactions/transactions.component.ts` (escaped `{{ }}`) | Topic 04 |
| V5.3.4 | Data selection uses parameterized queries | pass | `AccountSearchService` (bound parameters), `SqlInjectionTest` | Topic 04 |
```

Change the V14.4.3 row to:

```markdown
| V14.4.3 | A Content Security Policy is set | pass | `frontend/nginx.conf` (`Content-Security-Policy`) | Topic 04 |
```

- [ ] **Step 4: Update `docs/compliance/iso27001-mapping.md`**

Change the A.8.28 row to:

```markdown
| A.8.28 | Secure coding | evidenced | topics 02, 03, 04 | ownership checks, JWT validation, parameterized queries + output encoding |
```

- [ ] **Step 5: Update the topic 04 row in `README.md`**

```markdown
| 04 | `04-injection-xss` | SQL injection + stored XSS | A03 | ✅ done |
```

- [ ] **Step 6: Final verification from a clean slate**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

Expected: `Stack is healthy.` and `BUILD SUCCESS` — all attack tests green (SQLi neutralized, IDOR and forgery still blocked).

- [ ] **Step 7: Commit and merge to main**

```powershell
git add docs README.md
git commit -m "docs: document topic 04 and update compliance matrices"
git checkout main
git merge --no-ff 04-injection-xss -m "merge: topic 04 injection and stored XSS"
git push origin main --tags
git push origin 04-injection-xss
```

---

## Self-Review

**Spec coverage (topic 04 row):** "transfer description rendered with innerHTML → stored XSS; plus one raw-SQL search endpoint. Fix: Angular sanitization + CSP, parameterized queries, token out of localStorage."
- stored XSS via innerHTML on description → Task 2 ✓
- raw-SQL search endpoint → Task 1 ✓
- Angular sanitization (escaped interpolation) + CSP → Task 3 Steps 4–5 ✓
- parameterized queries → Task 3 Step 1 ✓
- "token out of localStorage" → not applicable: the token is already in keycloak-js
  memory, not localStorage. Documented explicitly rather than adding an artificial
  localStorage step just to remove it. ✓

**Placeholder scan:** none. `TOPIC 04` comments are deliberate flaw markers.

**Type consistency:** `AccountSearchService.search(String,String)` stable across vuln/fix; `AccountService.accountDetail(id)` and the `Transaction`/`AccountDetail` interfaces match the topic-01 `/api/accounts/{id}` DTO shape (`ownerUsername`, `transactions[].description/amount/direction`). The injection payload string is identical in the unit test, the black-box test, and the exploit doc.

**Ordering note:** `/api/accounts/search` vs `/api/accounts/{id}` — Spring MVC matches the literal `search` segment ahead of the `{id}` template, so the search endpoint does not collide with account detail. Verified at runtime in Task 1 Step 7.

**XSS test automation:** stored XSS requires a JS-executing browser, so its proof is a Playwright reproduction, not a REST-assured assertion. The SQLi flaw carries the automated regression weight in `security-tests`; the XSS fix is guarded by the browser check plus the CSP-header assertion.
