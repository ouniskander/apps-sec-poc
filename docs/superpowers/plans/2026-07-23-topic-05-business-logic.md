# Topic 05: Business-Logic Flaws (Negative Amounts, Overdraft, Race) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrate and fix OWASP A04 business-logic flaws in the transfer flow — negative amounts, overdraft (no sufficient-funds check), and a concurrent-transfer race — with server-side validation, a balance check, pessimistic row locking, and a database CHECK constraint.

**Architecture:** Branch `05-business-logic` from `main` (topics 01–04). The transfer service currently moves money with no amount or balance validation and no locking. Prove the exploits (negative amount and overdraft via REST-assured; the race via a re-seeded parallel PowerShell demo), tag `05-vuln`. Then add validation, a sufficient-funds check, pessimistic locking, and a DB constraint; flip the tests; tag `05-fixed`.

**Tech Stack:** unchanged — Spring Boot 3.4 (JPA pessimistic lock, Bean Validation, Hibernate `@Check`), REST-assured. No new dependencies.

## Global Constraints

- Inherits all constraints from prior plans: PowerShell, host Java 8 (Maven in a container via `scripts/mvn.ps1`), ports, seed users (alice owns 1001 balance 5000; bob owns 2002 balance 3000), Conventional Commits, Keycloak issuer pinned via `KC_HOSTNAME`.
- Capture Maven output with `Start-Process docker ... -RedirectStandardOutput`/`-RedirectStandardError`.
- Tags `05-vuln` and `05-fixed` are mandatory.
- The backend re-seeds on every restart (`ddl-auto: create-drop` + `data.sql`); use `docker compose restart backend` to reset balances before any balance-sensitive demonstration.

## File Structure

| Path | Responsibility |
|---|---|
| `backend/.../service/TransferService.java` | transfer logic — validation, balance check, locking added by the fix |
| `backend/.../repository/AccountRepository.java` | gains `findByIdForUpdate` (pessimistic write lock) |
| `backend/.../domain/Account.java` | gains a `@Check(balance >= 0)` constraint (fix) |
| `backend/.../web/dto/TransferRequest.java` | gains `@Positive` on amount (fix) |
| `backend/src/test/java/local/bank/service/TransferServiceTest.java` | unit tests: negative + overdraft rejected |
| `security-tests/.../security/NegativeAmountTest.java`, `OverdraftTest.java` | black-box attacks (status flips) |
| `docs/topics/05-business-logic.md`, `docs/exploits/05-business-logic.md` | lesson + PoC (incl. the concurrency demo) |
| `docs/compliance/*` | move A04 / V rows |

---

## Task 1: Prove the business-logic flaws (tag `05-vuln`)

**Files:**
- Create: `security-tests/src/test/java/local/bank/security/NegativeAmountTest.java`, `security-tests/src/test/java/local/bank/security/OverdraftTest.java`
- Create: `docs/exploits/05-business-logic.md`

**Interfaces:**
- Consumes: the running stack; `POST /api/transfers` from topic 01.
- Produces: two black-box tests asserting the transfers are accepted (`204`) at `05-vuln`.

- [ ] **Step 1: Branch and bring the stack up (fresh seed)**

```powershell
git checkout main
git checkout -b 05-business-logic
docker compose up -d --build
Start-Sleep -Seconds 60
docker compose restart backend
Start-Sleep -Seconds 18
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.`

- [ ] **Step 2: Demonstrate the negative-amount theft by hand**

Alice moves `-500` from her account (1001) to bob (2002).

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
$before = (Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers @{Authorization="Bearer $token"}).balance
$t = @{ fromAccountId=1001; toAccountId=2002; amount=-500; description='negative' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t
$after = (Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers @{Authorization="Bearer $token"}).balance
Write-Host "alice balance: $before -> $after (gained by sending a negative transfer)"
```

Expected: alice's balance **increased** by 500 (bob's dropped by 500). A negative amount reverses the direction of money flow.

- [ ] **Step 3: Demonstrate overdraft by hand**

```powershell
$t = @{ fromAccountId=1001; toAccountId=2002; amount=999999; description='overdraft' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t
$after = (Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers @{Authorization="Bearer $token"}).balance
Write-Host "alice balance after overdraft: $after (money created from nothing)"
```

Expected: alice's balance is now strongly negative — the account overdrew with no limit.

- [ ] **Step 4: Reset state, then write `NegativeAmountTest.java`**

```powershell
docker compose restart backend
Start-Sleep -Seconds 18
```

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 05 — A04. At tag 05-vuln a negative transfer amount is accepted (204),
 * reversing the money flow. Task 2 flips this to expect 400.
 */
class NegativeAmountTest {

    @Test
    void negativeAmountIsAccepted() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":-500.00,\"description\":\"negative\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);   // FLAW: negative amount accepted
    }
}
```

- [ ] **Step 5: Write `OverdraftTest.java`**

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;

/**
 * Topic 05 — A04. At tag 05-vuln a transfer exceeding the balance is accepted
 * (204), overdrawing the account. Task 2 flips this to expect 422.
 */
class OverdraftTest {

    @Test
    void overdraftIsAccepted() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":999999.00,\"description\":\"overdraft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);   // FLAW: overdraft accepted
    }
}
```

- [ ] **Step 6: Run the two tests — they must PASS (flaws present)**

```powershell
docker compose restart backend
Start-Sleep -Seconds 18
.\scripts\mvn.ps1 security-tests test -Dtest=NegativeAmountTest,OverdraftTest
```

Expected: `Tests run: 2, Failures: 0`. Both transfers accepted.

- [ ] **Step 7: Demonstrate the race condition (illustrative, by script)**

Reset, then fire six concurrent 1000-transfers from alice (balance 5000) to bob.

```powershell
docker compose restart backend
Start-Sleep -Seconds 18
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
1..6 | ForEach-Object -Parallel {
  $h = @{ Authorization = "Bearer $using:token"; 'Content-Type' = 'application/json' }
  $t = @{ fromAccountId=1001; toAccountId=2002; amount=1000; description="race$_" } | ConvertTo-Json -Compress
  try { Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t } catch {}
} -ThrottleLimit 6
$after = (Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers @{Authorization="Bearer $token"}).balance
Write-Host "alice balance after 6 concurrent 1000-transfers: $after"
```

Expected at `05-vuln`: alice's balance is negative (e.g. -1000) — six 1000-transfers all succeeded against a 5000 balance because there is no balance check and no locking. (`ForEach-Object -Parallel` requires PowerShell 7; if only Windows PowerShell 5.1 is available, run the transfers in six separate terminals or accept the single-request overdraft demo from Step 3 as sufficient.)

- [ ] **Step 8: Write `docs/exploits/05-business-logic.md`**

```markdown
# Exploit — business-logic flaws in transfers

**Topic:** 05 — Insecure Design / business logic (OWASP A04:2021)
**Tags:** exploitable at `05-vuln`, fixed at `05-fixed`

## A. Negative amount reverses the money flow

```powershell
$t = @{ fromAccountId=1001; toAccountId=2002; amount=-500; description='x' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t
```

Expected at `05-vuln`: `204`; alice's balance rises by 500, bob's falls by 500.
Expected at `05-fixed`: `400 Bad Request`; balances unchanged.

## B. Overdraft creates money

```powershell
$t = @{ fromAccountId=1001; toAccountId=2002; amount=999999; description='x' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t
```

Expected at `05-vuln`: `204`; alice's balance goes strongly negative.
Expected at `05-fixed`: `422 Unprocessable Entity`; balances unchanged.

## C. Concurrent transfers race past the balance

Fire six concurrent 1000-transfers from a 5000 balance (see the plan's Task 1
Step 7). At `05-vuln` all six succeed and the balance goes negative, because the
read-modify-write on the balance is not atomic. At `05-fixed` the row is locked
(`SELECT ... FOR UPDATE`) so the balance check is atomic: exactly five succeed,
the sixth gets `422`, and the balance never drops below zero.

## The fix

Reject non-positive amounts (`@Positive` + a service check → 400); reject
transfers exceeding the balance (→ 422); take a pessimistic write lock on the
account rows so concurrent transfers serialize; and add a database
`CHECK (balance >= 0)` constraint as a last line of defence. See
`git diff 05-vuln 05-fixed`.
```

- [ ] **Step 9: Commit and tag `05-vuln`**

```powershell
git add security-tests/src/test/java/local/bank/security/NegativeAmountTest.java security-tests/src/test/java/local/bank/security/OverdraftTest.java docs/exploits/05-business-logic.md
git commit -m "test: prove negative-amount and overdraft transfers are accepted (A04)"
git tag 05-vuln
```

---

## Task 2: Add validation, sufficient-funds check, locking, and DB constraint (tag `05-fixed`)

**Files:**
- Modify: `backend/.../web/dto/TransferRequest.java`, `backend/.../repository/AccountRepository.java`, `backend/.../service/TransferService.java`, `backend/.../domain/Account.java`
- Modify: `backend/src/test/java/local/bank/service/TransferServiceTest.java`
- Modify: `security-tests/.../NegativeAmountTest.java`, `security-tests/.../OverdraftTest.java`

**Interfaces:**
- Produces: `AccountRepository.findByIdForUpdate(Long) : Optional<Account>` (pessimistic write lock). `TransferService.transfer(...)` now rejects amount ≤ 0 (400), insufficient funds (422), and serializes concurrent debits.

- [ ] **Step 1: Add `@Positive` to `TransferRequest.java`**

```java
package local.bank.web.dto;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;

import java.math.BigDecimal;

public record TransferRequest(
        @NotNull Long fromAccountId,
        @NotNull Long toAccountId,
        @NotNull @Positive BigDecimal amount,
        String description) {
}
```

`@Positive` makes the controller reject amount ≤ 0 with `400` before the service runs.

- [ ] **Step 2: Add a locking finder to `AccountRepository.java`**

```java
package local.bank.repository;

import jakarta.persistence.LockModeType;
import local.bank.domain.Account;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface AccountRepository extends JpaRepository<Account, Long> {
    List<Account> findByOwnerUsername(String username);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select a from Account a where a.id = :id")
    Optional<Account> findByIdForUpdate(@Param("id") Long id);
}
```

- [ ] **Step 3: Rewrite `TransferService.transfer` with validation, funds check, and ordered locking**

```java
package local.bank.service;

import local.bank.domain.Account;
import local.bank.domain.BankTransaction;
import local.bank.repository.AccountRepository;
import local.bank.repository.BankTransactionRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.time.Instant;

@Service
public class TransferService {

    private final AccountRepository accountRepository;
    private final BankTransactionRepository transactionRepository;

    public TransferService(AccountRepository accountRepository,
                           BankTransactionRepository transactionRepository) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
    }

    /**
     * TOPIC 05 FIX (A04): validates the amount is positive, verifies sufficient
     * funds, and locks the account rows so concurrent transfers cannot race past
     * the balance check. Ownership enforcement (topic 02) is retained.
     */
    @Transactional
    public void transfer(Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String description, String callerUsername) {
        if (amount == null || amount.compareTo(BigDecimal.ZERO) <= 0) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Amount must be positive");
        }
        if (fromAccountId.equals(toAccountId)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Cannot transfer to the same account");
        }

        // Lock both rows in a consistent (id-ascending) order to avoid deadlock.
        Long firstId = Math.min(fromAccountId, toAccountId);
        Long secondId = Math.max(fromAccountId, toAccountId);
        Account first = accountRepository.findByIdForUpdate(firstId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        Account second = accountRepository.findByIdForUpdate(secondId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        Account from = fromAccountId.equals(firstId) ? first : second;
        Account to = fromAccountId.equals(firstId) ? second : first;

        if (!from.getOwner().getUsername().equals(callerUsername)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not own the source account");
        }
        if (from.getBalance().compareTo(amount) < 0) {
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Insufficient funds");
        }

        from.setBalance(from.getBalance().subtract(amount));
        to.setBalance(to.getBalance().add(amount));
        accountRepository.save(from);
        accountRepository.save(to);

        transactionRepository.save(
                new BankTransaction(fromAccountId, toAccountId, amount, description, Instant.now()));
    }
}
```

- [ ] **Step 4: Add a DB CHECK constraint to `Account.java`**

Add the import and the class-level annotation:

```java
import org.hibernate.annotations.Check;
```

```java
@Entity
@Check(constraints = "balance >= 0")
public class Account {
```

(Leave the rest of the class unchanged.) Hibernate emits `CHECK (balance >= 0)` in the generated DDL — a last line of defence if application logic ever regressed.

- [ ] **Step 5: Update `TransferServiceTest.java`**

Add two tests asserting the new rules (keep the existing `movesMoneyBetweenAccounts` and `rejectsTransferFromAnAccountTheCallerDoesNotOwn`):

```java
    @Test
    void rejectsNegativeAmount() {
        assertThatThrownBy(() ->
                transferService.transfer(1001L, 2002L, new BigDecimal("-500.00"), "x", "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(400);
    }

    @Test
    void rejectsOverdraft() {
        assertThatThrownBy(() ->
                transferService.transfer(1001L, 2002L, new BigDecimal("999999.00"), "x", "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(422);
    }
```

- [ ] **Step 6: Run the backend unit tests**

```powershell
.\scripts\mvn.ps1 backend test
```

Expected: `BUILD SUCCESS`. Note: `movesMoneyBetweenAccounts` transfers 50 from 1001 (balance 5000) — still within funds, so it passes unchanged.

- [ ] **Step 7: Flip the black-box tests**

`NegativeAmountTest`:

```java
    @Test
    void negativeAmountIsRejected() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":-500.00,\"description\":\"negative\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(400);   // rejected
    }
```

`OverdraftTest`:

```java
    @Test
    void overdraftIsRejected() {
        String aliceToken = TokenClient.tokenFor("alice");
        String body = "{\"fromAccountId\":1001,\"toAccountId\":2002,"
                + "\"amount\":999999.00,\"description\":\"overdraft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(body)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(422);   // rejected
    }
```

- [ ] **Step 8: Rebuild and run the full black-box suite**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 22
docker compose restart backend
Start-Sleep -Seconds 18
.\scripts\mvn.ps1 security-tests test
```

Expected: `BUILD SUCCESS`. Negative → 400, overdraft → 422, and topics 02–04 attack tests still pass.

- [ ] **Step 9: Verify the race is closed (concurrency demo)**

Re-run Task 1 Step 7's parallel script.

Expected at `05-fixed`: exactly five 1000-transfers succeed, the sixth returns
`422`, and alice's balance settles at `0` — never negative. The pessimistic lock
made the balance check atomic.

- [ ] **Step 10: Confirm a normal transfer still works**

```powershell
docker compose restart backend
Start-Sleep -Seconds 18
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
$t = @{ fromAccountId=1001; toAccountId=2002; amount=50; description='rent' } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $t
(Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers @{Authorization="Bearer $token"}).balance
```

Expected: `204`, then balance `4950.00`. Legitimate transfers are unaffected.

- [ ] **Step 11: Commit and tag `05-fixed`**

```powershell
git add backend/src security-tests/src
git commit -m "fix: validate amount, enforce funds, lock rows, add balance constraint (A04)"
git tag 05-fixed
```

---

## Task 3: Documentation, compliance, and merge

**Files:**
- Create: `docs/topics/05-business-logic.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

- [ ] **Step 1: Write `docs/topics/05-business-logic.md`**

```markdown
# Topic 05 — Business-Logic Flaws

**Branch:** `05-business-logic`
**Vulnerability class:** A04:2021 Insecure Design
**Tags:** `05-vuln` (exploitable) → `05-fixed` (patched)

## The flaws

1. **Negative amount.** The transfer accepted a negative `amount`, reversing the
   money flow: alice sent `-500` from her own account to bob and her balance rose
   by 500 while his fell by 500.
2. **Overdraft.** No sufficient-funds check, so an account could be drawn far
   below zero — money created from nothing.
3. **Race condition.** The balance read-modify-write was not atomic and the rows
   were not locked, so concurrent transfers could collectively overspend.

## Why it matters in banking

These are logic errors a scanner cannot find — the code "works", it just permits
transactions that must never be allowed. They are where real fraud lives.

## The fixes

- `@Positive` on the amount plus a service check reject non-positive amounts (400).
- A sufficient-funds check rejects overdrafts (422).
- Both accounts are read with a pessimistic write lock (`SELECT ... FOR UPDATE`),
  so the balance check is atomic under concurrency.
- A database `CHECK (balance >= 0)` constraint is a last line of defence.

See `git diff 05-vuln 05-fixed`. `NegativeAmountTest` and `OverdraftTest` prove
the API rejections; `TransferServiceTest` pins the rules at the unit level; the
race fix is verified with a parallel-transfer demonstration.

## Note on the race test

A strict pass/fail race test is inherently timing-dependent. This topic proves
the deterministic flaws (negative, overdraft) automatically and demonstrates the
concurrency fix with a re-seeded parallel script, rather than shipping a flaky
timing assertion.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A04 → covered |
| ASVS L1 | V5.1.1 (input validation), V11.1.1 (business-logic limits) → pass |
| ISO 27001 | A.8.28 (secure coding) reinforced |
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

```markdown
| A04 | Insecure Design | `05-business-logic` | [PoC](../exploits/05-business-logic.md) | tag `05-fixed` |
```

- [ ] **Step 3: Add rows to `docs/compliance/asvs-checklist.md`**

In V5 (Validation) add, and add a new V11 section:

```markdown
| V5.1.1 | Input is validated positively (type, range, length) | pass | `TransferRequest` (`@Positive`), `TransferServiceTest` | Topic 05 |
```

```markdown
## V11 — Business logic

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V11.1.1 | The application enforces business-logic limits (e.g. no negative or excessive transfers) | pass | `TransferService` (positive amount, funds check, locking) | Topic 05 |
```

- [ ] **Step 4: Update `docs/compliance/iso27001-mapping.md`**

Change the A.8.28 evidence to mention business-logic controls:

```markdown
| A.8.28 | Secure coding | evidenced | topics 02, 03, 04, 05 | ownership checks, JWT validation, parameterized queries + output encoding, transfer validation + locking |
```

- [ ] **Step 5: Update the topic 05 row in `README.md`**

```markdown
| 05 | `05-business-logic` | negative amounts, overdraft, transfer race | A04 | ✅ done |
```

- [ ] **Step 6: Final verification from a clean slate**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
docker compose restart backend
Start-Sleep -Seconds 18
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

Expected: `Stack is healthy.` and `BUILD SUCCESS` — all attack tests green.

- [ ] **Step 7: Commit and merge to main**

```powershell
git add docs README.md
git commit -m "docs: document topic 05 and update compliance matrices"
git checkout main
git merge --no-ff 05-business-logic -m "merge: topic 05 business-logic flaws"
git push origin main --tags
git push origin 05-business-logic
```

---

## Self-Review

**Spec coverage (topic 05 row):** "negative amounts, transfer race condition → server-side validation, DB constraints, @Transactional + locking."
- negative amounts → Task 1 (proof) + Task 2 Step 1/3 (fix) ✓
- overdraft (implied by "money from nothing") → Task 1 + Task 2 ✓
- transfer race → Task 1 Step 7 demo + Task 2 Step 3 pessimistic locking + Step 9 verify ✓
- server-side validation → `@Positive` + service checks ✓
- DB constraints → `@Check(balance >= 0)` ✓
- `@Transactional` + locking → retained `@Transactional`, added pessimistic lock ✓

**Placeholder scan:** none. `TOPIC 05` comments are deliberate markers.

**Type consistency:** `TransferService.transfer(Long,Long,BigDecimal,String,String)` signature unchanged (behaviour changes only). `findByIdForUpdate(Long)` added to `AccountRepository` and consumed only in `TransferService`. Status codes are consistent across unit tests, black-box tests, and docs: negative → 400, overdraft → 422.

**Reliability note:** the two automated black-box tests assert status codes only (accepted vs rejected), so they are independent of prior balance state. The concurrency claim is demonstrated by a re-seeded parallel script rather than a timing-sensitive JUnit assertion, keeping the suite deterministic. If the host only has Windows PowerShell 5.1 (no `ForEach-Object -Parallel`), the single-request overdraft flaw already establishes the missing-funds-check, and the locking fix is still unit-tested via the funds check.

**Deadlock safety:** the fix locks both account rows in ascending-id order, so two concurrent opposite-direction transfers cannot deadlock.
