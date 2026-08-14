# Topic 08: Security Logging and Audit — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Demonstrate and fix OWASP A09 by shipping a bank that records nothing security-relevant while logging every bearer token to stdout, then replacing both failures with a structured, admin-only audit trail over money movement and access-control decisions.

**Architecture:** Branch `08-logging-and-audit` (already created off `main`, topics 01–07). Task 1 ships the audit *surface* — table, admin endpoint, realm-role mapping — plus a `RequestLoggingFilter` that leaks tokens, and proves with a black-box test that the trail is empty after real activity; tags `08-vuln`. Task 2 wires audit calls into `TransferService` and `AccountService` with deliberate transaction semantics, deletes the filter, flips the test; tags `08-fixed`. Task 3 documents, updates the three compliance matrices, and merges.

**Tech Stack:** unchanged — Spring Boot 3.4.1, Java 21 (Maven in a container via `scripts/mvn.ps1`), Spring Data JPA, Spring Security OAuth2 resource server, REST-assured 5.5.0. **No new dependencies**: SLF4J and Jackson are already on the classpath.

**Spec:** `docs/superpowers/specs/2026-08-13-topic-08-logging-and-audit-design.md`

## Global Constraints

- PowerShell host; host Java 8, so Maven runs in a JDK 21 container via `scripts/mvn.ps1`.
- All HTTP checks use `127.0.0.1`, never `localhost` — on this Windows host `localhost` resolves to `::1` first and Docker Desktop's IPv6 loopback proxy accepts then drops the connection.
- Ports, seed users (`alice`/`bob`/`admin`, all password `password`), account ids `1001` (alice) and `2002` (bob) — unchanged. `admin` owns no account.
- Conventional Commits. Co-author trailer: `Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>`.
- Tags `08-vuln` and `08-fixed` are mandatory and go on the runtime-exploit pair.
- Audit records carry account ids, amounts, and a fixed reason string only. **Never** tokens, passwords, request bodies, emails, or customer names.
- Transaction rule, verbatim from the spec: **failure events use `Propagation.REQUIRES_NEW`** (they must outlive the rollback that rejects them); **success events join the caller's transaction** (they must be atomic with the money movement they describe).
- Audit is fail-closed: an audit write that throws aborts the business operation.
- `spring.jpa.hibernate.ddl-auto: create-drop` — the schema, including `audit_event`, is rebuilt on every backend restart and the trail starts empty. Tests must act first and read the trail in the same run.
- The token leak is proven manually in the exploit doc, not asserted by a test (topic-07 precedent: RCE documented, `dns` lookup asserted).

---

## Task 1: Plant the flaw (tag `08-vuln`)

**Files:**
- Create: `backend/src/main/java/local/bank/domain/AuditAction.java`
- Create: `backend/src/main/java/local/bank/domain/AuditOutcome.java`
- Create: `backend/src/main/java/local/bank/domain/AuditEvent.java`
- Create: `backend/src/main/java/local/bank/repository/AuditEventRepository.java`
- Create: `backend/src/main/java/local/bank/service/AuditService.java`
- Create: `backend/src/main/java/local/bank/web/dto/AuditEventDto.java`
- Create: `backend/src/main/java/local/bank/web/AuditController.java`
- Create: `backend/src/main/java/local/bank/web/RequestLoggingFilter.java`
- Modify: `backend/src/main/java/local/bank/config/SecurityConfig.java`
- Create: `security-tests/src/test/java/local/bank/security/AuditTrailTest.java`
- Create: `docs/exploits/08-logging-and-audit.md`

**Interfaces:**
- Consumes: the running four-container stack; `TokenClient.tokenFor(String)` and `TokenClient.BANK_BASE_URL` (existing, in `security-tests`).
- Produces:
  - `GET /api/audit` → `200` with a JSON array of `AuditEventDto`, admin only; `403` for any other role.
  - `AuditEventDto(Instant occurredAt, String actor, String action, String outcome, Long fromAccountId, Long toAccountId, BigDecimal amount, String detail)` with `static AuditEventDto from(AuditEvent)`.
  - `AuditService.recordSuccess(String actor, AuditAction action, Long fromAccountId, Long toAccountId, BigDecimal amount, String detail)` — used by Task 2.
  - `AuditService.recordFailure(String actor, AuditAction action, AuditOutcome outcome, Long fromAccountId, Long toAccountId, BigDecimal amount, String detail)` — used by Task 2.
  - `AuditAction` = `TRANSFER | ACCOUNT_READ`; `AuditOutcome` = `SUCCESS | DENIED | REJECTED`.

- [ ] **Step 1: Confirm the branch and bring the stack up**

```powershell
git branch --show-current          # must print: 08-logging-and-audit
docker compose up -d --build
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.` If the smoke check fails because the backend is still booting, wait for `http://127.0.0.1:8081/actuator/health` to return 200 and re-run it. Never chain a fixed `Start-Sleep` — poll the health endpoint.

- [ ] **Step 2: Write the failing black-box test**

Create `security-tests/src/test/java/local/bank/security/AuditTrailTest.java`:

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.empty;

/**
 * Topic 08 — A09. At tag 08-vuln the bank records nothing security-relevant: alice
 * moves money and probes an account she does not own, and the trail an administrator
 * reads is empty. Task 2 wires the audit calls so the same two actions leave a
 * record.
 */
class AuditTrailTest {

    private static final String TRANSFER_BODY =
            "{\"fromAccountId\":1001,\"toAccountId\":2002,"
            + "\"amount\":1.00,\"description\":\"audit probe\"}";

    @Test
    void transferLeavesNoAuditTrail() {
        String aliceToken = TokenClient.tokenFor("alice");

        // Alice moves EUR 1 of her own money — legitimate, and auditable.
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(TRANSFER_BODY)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);

        // ...and probes an account she does not own — refused, and worth recording.
        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);

        String adminToken = TokenClient.tokenFor("admin");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + adminToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(200)
                .body("$", empty());   // FLAW: the bank cannot say who did either
    }

    @Test
    void auditTrailIsAdminOnly() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(403);   // a trail every customer can read is its own flaw
    }
}
```

- [ ] **Step 3: Run the test to confirm it fails (endpoint absent)**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=AuditTrailTest
```

Expected: FAIL — `/api/audit` does not exist, so `transferLeavesNoAuditTrail` gets 404 instead of 200 and `auditTrailIsAdminOnly` gets 404 instead of 403. This proves the tests exercise the real route.

- [ ] **Step 4: Create the two enums**

Create `backend/src/main/java/local/bank/domain/AuditAction.java`:

```java
package local.bank.domain;

/** TOPIC 08 (A09): the kinds of activity the bank records. */
public enum AuditAction {
    TRANSFER,
    ACCOUNT_READ
}
```

Create `backend/src/main/java/local/bank/domain/AuditOutcome.java`:

```java
package local.bank.domain;

/**
 * TOPIC 08 (A09): how an attempt ended. DENIED and REJECTED are kept apart because
 * an investigator reads them differently — DENIED means someone tried something they
 * had no right to, REJECTED means a business rule refused ordinary activity.
 */
public enum AuditOutcome {
    SUCCESS,
    DENIED,
    REJECTED
}
```

- [ ] **Step 5: Create the `AuditEvent` entity**

Create `backend/src/main/java/local/bank/domain/AuditEvent.java`:

```java
package local.bank.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.math.BigDecimal;
import java.time.Instant;

/**
 * TOPIC 08 (A09): one security-relevant event — who did what, and how it ended.
 * Carries account ids, amounts, and a fixed reason string, which are the point of a
 * financial audit trail. It never carries tokens, passwords, request bodies, or
 * customer PII.
 */
@Entity
@Table(name = "audit_event")
public class AuditEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant occurredAt;

    @Column(nullable = false)
    private String actor;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AuditAction action;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private AuditOutcome outcome;

    private Long fromAccountId;

    private Long toAccountId;

    private BigDecimal amount;

    private String detail;

    protected AuditEvent() {
    }

    public AuditEvent(Instant occurredAt, String actor, AuditAction action, AuditOutcome outcome,
                      Long fromAccountId, Long toAccountId, BigDecimal amount, String detail) {
        this.occurredAt = occurredAt;
        this.actor = actor;
        this.action = action;
        this.outcome = outcome;
        this.fromAccountId = fromAccountId;
        this.toAccountId = toAccountId;
        this.amount = amount;
        this.detail = detail;
    }

    public Long getId() {
        return id;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }

    public String getActor() {
        return actor;
    }

    public AuditAction getAction() {
        return action;
    }

    public AuditOutcome getOutcome() {
        return outcome;
    }

    public Long getFromAccountId() {
        return fromAccountId;
    }

    public Long getToAccountId() {
        return toAccountId;
    }

    public BigDecimal getAmount() {
        return amount;
    }

    public String getDetail() {
        return detail;
    }
}
```

- [ ] **Step 6: Create the repository**

Create `backend/src/main/java/local/bank/repository/AuditEventRepository.java`:

```java
package local.bank.repository;

import local.bank.domain.AuditEvent;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AuditEventRepository extends JpaRepository<AuditEvent, Long> {

    /** Newest first. Bounded so a busy trail cannot become an unbounded response. */
    List<AuditEvent> findTop50ByOrderByOccurredAtDesc();
}
```

- [ ] **Step 7: Create `AuditService`**

Create `backend/src/main/java/local/bank/service/AuditService.java`. The two propagation modes are the lesson — keep the comments:

```java
package local.bank.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import local.bank.domain.AuditAction;
import local.bank.domain.AuditEvent;
import local.bank.domain.AuditOutcome;
import local.bank.repository.AuditEventRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * TOPIC 08 (A09): the audit trail. Persists one row per security-relevant event and
 * emits the same event as a structured JSON line, so a log shipper can forward it
 * without parsing prose.
 *
 * Audit failure is fail-closed: if the write throws, the exception propagates and the
 * business operation fails. A bank that cannot record a payment should not make it.
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger(AuditService.class);

    private final AuditEventRepository repository;
    private final ObjectMapper objectMapper;

    public AuditService(AuditEventRepository repository, ObjectMapper objectMapper) {
        this.repository = repository;
        this.objectMapper = objectMapper;
    }

    /**
     * Success events JOIN the caller's transaction on purpose. If this committed
     * separately, a later rollback of the money movement would leave a SUCCESS row
     * for a transfer that never happened — and a trail that lies is worse than one
     * that is empty.
     */
    @Transactional
    public void recordSuccess(String actor, AuditAction action, Long fromAccountId,
                              Long toAccountId, BigDecimal amount, String detail) {
        persist(actor, action, AuditOutcome.SUCCESS, fromAccountId, toAccountId, amount, detail);
    }

    /**
     * Failure events run in their OWN transaction. The caller is about to throw, and
     * the business transaction is about to roll back; a denial recorded in that
     * transaction would vanish along with the attempt it describes — erasing exactly
     * the evidence an investigator needs.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void recordFailure(String actor, AuditAction action, AuditOutcome outcome,
                              Long fromAccountId, Long toAccountId, BigDecimal amount,
                              String detail) {
        persist(actor, action, outcome, fromAccountId, toAccountId, amount, detail);
    }

    private void persist(String actor, AuditAction action, AuditOutcome outcome,
                         Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String detail) {
        AuditEvent event = new AuditEvent(Instant.now(), actor, action, outcome,
                fromAccountId, toAccountId, amount, detail);
        repository.save(event);
        log.info("audit {}", asJson(event));
    }

    private String asJson(AuditEvent event) {
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("occurredAt", event.getOccurredAt().toString());
        line.put("actor", event.getActor());
        line.put("action", event.getAction().name());
        line.put("outcome", event.getOutcome().name());
        if (event.getFromAccountId() != null) {
            line.put("fromAccountId", event.getFromAccountId());
        }
        if (event.getToAccountId() != null) {
            line.put("toAccountId", event.getToAccountId());
        }
        if (event.getAmount() != null) {
            line.put("amount", event.getAmount());
        }
        if (event.getDetail() != null) {
            line.put("detail", event.getDetail());
        }
        try {
            return objectMapper.writeValueAsString(line);
        } catch (JsonProcessingException e) {
            return "{\"error\":\"audit serialization failed\"}";
        }
    }
}
```

- [ ] **Step 8: Create the response DTO**

Create `backend/src/main/java/local/bank/web/dto/AuditEventDto.java`:

```java
package local.bank.web.dto;

import local.bank.domain.AuditEvent;

import java.math.BigDecimal;
import java.time.Instant;

public record AuditEventDto(Instant occurredAt, String actor, String action, String outcome,
                            Long fromAccountId, Long toAccountId, BigDecimal amount,
                            String detail) {

    public static AuditEventDto from(AuditEvent event) {
        return new AuditEventDto(event.getOccurredAt(), event.getActor(),
                event.getAction().name(), event.getOutcome().name(),
                event.getFromAccountId(), event.getToAccountId(),
                event.getAmount(), event.getDetail());
    }
}
```

- [ ] **Step 9: Create the admin-only endpoint**

Create `backend/src/main/java/local/bank/web/AuditController.java`:

```java
package local.bank.web;

import local.bank.repository.AuditEventRepository;
import local.bank.web.dto.AuditEventDto;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * TOPIC 08 (A09): the back-office view of the audit trail. Restricted to the admin
 * realm role — a trail every customer can read is its own finding, since it discloses
 * who banks here and what they move.
 */
@RestController
@RequestMapping("/api/audit")
public class AuditController {

    private final AuditEventRepository repository;

    public AuditController(AuditEventRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    @PreAuthorize("hasRole('admin')")
    public List<AuditEventDto> recent() {
        return repository.findTop50ByOrderByOccurredAtDesc().stream()
                .map(AuditEventDto::from)
                .toList();
    }
}
```

- [ ] **Step 10: Map Keycloak realm roles into authorities**

Spring's default converter reads the `scope` claim, not `realm_access.roles`, so `hasRole('admin')` denies **everyone** until this is wired. Modify `backend/src/main/java/local/bank/config/SecurityConfig.java`.

Add these imports alongside the existing ones:

```java
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import java.util.Collection;
import java.util.Map;
```

Add `@EnableMethodSecurity` to the class, so `@PreAuthorize` is honoured:

```java
@Configuration
@EnableMethodSecurity
public class SecurityConfig {
```

Replace the `oauth2ResourceServer` line inside `filterChain`:

```java
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt
                .jwtAuthenticationConverter(jwtAuthenticationConverter())));
```

Add these two members at the end of the class:

```java
    // TOPIC 08 (A09): Keycloak puts realm roles in realm_access.roles; Spring's
    // default converter reads the scope claim instead. Without this mapping,
    // hasRole('admin') denies every caller — including the admin.
    @Bean
    JwtAuthenticationConverter jwtAuthenticationConverter() {
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(SecurityConfig::realmRoles);
        return converter;
    }

    private static Collection<GrantedAuthority> realmRoles(Jwt jwt) {
        Map<String, Object> realmAccess = jwt.getClaimAsMap("realm_access");
        if (realmAccess == null || !(realmAccess.get("roles") instanceof Collection<?> roles)) {
            return List.of();
        }
        return roles.stream()
                .map(role -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + role))
                .toList();
    }
```

`List` is already imported in this file.

- [ ] **Step 11: Create the leaky request logger (the planted flaw)**

Create `backend/src/main/java/local/bank/web/RequestLoggingFilter.java`:

```java
package local.bank.web;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * TOPIC 08 (A09): "request logging, for troubleshooting" — and the planted flaw. It
 * writes the Authorization header and the request body to stdout, so every bearer
 * token the bank issues ends up in the container logs, replayable by anyone who can
 * read them: an SRE, a log aggregator, a misconfigured bucket. Deleted at 08-fixed.
 */
@Component
public class RequestLoggingFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RequestLoggingFilter.class);

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        ContentCachingRequestWrapper wrapped = new ContentCachingRequestWrapper(request);
        filterChain.doFilter(wrapped, response);
        String body = new String(wrapped.getContentAsByteArray(), StandardCharsets.UTF_8);
        log.info("{} {} | Authorization: {} | body: {}",
                request.getMethod(), request.getRequestURI(),
                request.getHeader("Authorization"), body);
    }
}
```

- [ ] **Step 12: Rebuild the backend**

```powershell
docker compose up -d --build backend
```

Then poll until healthy — do not use a fixed sleep:

```powershell
$ok=$false; for($i=0;$i -lt 30;$i++){ try{ $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8081/actuator/health -TimeoutSec 5; if($r.StatusCode -eq 200){$ok=$true;break} }catch{}; Start-Sleep -Seconds 4 }; Write-Output "backend up: $ok"
```

- [ ] **Step 13: Verify the role mapping by hand — BOTH directions**

This is the step the design flagged as the topic's main risk: if the converter is wrong, admin and alice are both refused, which looks identical to a working control. Confirm the admin token actually carries the role, then confirm both outcomes.

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='admin'; password='password' }
$adminToken = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token

# Decode the JWT payload and confirm the realm role is present.
$payload = $adminToken.Split('.')[1].Replace('-','+').Replace('_','/')
switch ($payload.Length % 4) { 2 { $payload += '==' } 3 { $payload += '=' } }
([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json).realm_access.roles
```

Expected: the list contains `admin`. If it does not, the Keycloak client is not emitting realm roles and no converter can help — fix the realm before continuing.

```powershell
# admin must be allowed
Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/audit -Headers @{ Authorization = "Bearer $adminToken" }

# alice must be refused
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$aliceToken = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
try {
  Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/audit -Headers @{ Authorization = "Bearer $aliceToken" }
  Write-Output "UNEXPECTED: alice was allowed"
} catch {
  Write-Output "alice status: $($_.Exception.Response.StatusCode.value__)"
}
```

Expected: admin returns an empty array (nothing records events yet); alice returns `alice status: 403`. Both must hold. Admin returning 403 means the converter is not wired — recheck Step 10 before moving on.

- [ ] **Step 14: Run the test — it must PASS**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=AuditTrailTest
```

Expected: `Tests run: 2, Failures: 0`. The empty-trail assertion now passes for the right reason: alice really did move money and really was refused bob's account, and the bank recorded neither.

- [ ] **Step 15: Verify the token leak by hand, and prove impact**

```powershell
docker logs bank-backend | Select-String "Authorization: Bearer" | Select-Object -Last 1
```

Expected: a log line containing a full JWT and the transfer body. Now replay a token lifted from the logs — this is the part that makes the flaw concrete:

```powershell
$leaked = (docker logs bank-backend | Select-String "Authorization: Bearer" | Select-Object -Last 1).ToString()
$stolen = [regex]::Match($leaked, 'Bearer ([A-Za-z0-9\-\._]+)').Groups[1].Value
Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/accounts -Headers @{ Authorization = "Bearer $stolen" }
```

Expected: alice's accounts and balances, retrieved with a credential read out of a log file.

- [ ] **Step 16: Write the exploit PoC**

Create `docs/exploits/08-logging-and-audit.md`:

```markdown
# Exploit — security logging and audit failures

**Topic:** 08 — Security Logging and Monitoring Failures (OWASP A09:2021)
**Tags:** exploitable at `08-vuln`, fixed at `08-fixed`

Two failures, opposite in shape: the bank records nothing it should, and logs the
one thing it must not.

## A. The bank cannot say who moved the money (automated proof)

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$aliceToken = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token

# Alice moves money, then probes an account she does not own (refused).
Invoke-RestMethod -Method Post http://127.0.0.1:8081/api/transfers `
  -Headers @{ Authorization = "Bearer $aliceToken" } -ContentType 'application/json' `
  -Body '{"fromAccountId":1001,"toAccountId":2002,"amount":1.00,"description":"audit probe"}'

$body = @{ client_id='bank-frontend'; grant_type='password'; username='admin'; password='password' }
$adminToken = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/audit -Headers @{ Authorization = "Bearer $adminToken" }
```

Expected at `08-vuln`: an empty array. Money moved and an unauthorized read was
refused, and the back office can see neither.
Expected at `08-fixed`: a `TRANSFER`/`SUCCESS` event and an `ACCOUNT_READ`/`DENIED`
event, both attributed to `alice`.

## B. Every bearer token is in the logs (manual proof)

```powershell
docker logs bank-backend | Select-String "Authorization: Bearer" | Select-Object -Last 1
```

Expected at `08-vuln`: the full JWT and the request body. The token is a live
credential, so read access to logs is read access to the bank:

```powershell
$leaked = (docker logs bank-backend | Select-String "Authorization: Bearer" | Select-Object -Last 1).ToString()
$stolen = [regex]::Match($leaked, 'Bearer ([A-Za-z0-9\-\._]+)').Groups[1].Value
Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/accounts -Headers @{ Authorization = "Bearer $stolen" }
```

Expected at `08-vuln`: alice's accounts, retrieved with a credential read out of a
log file — no password, no phishing, no interception.
Expected at `08-fixed`: `Select-String` returns nothing. The filter is gone, and the
audit lines that replaced it carry an actor name, never a token.

## C. Who can read the trail

```powershell
Invoke-RestMethod -Method Get http://127.0.0.1:8081/api/audit -Headers @{ Authorization = "Bearer $aliceToken" }
```

Expected at both tags: `403`. The audit trail discloses who banks here and what they
move, so it is back-office only from the start.

## The fix

Delete the request-logging filter, and record what actually matters: money movement
and access-control decisions, with an actor, an outcome, and no secrets. See
`git diff 08-vuln 08-fixed`.
```

- [ ] **Step 17: Commit and tag `08-vuln`**

```powershell
git add backend/src/main/java/local/bank/domain/AuditAction.java backend/src/main/java/local/bank/domain/AuditOutcome.java backend/src/main/java/local/bank/domain/AuditEvent.java backend/src/main/java/local/bank/repository/AuditEventRepository.java backend/src/main/java/local/bank/service/AuditService.java backend/src/main/java/local/bank/web/dto/AuditEventDto.java backend/src/main/java/local/bank/web/AuditController.java backend/src/main/java/local/bank/web/RequestLoggingFilter.java backend/src/main/java/local/bank/config/SecurityConfig.java security-tests/src/test/java/local/bank/security/AuditTrailTest.java docs/exploits/08-logging-and-audit.md
git commit -m @'
test: prove the bank keeps no audit trail and logs bearer tokens (A09)

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git tag 08-vuln
```

---

## Task 2: Fix both failures (tag `08-fixed`)

**Files:**
- Modify: `security-tests/src/test/java/local/bank/security/AuditTrailTest.java` (flip the assertion)
- Modify: `backend/src/main/java/local/bank/service/TransferService.java`
- Modify: `backend/src/main/java/local/bank/service/AccountService.java`
- Delete: `backend/src/main/java/local/bank/web/RequestLoggingFilter.java`

**Interfaces:**
- Consumes: `AuditService.recordSuccess(...)` / `recordFailure(...)`, `AuditAction`, `AuditOutcome` from Task 1.
- Produces: `AuditTrailTest.transferAndDenialAreAudited()` asserting both events are present and no token appears in the trail.

- [ ] **Step 1: Flip the test to the fixed assertion (red first)**

Replace the whole of `security-tests/src/test/java/local/bank/security/AuditTrailTest.java` with:

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.not;

/**
 * Topic 08 — A09. At tag 08-fixed the same two actions leave a trail an
 * administrator can read: a successful transfer and a denied account read, both
 * attributed to alice. The trail records what happened, never the credential that
 * authorised it.
 */
class AuditTrailTest {

    private static final String TRANSFER_BODY =
            "{\"fromAccountId\":1001,\"toAccountId\":2002,"
            + "\"amount\":1.00,\"description\":\"audit probe\"}";

    @Test
    void transferAndDenialAreAudited() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(TRANSFER_BODY)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);

        String adminToken = TokenClient.tokenFor("admin");

        // Matched by content, not by position: other tests in the suite also leave
        // events, so the trail is shared and its ordering is not this test's to own.
        String trail = RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + adminToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(200)
                .body("findAll { it.actor == 'alice' && it.action == 'TRANSFER' "
                        + "&& it.outcome == 'SUCCESS' }", not(empty()))
                .body("findAll { it.actor == 'alice' && it.action == 'ACCOUNT_READ' "
                        + "&& it.outcome == 'DENIED' }", not(empty()))
                .extract()
                .asString();

        assertThat(trail, not(containsString("Bearer")));
        assertThat(trail, not(containsString("eyJ")));   // no JWT, in any field
    }

    @Test
    void auditTrailIsAdminOnly() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/audit")
                .then()
                .statusCode(403);
    }
}
```

- [ ] **Step 2: Run the flipped test against the unfixed backend — it must FAIL**

```powershell
.\scripts\mvn.ps1 security-tests test -Dtest=AuditTrailTest
```

Expected: `transferAndDenialAreAudited` FAILS — the trail is still empty, so both `findAll` matchers return empty lists. `auditTrailIsAdminOnly` still passes. This confirms the test detects the fix rather than the endpoint.

- [ ] **Step 3: Record transfer outcomes in `TransferService`**

Modify `backend/src/main/java/local/bank/service/TransferService.java`.

Add imports:

```java
import local.bank.domain.AuditAction;
import local.bank.domain.AuditOutcome;
```

Add the dependency — replace the field block and constructor with:

```java
    private final AccountRepository accountRepository;
    private final BankTransactionRepository transactionRepository;
    private final AuditService auditService;

    public TransferService(AccountRepository accountRepository,
                           BankTransactionRepository transactionRepository,
                           AuditService auditService) {
        this.accountRepository = accountRepository;
        this.transactionRepository = transactionRepository;
        this.auditService = auditService;
    }
```

Then add an audit call at each decision point. Replace the body of `transfer(...)` after the Javadoc with:

```java
    @Transactional
    public void transfer(Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String description, String callerUsername) {
        if (amount == null || amount.compareTo(BigDecimal.ZERO) <= 0) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "amount must be positive");
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Amount must be positive");
        }
        if (fromAccountId.equals(toAccountId)) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "source and target are the same account");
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
            // TOPIC 08 FIX (A09): recorded in its own transaction, because the throw
            // below rolls this one back — and an attempt that erases itself is the
            // evidence an investigator most needed.
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.DENIED,
                    fromAccountId, toAccountId, amount, "not the owner of the source account");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not own the source account");
        }
        if (from.getBalance().compareTo(amount) < 0) {
            auditService.recordFailure(callerUsername, AuditAction.TRANSFER, AuditOutcome.REJECTED,
                    fromAccountId, toAccountId, amount, "insufficient funds");
            throw new ResponseStatusException(HttpStatus.UNPROCESSABLE_ENTITY, "Insufficient funds");
        }

        from.setBalance(from.getBalance().subtract(amount));
        to.setBalance(to.getBalance().add(amount));
        accountRepository.save(from);
        accountRepository.save(to);

        transactionRepository.save(
                new BankTransaction(fromAccountId, toAccountId, amount, description, Instant.now()));

        // TOPIC 08 FIX (A09): joins this transaction, so the record and the money
        // movement commit together or not at all.
        auditService.recordSuccess(callerUsername, AuditAction.TRANSFER,
                fromAccountId, toAccountId, amount, null);
    }
```

Note the `description` is deliberately **not** audited: it is attacker-controlled free text (topic 04's stored-XSS vector) and has no place in an audit record.

- [ ] **Step 4: Record denied account reads in `AccountService`**

Modify `backend/src/main/java/local/bank/service/AccountService.java`.

Add imports:

```java
import local.bank.domain.AuditAction;
import local.bank.domain.AuditOutcome;
```

Replace the field block and constructor with:

```java
    private final AccountRepository accountRepository;
    private final AuditService auditService;

    public AccountService(AccountRepository accountRepository, AuditService auditService) {
        this.accountRepository = accountRepository;
        this.auditService = auditService;
    }
```

Replace the ownership check inside `findById` with:

```java
        if (!account.getOwner().getUsername().equals(callerUsername)) {
            // TOPIC 08 FIX (A09): reconnaissance is worth recording. Without this,
            // an attacker walking the account ids leaves no trace at all.
            auditService.recordFailure(callerUsername, AuditAction.ACCOUNT_READ, AuditOutcome.DENIED,
                    accountId, null, null, "not the owner of the account");
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not your account");
        }
```

Successful reads are not audited: every customer reading their own balance would drown the trail in noise without telling an investigator anything.

- [ ] **Step 5: Delete the leaky filter**

```powershell
git rm backend/src/main/java/local/bank/web/RequestLoggingFilter.java
```

- [ ] **Step 6: Rebuild the backend and run the test — it must PASS**

```powershell
docker compose up -d --build backend
$ok=$false; for($i=0;$i -lt 30;$i++){ try{ $r=Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8081/actuator/health -TimeoutSec 5; if($r.StatusCode -eq 200){$ok=$true;break} }catch{}; Start-Sleep -Seconds 4 }; Write-Output "backend up: $ok"
.\scripts\mvn.ps1 security-tests test -Dtest=AuditTrailTest
```

Expected: `Tests run: 2, Failures: 0`.

- [ ] **Step 7: Confirm the logs are clean and the audit lines are structured**

```powershell
docker logs bank-backend | Select-String "Authorization: Bearer"
docker logs bank-backend | Select-String "audit {" | Select-Object -Last 3
```

Expected: the first command returns nothing. The second shows JSON lines carrying `actor`, `action`, `outcome`, account ids and amount — and no token.

- [ ] **Step 8: Run the full black-box suite (no regressions)**

```powershell
.\scripts\mvn.ps1 security-tests test
```

Expected: `BUILD SUCCESS`, `Tests run: 12` — the 10 from topic 07 plus the two in `AuditTrailTest`.

- [ ] **Step 9: Commit and tag `08-fixed`**

```powershell
git add backend/src/main/java/local/bank/service/TransferService.java backend/src/main/java/local/bank/service/AccountService.java security-tests/src/test/java/local/bank/security/AuditTrailTest.java backend/src/main/java/local/bank/web/RequestLoggingFilter.java
git commit -m @'
fix: audit money movement and access denials, stop logging tokens (A09)

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git tag 08-fixed
```

---

## Task 3: Documentation, compliance, and merge

**Files:**
- Create: `docs/topics/08-logging-and-audit.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

- [ ] **Step 1: Write the topic lesson**

Create `docs/topics/08-logging-and-audit.md`:

```markdown
# Topic 08 — Security Logging and Audit

**Branch:** `08-logging-and-audit`
**Vulnerability class:** A09:2021 Security Logging and Monitoring Failures
**Tags:** `08-vuln` (exploitable) → `08-fixed` (patched)

## The flaw

Two failures, opposite in shape.

The bank recorded **nothing** security-relevant. Alice could move money and walk the
account ids probing balances she had no right to, and an administrator reading the
back-office trail saw an empty list. Every other topic in this lab assumes someone
would eventually notice an attack; this is the topic where nobody can.

And what the application *did* log was the one thing it must never log. A
request-logging filter wrote the `Authorization` header and request body to stdout,
so every bearer token the bank issued sat in the container logs. A token is a live
credential: read access to logs was read access to customer accounts.

## Why it matters in banking

An audit trail is not paperwork — it is the only way to answer "who moved this
money?" after the fact. A bank that cannot answer that question cannot investigate
fraud, cannot satisfy a regulator, and cannot tell a customer what happened to their
balance. Meanwhile logs are widely readable inside an organisation: SRE dashboards,
aggregators, backups. Credentials in logs quietly hand out access to everyone who can
read them.

## Proof

`AuditTrailTest` has alice move EUR 1 and probe bob's account, then reads the trail
as admin. At `08-vuln` it is empty; at `08-fixed` it holds a `TRANSFER`/`SUCCESS` and
an `ACCOUNT_READ`/`DENIED`, both attributed to alice, with no token in any field. The
token leak is shown in the [PoC](../exploits/08-logging-and-audit.md) by lifting a
JWT out of `docker logs` and replaying it to read alice's accounts.

## The fix

`AuditService` records one row and emits one structured JSON line per event, called
from the decision points in `TransferService` and `AccountService`. The leaky filter
is deleted.

### The transaction detail that makes or breaks it

The two kinds of event need opposite transaction semantics:

- **Failures** (`DENIED`, `REJECTED`) are written with `Propagation.REQUIRES_NEW`.
  The service is about to throw and the business transaction is about to roll back —
  a denial recorded inside it would vanish along with the attempt it describes.
- **Successes** join the business transaction. Written separately they would survive
  a later rollback, leaving a `SUCCESS` row for money that never moved. A trail that
  lies is worse than one that is empty.

Auditing is fail-closed: if the audit write fails, the transfer fails. That makes the
audit store a dependency of the payment path — a deliberate trade of availability for
accountability, and the reason a real bank runs that store highly available rather
than swallowing the error.

### What is recorded, and what is not

Actor, action, outcome, account ids, amount, and a fixed reason string. Never tokens,
passwords, request bodies, emails, or names. The transfer `description` is excluded
on purpose: it is attacker-controlled free text (topic 04's stored-XSS vector) and
has no business in an audit record. Successful account reads are excluded too — every
customer checking their balance would bury the signal.

The trail is admin-only from the start (`@PreAuthorize("hasRole('admin')")`), since it
discloses who banks here and what they move. This required mapping Keycloak's
`realm_access.roles` claim into Spring authorities: the default converter reads
`scope`, so `hasRole('admin')` refuses everyone until the mapping exists — a failure
mode that looks exactly like a working access control.

## What a real bank adds next

Out of scope here, and worth naming: shipping logs to a SIEM, alerting on thresholds
(the "monitoring" half of A09), retention policy, and tamper-evidence — append-only
storage or hash-chained records, so an attacker with database access cannot edit the
trail that incriminates them.

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A09 → covered |
| ASVS L1 | V7.1.1 (does not log credentials) → pass |
| ISO 27001 | A.8.15 (Logging) → evidenced |

ASVS **Level 1 barely covers logging**: the substantive requirements — V7.2.1 (log
authentication decisions) and V7.2.2 (log access-control decisions) — are Level 2,
which this lab scopes out. The work here exceeds what L1 can evidence, which is worth
naming: passing the level is not the same as being well instrumented.
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

Change the A09 row to:

```markdown
| A09 | Security Logging and Monitoring Failures | `08-logging-and-audit` | [PoC](../exploits/08-logging-and-audit.md) | tag `08-fixed` |
```

- [ ] **Step 3: Update `docs/compliance/asvs-checklist.md`**

Change the V7.1.1 row to:

```markdown
| V7.1.1 | The application does not log credentials or payment details | pass | `RequestLoggingFilter` deleted at `08-fixed`, `AuditService` (actor and outcome, no secrets) | Topic 08; `08-vuln` shipped the leak that this removes |
```

- [ ] **Step 4: Update `docs/compliance/iso27001-mapping.md`**

Change the A.8.15 row to:

```markdown
| A.8.15 | Logging | evidenced | topic 08 | Structured audit trail over money movement and access-control decisions, admin-only, no credentials in logs |
```

- [ ] **Step 5: Update the topic 08 row in `README.md`**

```markdown
| 08 | `08-logging-and-audit` | no audit trail, bearer tokens in logs | A09 | ✅ done |
```

- [ ] **Step 6: Final verification from a clean slate**

```powershell
docker compose down -v
docker compose up -d --build
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

(If the smoke check runs before the backend is listening, poll `http://127.0.0.1:8081/actuator/health` until it returns 200, then re-run it.)

Expected: `Stack is healthy.` and `BUILD SUCCESS` with `Tests run: 12`.

- [ ] **Step 7: Commit, merge to main, and push**

```powershell
git add docs README.md
git commit -m @'
docs: document topic 08 and update compliance matrices

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git checkout main
git merge --no-ff 08-logging-and-audit -m @'
merge: topic 08 security logging and audit

Co-Authored-By: Claude Opus 5 (1M context) <noreply@anthropic.com>
'@
git push origin main --tags
git push origin 08-logging-and-audit
```

Expected: `main` advances on the remote, tags `08-vuln`/`08-fixed` are pushed, the topic branch is published, and the CI added in topic 07 stays green (no dependency changes in this topic).

---

## Self-Review

**Spec coverage:**
- Two failures: empty trail + credentials in logs → Task 1 Steps 11, 2 ✓
- Audit surface present at `08-vuln`, unfed → Task 1 Steps 4–10, test asserts `[]` ✓
- Components (entity, enums, repository, service, DTO, controller) → Task 1 Steps 4–9 ✓
- Realm-role mapping + `@EnableMethodSecurity` → Task 1 Step 10, verified both directions in Step 13 ✓
- `REQUIRES_NEW` for failures, join for successes → `AuditService` (Task 1 Step 7), applied in Task 2 Steps 3–4 ✓
- Fail-closed audit → `AuditService` Javadoc, topic doc ✓
- Event vocabulary DENIED vs REJECTED → `AuditOutcome` Javadoc, Task 2 Step 3 call sites ✓
- No secrets/PII in records → `description` excluded (Task 2 Step 3 note), asserted by `not(containsString("eyJ"))` ✓
- Tests: flipped trail test + non-flipping admin-only test → Task 1 Step 2, Task 2 Step 1 ✓
- Token leak documented, not asserted → Task 1 Steps 15–16 ✓
- Compliance A09 / V7.1.1 / A.8.15 + the L1 caveat → Task 3 Steps 1–4 ✓
- Non-goals (SIEM, alerting, retention, tamper-evidence, no frontend change) → topic doc "What a real bank adds next" ✓

**Placeholder scan:** none. `TOPIC 08` comments are deliberate markers, matching topics 02–07.

**Type consistency:** `AuditService.recordSuccess(String, AuditAction, Long, Long, BigDecimal, String)` and `recordFailure(String, AuditAction, AuditOutcome, Long, Long, BigDecimal, String)` are defined in Task 1 Step 7 and called with matching arity and order in Task 2 Steps 3–4. `AuditEventDto` field names (`actor`, `action`, `outcome`, `fromAccountId`, `toAccountId`, `amount`, `detail`) match the GPath expressions in the flipped test and the enum names serialised as strings. Test class `AuditTrailTest` and `auditTrailIsAdminOnly()` keep their names across both tags; `transferLeavesNoAuditTrail()` → `transferAndDenialAreAudited()` is the deliberate flip.

**Empirical-verification notes:** account ids `1001`/`2002` and the `admin` realm role were read from `backend/src/main/resources/data.sql` and `keycloak/realm.json`, and no existing test asserts an exact balance, so the EUR 1 transfer in `AuditTrailTest` cannot break topics 02–07. The fixed test matches events by content rather than array position because the suite shares one trail and surefire's class ordering is not guaranteed. `findTop50` is comfortably above the roughly ten events the whole suite produces.
