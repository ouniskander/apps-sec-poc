# Topics 01 & 02: Base App + Broken Access Control — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a runnable Angular + Spring Boot + Keycloak + PostgreSQL mini-bank (topic 01), then demonstrate, test, and fix an IDOR broken-access-control flaw (topic 02).

**Architecture:** Five Docker services orchestrated by one compose file. Spring Boot is an OAuth2 resource server that validates Keycloak-issued JWTs; Angular is served by nginx and redirects to Keycloak for login. Topic 01 ships the app deliberately insecure; topic 02 plants an IDOR flaw as a tagged commit, proves it with an automated attack test, then patches it and flips the test.

**Tech Stack:** Angular 18 + keycloak-angular, Spring Boot 3.3 (Java 17), Keycloak 26, PostgreSQL 16, Docker Compose v2, REST-assured for security tests. All builds run inside Docker (host has only Java 8; never rely on host JDK).

## Global Constraints

- Everything must run from a clean clone with `docker compose up` — no host-side JDK/Node steps required to run the stack.
- Backend targets Java 17, Spring Boot 3.3.x, built with a multi-stage Dockerfile (`eclipse-temurin:17`).
- Frontend targets Angular 18 on Node 20, served in production by `nginx`.
- Keycloak realm is version-controlled as `keycloak/realm.json` and imported on startup — never configured by hand in the admin UI.
- Seed users: `alice` (customer, owns account `1001`), `bob` (customer, owns account `2002`), `admin` (admin role). Passwords all `password` for the lab only.
- Ports: Angular `4200`, Keycloak `8080`, Spring Boot `8081`, PostgreSQL `5432`.
- Topic 01 is intentionally insecure. Do NOT add ownership checks, tight CORS, or secret externalization in topic 01 — those are later topics. The `GET /api/accounts/{id}` endpoint MUST be exploitable at the end of topic 01.
- Branching: cumulative chain. Topic 02 branches from the merged topic 01 state. Each topic carries git tags `NN-vuln` and `NN-fixed`.
- Commit message trailer for every commit: `Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>`.

---

## File Structure

```
apps-sec-poc/
├── README.md                         topic index + status table
├── .gitignore
├── docker-compose.yml                keycloak, postgres, backend, frontend
├── keycloak/
│   └── realm.json                    realm "bank": clients, roles, seed users
├── db/
│   └── init.sql                      schema + seed accounts/transactions
├── backend/
│   ├── Dockerfile                    multi-stage temurin:17 build
│   ├── pom.xml
│   └── src/main/java/com/bank/poc/
│   │   ├── PocApplication.java
│   │   ├── config/SecurityConfig.java        resource-server + JWT role mapper
│   │   ├── domain/{Customer,Account,Transaction}.java
│   │   ├── repo/{CustomerRepo,AccountRepo,TransactionRepo}.java
│   │   ├── web/{MeController,AccountController,TransferController}.java
│   │   ├── web/dto/{AccountDto,TransactionDto,TransferRequest}.java
│   │   └── service/{AccountService,TransferService}.java
│   └── src/main/resources/application.yml
├── frontend/
│   ├── Dockerfile                    node build → nginx serve
│   ├── nginx.conf
│   └── src/app/                      Angular app (see Task 8-10)
├── security-tests/
│   ├── pom.xml
│   └── src/test/java/com/bank/sec/
│       ├── KeycloakTokenClient.java  helper: fetch a real token
│       └── AccessControlTest.java    topic 02 attack test
├── scripts/
│   └── smoke-test.sh                 verify stack is up
└── docs/
    ├── topics/02-broken-access-control.md
    ├── exploits/02-broken-access-control.md
    └── compliance/
        ├── owasp-top10.md
        ├── asvs-checklist.md
        └── iso27001-mapping.md
```

---

# TOPIC 01 — Base App (branch `01-base-app`)

### Task 1: Repo scaffolding, branch, gitignore, root README

**Files:**
- Create: `.gitignore`
- Create: `README.md`

**Interfaces:**
- Produces: the `01-base-app` branch; a root README index that later tasks append to.

- [ ] **Step 1: Create the topic branch**

```bash
git checkout -b 01-base-app
```

- [ ] **Step 2: Write `.gitignore`**

```gitignore
# Java / Maven
target/
*.class
# Node / Angular
node_modules/
frontend/dist/
.angular/
# IDE
.idea/
.vscode/
*.iml
# OS
.DS_Store
Thumbs.db
# Env
.env
```

- [ ] **Step 3: Write `README.md`**

```markdown
# apps-sec-poc — Banking App Security Lab

A hands-on AppSec lab on an Angular / Spring Boot / Keycloak / Docker banking
stack. Each topic branch plants a vulnerability, proves it with an attack test,
then fixes it. See the design at
`docs/superpowers/specs/2026-07-22-banking-app-security-lab-design.md`.

> ⚠️ This app is deliberately insecure for teaching. Do NOT use any part as a
> reference implementation.

## Run

```bash
docker compose up --build
```

- App:      http://localhost:4200
- Keycloak: http://localhost:8080 (admin / admin)
- API:      http://localhost:8081

Log in as `alice` / `password`.

## Topics

| # | Branch | Vulnerability | OWASP | Status |
|---|--------|---------------|-------|--------|
| 01 | `01-base-app` | *(scaffolding — deliberately insecure)* | — | in progress |
| 02 | `02-broken-access-control` | IDOR on `/api/accounts/{id}` | A01 | planned |

## Seed users

| User | Password | Role | Owns account |
|------|----------|------|--------------|
| alice | password | customer | 1001 |
| bob   | password | customer | 2002 |
| admin | password | admin    | —    |
```

- [ ] **Step 4: Commit**

```bash
git add .gitignore README.md
git commit -m "chore: scaffold repo and topic index for base app

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 2: Keycloak realm-as-code + Keycloak-only compose service

Verify Keycloak comes up alone before adding any other service — this isolates the fiddliest component.

**Files:**
- Create: `keycloak/realm.json`
- Create: `docker-compose.yml` (keycloak service only for now)

**Interfaces:**
- Produces: realm `bank`, public client `bank-frontend` (Angular), audience-mapped so tokens carry `aud: bank-api`; roles `customer`, `admin`; users alice/bob/admin. The token endpoint is
  `http://localhost:8080/realms/bank/protocol/openid-connect/token`.

- [ ] **Step 1: Write `keycloak/realm.json`**

```json
{
  "realm": "bank",
  "enabled": true,
  "sslRequired": "none",
  "roles": {
    "realm": [
      { "name": "customer" },
      { "name": "admin" }
    ]
  },
  "clients": [
    {
      "clientId": "bank-frontend",
      "enabled": true,
      "publicClient": true,
      "standardFlowEnabled": true,
      "directAccessGrantsEnabled": true,
      "redirectUris": ["http://localhost:4200/*"],
      "webOrigins": ["http://localhost:4200"],
      "protocolMappers": [
        {
          "name": "aud-bank-api",
          "protocol": "openid-connect",
          "protocolMapper": "oidc-audience-mapper",
          "config": {
            "included.custom.audience": "bank-api",
            "id.token.claim": "false",
            "access.token.claim": "true"
          }
        }
      ]
    }
  ],
  "users": [
    {
      "username": "alice",
      "enabled": true,
      "email": "alice@bank.test",
      "firstName": "Alice",
      "lastName": "Customer",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["customer"]
    },
    {
      "username": "bob",
      "enabled": true,
      "email": "bob@bank.test",
      "firstName": "Bob",
      "lastName": "Customer",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["customer"]
    },
    {
      "username": "admin",
      "enabled": true,
      "email": "admin@bank.test",
      "firstName": "Admin",
      "lastName": "User",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["admin", "customer"]
    }
  ]
}
```

- [ ] **Step 2: Write `docker-compose.yml` with only Keycloak**

```yaml
services:
  keycloak:
    image: quay.io/keycloak/keycloak:26.0
    command: ["start-dev", "--import-realm"]
    environment:
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin
      KC_HTTP_ENABLED: "true"
      KC_HOSTNAME_STRICT: "false"
    ports:
      - "8080:8080"
    volumes:
      - ./keycloak/realm.json:/opt/keycloak/data/import/realm.json:ro
```

- [ ] **Step 3: Start Keycloak and verify realm import**

Run: `docker compose up -d keycloak`
Then wait for startup and check the realm:
Run: `curl -s http://localhost:8080/realms/bank/.well-known/openid-configuration | grep -o '"issuer":"[^"]*"'`
Expected: `"issuer":"http://localhost:8080/realms/bank"`

- [ ] **Step 4: Verify alice can get a token (this proves users imported)**

Run:
```bash
curl -s -X POST http://localhost:8080/realms/bank/protocol/openid-connect/token \
  -d "client_id=bank-frontend" -d "grant_type=password" \
  -d "username=alice" -d "password=password" | grep -o '"access_token"'
```
Expected: `"access_token"` present in the response.

- [ ] **Step 5: Tear down and commit**

Run: `docker compose down`
```bash
git add keycloak/realm.json docker-compose.yml
git commit -m "feat: keycloak realm-as-code with seed users

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 3: PostgreSQL service + seed schema

**Files:**
- Create: `db/init.sql`
- Modify: `docker-compose.yml` (add `postgres` service)

**Interfaces:**
- Produces: database `bank` on `postgres:5432`, tables `customer`, `account`, `transaction`, seeded so alice owns account `1001` (balance 5000.00) and bob owns `2002` (balance 300.00). `customer.username` matches the Keycloak username (the join key for ownership).

- [ ] **Step 1: Write `db/init.sql`**

```sql
CREATE TABLE customer (
  id       BIGINT PRIMARY KEY,
  username VARCHAR(64) UNIQUE NOT NULL
);

CREATE TABLE account (
  id          BIGINT PRIMARY KEY,
  customer_id BIGINT NOT NULL REFERENCES customer(id),
  balance     NUMERIC(15,2) NOT NULL DEFAULT 0
);

CREATE TABLE transaction (
  id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  account_id  BIGINT NOT NULL REFERENCES account(id),
  description VARCHAR(255) NOT NULL,
  amount      NUMERIC(15,2) NOT NULL,
  created_at  TIMESTAMP NOT NULL DEFAULT now()
);

INSERT INTO customer (id, username) VALUES (1, 'alice'), (2, 'bob');
INSERT INTO account (id, customer_id, balance) VALUES (1001, 1, 5000.00), (2002, 2, 300.00);
INSERT INTO transaction (account_id, description, amount) VALUES
  (1001, 'Opening balance', 5000.00),
  (2002, 'Opening balance', 300.00);
```

- [ ] **Step 2: Add `postgres` service to `docker-compose.yml`**

```yaml
  postgres:
    image: postgres:16
    environment:
      POSTGRES_DB: bank
      POSTGRES_USER: bank
      POSTGRES_PASSWORD: bankpass
    ports:
      - "5432:5432"
    volumes:
      - ./db/init.sql:/docker-entrypoint-initdb.d/init.sql:ro
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U bank -d bank"]
      interval: 5s
      timeout: 3s
      retries: 10
```

- [ ] **Step 3: Start Postgres and verify seed**

Run: `docker compose up -d postgres`
Run: `docker compose exec postgres psql -U bank -d bank -c "SELECT a.id, c.username, a.balance FROM account a JOIN customer c ON c.id=a.customer_id ORDER BY a.id;"`
Expected: two rows — `1001 | alice | 5000.00` and `2002 | bob | 300.00`.

- [ ] **Step 4: Tear down and commit**

Run: `docker compose down -v`
```bash
git add db/init.sql docker-compose.yml
git commit -m "feat: postgres with seeded bank schema

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 4: Spring Boot resource-server skeleton (JWT validation)

Prove the backend rejects anonymous calls and accepts alice's real token — before adding any business endpoints.

**Files:**
- Create: `backend/pom.xml`
- Create: `backend/src/main/java/com/bank/poc/PocApplication.java`
- Create: `backend/src/main/java/com/bank/poc/config/SecurityConfig.java`
- Create: `backend/src/main/java/com/bank/poc/web/MeController.java`
- Create: `backend/src/main/resources/application.yml`

**Interfaces:**
- Produces: a Spring Boot app on `8081`; all `/api/**` require a valid `bank` JWT; `GET /api/me` returns the caller's username. `SecurityConfig` exposes a `JwtAuthenticationConverter` that maps `realm_access.roles` to `ROLE_*` authorities (consumed by later `@PreAuthorize` in topic 02).

- [ ] **Step 1: Write `backend/pom.xml`**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.3.4</version>
    <relativePath/>
  </parent>
  <groupId>com.bank</groupId>
  <artifactId>poc-backend</artifactId>
  <version>0.1.0</version>
  <properties>
    <java.version>17</java.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-security</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-oauth2-resource-server</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-data-jpa</artifactId>
    </dependency>
    <dependency>
      <groupId>org.postgresql</groupId>
      <artifactId>postgresql</artifactId>
      <scope>runtime</scope>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-maven-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
```

- [ ] **Step 2: Write `PocApplication.java`**

```java
package com.bank.poc;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class PocApplication {
    public static void main(String[] args) {
        SpringApplication.run(PocApplication.class, args);
    }
}
```

- [ ] **Step 3: Write `SecurityConfig.java`** (maps Keycloak realm roles to Spring authorities)

```java
package com.bank.poc.config;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

@Configuration
@EnableMethodSecurity
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .cors(cors -> cors.configurationSource(corsSource()))
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/api/**").authenticated()
                .anyRequest().permitAll())
            .oauth2ResourceServer(oauth -> oauth
                .jwt(jwt -> jwt.jwtAuthenticationConverter(jwtConverter())));
        return http.build();
    }

    // TOPIC 06 will tighten this. Deliberately permissive for now.
    private CorsConfigurationSource corsSource() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOrigins(List.of("*"));
        c.setAllowedMethods(List.of("*"));
        c.setAllowedHeaders(List.of("*"));
        UrlBasedCorsConfigurationSource src = new UrlBasedCorsConfigurationSource();
        src.registerCorsConfiguration("/**", c);
        return src;
    }

    private JwtAuthenticationConverter jwtConverter() {
        JwtAuthenticationConverter conv = new JwtAuthenticationConverter();
        conv.setJwtGrantedAuthoritiesConverter(SecurityConfig::extractRealmRoles);
        return conv;
    }

    @SuppressWarnings("unchecked")
    static Collection<GrantedAuthority> extractRealmRoles(Jwt jwt) {
        Map<String, Object> realmAccess = jwt.getClaim("realm_access");
        if (realmAccess == null || realmAccess.get("roles") == null) return List.of();
        List<String> roles = (List<String>) realmAccess.get("roles");
        return roles.stream()
            .map(r -> (GrantedAuthority) new SimpleGrantedAuthority("ROLE_" + r))
            .toList();
    }
}
```

- [ ] **Step 4: Write `MeController.java`**

```java
package com.bank.poc.web;

import java.util.Map;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class MeController {
    @GetMapping("/api/me")
    public Map<String, Object> me(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
            "username", jwt.getClaimAsString("preferred_username"),
            "roles", jwt.getClaim("realm_access"));
    }
}
```

- [ ] **Step 5: Write `application.yml`**

```yaml
server:
  port: 8081
spring:
  datasource:
    url: jdbc:postgresql://postgres:5432/bank
    username: bank
    password: bankpass
  jpa:
    hibernate:
      ddl-auto: none
    open-in-view: false
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: http://keycloak:8080/realms/bank
```

Note: `issuer-uri` uses the in-network hostname `keycloak`. Token `iss` claim from the browser will be `http://localhost:8080/...`. Handle this in Step 6 by adding both — see the fix below.

- [ ] **Step 6: Fix issuer mismatch (localhost vs keycloak hostname)**

Set Keycloak to a fixed hostname so issued tokens and backend validation agree. In `docker-compose.yml` keycloak service, add env `KC_HOSTNAME: http://localhost:8080` and change command to keep `start-dev`. Then in `application.yml` set:

```yaml
        jwt:
          issuer-uri: http://localhost:8080/realms/bank
          jwk-set-uri: http://keycloak:8080/realms/bank/protocol/openid-connect/certs
```

This validates the `iss` claim as `localhost` (what the browser and curl see) while fetching keys over the Docker network.

- [ ] **Step 7: Commit (built/verified together with Task 7 compose wiring)**

```bash
git add backend/pom.xml backend/src backend/src/main/resources/application.yml
git commit -m "feat: spring boot resource server with role mapping and /api/me

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 5: Domain entities + repositories

**Files:**
- Create: `backend/src/main/java/com/bank/poc/domain/Customer.java`
- Create: `backend/src/main/java/com/bank/poc/domain/Account.java`
- Create: `backend/src/main/java/com/bank/poc/domain/Transaction.java`
- Create: `backend/src/main/java/com/bank/poc/repo/CustomerRepo.java`
- Create: `backend/src/main/java/com/bank/poc/repo/AccountRepo.java`
- Create: `backend/src/main/java/com/bank/poc/repo/TransactionRepo.java`

**Interfaces:**
- Produces: `AccountRepo.findByCustomerUsername(String)` → `List<Account>`; `AccountRepo.findById(Long)` → `Optional<Account>`; `Account.getCustomer().getUsername()` (the ownership key used in topic 02); `TransactionRepo.findByAccountIdOrderByCreatedAtDesc(Long)`.

- [ ] **Step 1: Write `Customer.java`**

```java
package com.bank.poc.domain;

import jakarta.persistence.*;

@Entity
@Table(name = "customer")
public class Customer {
    @Id private Long id;
    private String username;
    public Long getId() { return id; }
    public String getUsername() { return username; }
}
```

- [ ] **Step 2: Write `Account.java`**

```java
package com.bank.poc.domain;

import jakarta.persistence.*;
import java.math.BigDecimal;

@Entity
@Table(name = "account")
public class Account {
    @Id private Long id;
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "customer_id")
    private Customer customer;
    private BigDecimal balance;

    public Long getId() { return id; }
    public Customer getCustomer() { return customer; }
    public BigDecimal getBalance() { return balance; }
    public void setBalance(BigDecimal b) { this.balance = b; }
}
```

- [ ] **Step 3: Write `Transaction.java`**

```java
package com.bank.poc.domain;

import jakarta.persistence.*;
import java.math.BigDecimal;
import java.time.LocalDateTime;

@Entity
@Table(name = "transaction")
public class Transaction {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "account_id")
    private Long accountId;
    private String description;
    private BigDecimal amount;
    @Column(name = "created_at")
    private LocalDateTime createdAt;

    public Transaction() {}
    public Transaction(Long accountId, String description, BigDecimal amount) {
        this.accountId = accountId; this.description = description; this.amount = amount;
    }
    public Long getId() { return id; }
    public Long getAccountId() { return accountId; }
    public String getDescription() { return description; }
    public BigDecimal getAmount() { return amount; }
    public LocalDateTime getCreatedAt() { return createdAt; }
}
```

- [ ] **Step 4: Write the three repositories**

`CustomerRepo.java`:
```java
package com.bank.poc.repo;

import com.bank.poc.domain.Customer;
import org.springframework.data.jpa.repository.JpaRepository;

public interface CustomerRepo extends JpaRepository<Customer, Long> {}
```

`AccountRepo.java`:
```java
package com.bank.poc.repo;

import com.bank.poc.domain.Account;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface AccountRepo extends JpaRepository<Account, Long> {
    List<Account> findByCustomerUsername(String username);
}
```

`TransactionRepo.java`:
```java
package com.bank.poc.repo;

import com.bank.poc.domain.Transaction;
import java.util.List;
import org.springframework.data.jpa.repository.JpaRepository;

public interface TransactionRepo extends JpaRepository<Transaction, Long> {
    List<Transaction> findByAccountIdOrderByCreatedAtDesc(Long accountId);
}
```

- [ ] **Step 5: Commit**

```bash
git add backend/src/main/java/com/bank/poc/domain backend/src/main/java/com/bank/poc/repo
git commit -m "feat: domain entities and repositories

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 6: Business endpoints — accounts + transfer (deliberately no owner check)

**Files:**
- Create: `backend/src/main/java/com/bank/poc/web/dto/AccountDto.java`
- Create: `backend/src/main/java/com/bank/poc/web/dto/TransactionDto.java`
- Create: `backend/src/main/java/com/bank/poc/web/dto/TransferRequest.java`
- Create: `backend/src/main/java/com/bank/poc/service/AccountService.java`
- Create: `backend/src/main/java/com/bank/poc/service/TransferService.java`
- Create: `backend/src/main/java/com/bank/poc/web/AccountController.java`
- Create: `backend/src/main/java/com/bank/poc/web/TransferController.java`

**Interfaces:**
- Consumes: `AccountRepo`, `TransactionRepo` from Task 5; `Jwt` principal from Task 4.
- Produces: `GET /api/accounts` (caller's accounts), `GET /api/accounts/{id}` (**no ownership check — the IDOR target**), `POST /api/transfers`. `AccountService.getAccount(Long id)` returns any account regardless of caller — topic 02 changes this signature to `getAccount(Long id, String callerUsername)`.

- [ ] **Step 1: Write the DTOs**

`AccountDto.java`:
```java
package com.bank.poc.web.dto;

import java.math.BigDecimal;
import java.util.List;

public record AccountDto(Long id, String owner, BigDecimal balance, List<TransactionDto> transactions) {}
```

`TransactionDto.java`:
```java
package com.bank.poc.web.dto;

import java.math.BigDecimal;
import java.time.LocalDateTime;

public record TransactionDto(Long id, String description, BigDecimal amount, LocalDateTime createdAt) {}
```

`TransferRequest.java`:
```java
package com.bank.poc.web.dto;

import java.math.BigDecimal;

public record TransferRequest(Long fromId, Long toId, BigDecimal amount) {}
```

- [ ] **Step 2: Write `AccountService.java`** (note the deliberately unsafe `getAccount`)

```java
package com.bank.poc.service;

import com.bank.poc.domain.Account;
import com.bank.poc.domain.Transaction;
import com.bank.poc.repo.AccountRepo;
import com.bank.poc.repo.TransactionRepo;
import com.bank.poc.web.dto.AccountDto;
import com.bank.poc.web.dto.TransactionDto;
import java.util.List;
import org.springframework.stereotype.Service;

@Service
public class AccountService {
    private final AccountRepo accounts;
    private final TransactionRepo transactions;

    public AccountService(AccountRepo accounts, TransactionRepo transactions) {
        this.accounts = accounts; this.transactions = transactions;
    }

    public List<AccountDto> myAccounts(String username) {
        return accounts.findByCustomerUsername(username).stream()
            .map(a -> toDto(a, List.of())).toList();
    }

    // TOPIC 02: deliberately returns any account with no ownership check (IDOR).
    public AccountDto getAccount(Long id) {
        Account a = accounts.findById(id).orElseThrow();
        List<TransactionDto> tx = transactions.findByAccountIdOrderByCreatedAtDesc(id).stream()
            .map(t -> new TransactionDto(t.getId(), t.getDescription(), t.getAmount(), t.getCreatedAt()))
            .toList();
        return toDto(a, tx);
    }

    private AccountDto toDto(Account a, List<TransactionDto> tx) {
        return new AccountDto(a.getId(), a.getCustomer().getUsername(), a.getBalance(), tx);
    }
}
```

- [ ] **Step 3: Write `TransferService.java`**

```java
package com.bank.poc.service;

import com.bank.poc.domain.Account;
import com.bank.poc.domain.Transaction;
import com.bank.poc.repo.AccountRepo;
import com.bank.poc.repo.TransactionRepo;
import com.bank.poc.web.dto.TransferRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class TransferService {
    private final AccountRepo accounts;
    private final TransactionRepo transactions;

    public TransferService(AccountRepo accounts, TransactionRepo transactions) {
        this.accounts = accounts; this.transactions = transactions;
    }

    // TOPIC 05 will add validation/locking. Deliberately minimal for now.
    @Transactional
    public void transfer(TransferRequest req) {
        Account from = accounts.findById(req.fromId()).orElseThrow();
        Account to = accounts.findById(req.toId()).orElseThrow();
        from.setBalance(from.getBalance().subtract(req.amount()));
        to.setBalance(to.getBalance().add(req.amount()));
        accounts.save(from);
        accounts.save(to);
        transactions.save(new Transaction(from.getId(), "Transfer to " + to.getId(), req.amount().negate()));
        transactions.save(new Transaction(to.getId(), "Transfer from " + from.getId(), req.amount()));
    }
}
```

- [ ] **Step 4: Write `AccountController.java`**

```java
package com.bank.poc.web;

import com.bank.poc.service.AccountService;
import com.bank.poc.web.dto.AccountDto;
import java.util.List;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {
    private final AccountService service;
    public AccountController(AccountService service) { this.service = service; }

    @GetMapping
    public List<AccountDto> myAccounts(@AuthenticationPrincipal Jwt jwt) {
        return service.myAccounts(jwt.getClaimAsString("preferred_username"));
    }

    // TOPIC 02: no ownership check — any authenticated user can read any account.
    @GetMapping("/{id}")
    public AccountDto getAccount(@PathVariable Long id) {
        return service.getAccount(id);
    }
}
```

- [ ] **Step 5: Write `TransferController.java`**

```java
package com.bank.poc.web;

import com.bank.poc.service.TransferService;
import com.bank.poc.web.dto.TransferRequest;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/transfers")
public class TransferController {
    private final TransferService service;
    public TransferController(TransferService service) { this.service = service; }

    @PostMapping
    public void transfer(@RequestBody TransferRequest req) {
        service.transfer(req);
    }
}
```

- [ ] **Step 6: Commit**

```bash
git add backend/src/main/java/com/bank/poc/web backend/src/main/java/com/bank/poc/service
git commit -m "feat: account and transfer endpoints (IDOR left in on purpose)

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 7: Backend Dockerfile + compose wiring + end-to-end backend verification

**Files:**
- Create: `backend/Dockerfile`
- Modify: `docker-compose.yml` (add `backend` service)

**Interfaces:**
- Consumes: `postgres`, `keycloak` services.
- Produces: `backend` service on `8081`, dependent on postgres health and keycloak.

- [ ] **Step 1: Write `backend/Dockerfile`**

```dockerfile
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -q dependency:go-offline
COPY src ./src
RUN mvn -q clean package -DskipTests

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/target/poc-backend-0.1.0.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "app.jar"]
```

- [ ] **Step 2: Add `backend` service to `docker-compose.yml`**

```yaml
  backend:
    build: ./backend
    ports:
      - "8081:8081"
    depends_on:
      postgres:
        condition: service_healthy
      keycloak:
        condition: service_started
```

- [ ] **Step 3: Build and start the backend stack**

Run: `docker compose up -d --build postgres keycloak backend`
Wait ~40s for Keycloak, then continue.

- [ ] **Step 4: Verify anonymous is rejected**

Run: `curl -s -o /dev/null -w "%{http_code}" http://localhost:8081/api/accounts`
Expected: `401`

- [ ] **Step 5: Verify alice sees her own account**

Run:
```bash
TOKEN=$(curl -s -X POST http://localhost:8080/realms/bank/protocol/openid-connect/token \
  -d "client_id=bank-frontend" -d "grant_type=password" \
  -d "username=alice" -d "password=password" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
curl -s http://localhost:8081/api/accounts -H "Authorization: Bearer $TOKEN"
```
Expected: JSON array containing account `1001` with owner `alice` and balance `5000.00`.

- [ ] **Step 6: Confirm the IDOR is live (alice reads bob's account)** — this must SUCCEED at topic 01

Run: `curl -s http://localhost:8081/api/accounts/2002 -H "Authorization: Bearer $TOKEN"`
Expected: JSON for account `2002`, owner `bob`, balance `300.00`. (This is the flaw topic 02 fixes.)

- [ ] **Step 7: Tear down and commit**

Run: `docker compose down -v`
```bash
git add backend/Dockerfile docker-compose.yml
git commit -m "feat: backend docker image and compose wiring

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 8: Angular app skeleton + Keycloak login

**Files:**
- Create: `frontend/package.json`, `frontend/angular.json`, `frontend/tsconfig.json`, `frontend/tsconfig.app.json`
- Create: `frontend/src/main.ts`, `frontend/src/index.html`, `frontend/src/styles.css`
- Create: `frontend/src/app/app.config.ts`
- Create: `frontend/src/app/keycloak.ts`
- Create: `frontend/src/app/auth.interceptor.ts`

**Interfaces:**
- Produces: an Angular 18 standalone app that initializes Keycloak on bootstrap, redirects unauthenticated users to login, and attaches the bearer token to every `/api` request via `authInterceptor`.

- [ ] **Step 1: Write `frontend/package.json`**

```json
{
  "name": "bank-frontend",
  "version": "0.1.0",
  "scripts": {
    "start": "ng serve --host 0.0.0.0",
    "build": "ng build"
  },
  "dependencies": {
    "@angular/animations": "^18.2.0",
    "@angular/common": "^18.2.0",
    "@angular/compiler": "^18.2.0",
    "@angular/core": "^18.2.0",
    "@angular/forms": "^18.2.0",
    "@angular/platform-browser": "^18.2.0",
    "@angular/platform-browser-dynamic": "^18.2.0",
    "@angular/router": "^18.2.0",
    "keycloak-angular": "^16.1.0",
    "keycloak-js": "^25.0.0",
    "rxjs": "~7.8.0",
    "tslib": "^2.3.0",
    "zone.js": "~0.14.10"
  },
  "devDependencies": {
    "@angular-devkit/build-angular": "^18.2.0",
    "@angular/cli": "^18.2.0",
    "@angular/compiler-cli": "^18.2.0",
    "typescript": "~5.5.2"
  }
}
```

- [ ] **Step 2: Write `frontend/tsconfig.json`**

```json
{
  "compileOnSave": false,
  "compilerOptions": {
    "outDir": "./dist/out-tsc",
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "experimentalDecorators": true,
    "moduleResolution": "bundler",
    "target": "ES2022",
    "module": "ES2022",
    "lib": ["ES2022", "dom"]
  },
  "angularCompilerOptions": {
    "strictTemplates": true
  }
}
```

- [ ] **Step 3: Write `frontend/tsconfig.app.json`**

```json
{
  "extends": "./tsconfig.json",
  "compilerOptions": { "outDir": "./dist/out-tsc" },
  "files": ["src/main.ts"],
  "include": ["src/**/*.d.ts"]
}
```

- [ ] **Step 4: Write `frontend/angular.json`**

```json
{
  "$schema": "./node_modules/@angular/cli/lib/config/schema.json",
  "version": 1,
  "projects": {
    "bank-frontend": {
      "projectType": "application",
      "root": "",
      "sourceRoot": "src",
      "architect": {
        "build": {
          "builder": "@angular-devkit/build-angular:application",
          "options": {
            "outputPath": "dist",
            "index": "src/index.html",
            "browser": "src/main.ts",
            "tsConfig": "tsconfig.app.json",
            "styles": ["src/styles.css"]
          }
        },
        "serve": {
          "builder": "@angular-devkit/build-angular:dev-server"
        }
      }
    }
  }
}
```

- [ ] **Step 5: Write `frontend/src/index.html`, `styles.css`, `main.ts`**

`index.html`:
```html
<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>PoC Bank</title><base href="/"></head>
<body><app-root></app-root></body>
</html>
```

`styles.css`:
```css
body { font-family: system-ui, sans-serif; margin: 2rem; }
table { border-collapse: collapse; } td, th { border: 1px solid #ccc; padding: 4px 8px; }
```

`main.ts`:
```typescript
import { bootstrapApplication } from '@angular/platform-browser';
import { AppComponent } from './app/app.component';
import { appConfig } from './app/app.config';

bootstrapApplication(AppComponent, appConfig)
  .catch(err => console.error(err));
```

- [ ] **Step 6: Write `frontend/src/app/keycloak.ts`**

```typescript
import { KeycloakService } from 'keycloak-angular';

export function initializeKeycloak(keycloak: KeycloakService) {
  return () =>
    keycloak.init({
      config: {
        url: 'http://localhost:8080',
        realm: 'bank',
        clientId: 'bank-frontend',
      },
      initOptions: {
        onLoad: 'login-required',
        checkLoginIframe: false,
      },
    });
}
```

- [ ] **Step 7: Write `frontend/src/app/auth.interceptor.ts`**

```typescript
import { HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { KeycloakService } from 'keycloak-angular';
import { from, switchMap } from 'rxjs';

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const keycloak = inject(KeycloakService);
  if (!req.url.includes('/api')) return next(req);
  return from(keycloak.getToken()).pipe(
    switchMap(token =>
      next(req.clone({ setHeaders: { Authorization: `Bearer ${token}` } }))
    )
  );
};
```

- [ ] **Step 8: Write `frontend/src/app/app.config.ts`**

```typescript
import { ApplicationConfig, APP_INITIALIZER } from '@angular/core';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { KeycloakService, KeycloakAngularModule } from 'keycloak-angular';
import { importProvidersFrom } from '@angular/core';
import { initializeKeycloak } from './keycloak';
import { authInterceptor } from './auth.interceptor';
import { routes } from './app.routes';

export const appConfig: ApplicationConfig = {
  providers: [
    importProvidersFrom(KeycloakAngularModule),
    KeycloakService,
    {
      provide: APP_INITIALIZER,
      useFactory: initializeKeycloak,
      multi: true,
      deps: [KeycloakService],
    },
    provideHttpClient(withInterceptors([authInterceptor])),
    provideRouter(routes),
  ],
};
```

- [ ] **Step 9: Commit**

```bash
git add frontend/package.json frontend/angular.json frontend/tsconfig*.json frontend/src
git commit -m "feat: angular skeleton with keycloak login and token interceptor

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 9: Angular screens — accounts list + transfer form

**Files:**
- Create: `frontend/src/app/app.component.ts`
- Create: `frontend/src/app/app.routes.ts`
- Create: `frontend/src/app/bank.service.ts`
- Create: `frontend/src/app/accounts.component.ts`
- Create: `frontend/src/app/transfer.component.ts`

**Interfaces:**
- Consumes: `authInterceptor`, `KeycloakService` from Task 8; backend `/api/accounts` and `/api/transfers`.
- Produces: routes `/` (accounts) and `/transfer`.

- [ ] **Step 1: Write `bank.service.ts`**

```typescript
import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export interface Account { id: number; owner: string; balance: number; }

@Injectable({ providedIn: 'root' })
export class BankService {
  private http = inject(HttpClient);
  private base = 'http://localhost:8081/api';

  myAccounts(): Observable<Account[]> {
    return this.http.get<Account[]>(`${this.base}/accounts`);
  }
  transfer(fromId: number, toId: number, amount: number): Observable<void> {
    return this.http.post<void>(`${this.base}/transfers`, { fromId, toId, amount });
  }
}
```

- [ ] **Step 2: Write `accounts.component.ts`**

```typescript
import { Component, inject, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterLink } from '@angular/router';
import { BankService, Account } from './bank.service';

@Component({
  selector: 'app-accounts',
  standalone: true,
  imports: [CommonModule, RouterLink],
  template: `
    <h2>My accounts</h2>
    <table>
      <tr><th>Account</th><th>Owner</th><th>Balance</th></tr>
      <tr *ngFor="let a of accounts">
        <td>{{ a.id }}</td><td>{{ a.owner }}</td><td>{{ a.balance }}</td>
      </tr>
    </table>
    <p><a routerLink="/transfer">Make a transfer</a></p>
  `,
})
export class AccountsComponent implements OnInit {
  private bank = inject(BankService);
  accounts: Account[] = [];
  ngOnInit() { this.bank.myAccounts().subscribe(a => (this.accounts = a)); }
}
```

- [ ] **Step 3: Write `transfer.component.ts`**

```typescript
import { Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { BankService } from './bank.service';

@Component({
  selector: 'app-transfer',
  standalone: true,
  imports: [FormsModule, RouterLink],
  template: `
    <h2>Transfer</h2>
    <label>From <input type="number" [(ngModel)]="fromId" name="from"></label><br>
    <label>To <input type="number" [(ngModel)]="toId" name="to"></label><br>
    <label>Amount <input type="number" [(ngModel)]="amount" name="amount"></label><br>
    <button (click)="send()">Send</button>
    <p>{{ status }}</p>
    <p><a routerLink="/">Back</a></p>
  `,
})
export class TransferComponent {
  private bank = inject(BankService);
  fromId = 1001; toId = 2002; amount = 50; status = '';
  send() {
    this.bank.transfer(this.fromId, this.toId, this.amount).subscribe({
      next: () => (this.status = 'Transfer complete'),
      error: e => (this.status = 'Error: ' + e.status),
    });
  }
}
```

- [ ] **Step 4: Write `app.routes.ts` and `app.component.ts`**

`app.routes.ts`:
```typescript
import { Routes } from '@angular/router';
import { AccountsComponent } from './accounts.component';
import { TransferComponent } from './transfer.component';

export const routes: Routes = [
  { path: '', component: AccountsComponent },
  { path: 'transfer', component: TransferComponent },
];
```

`app.component.ts`:
```typescript
import { Component, inject } from '@angular/core';
import { RouterOutlet } from '@angular/router';
import { KeycloakService } from 'keycloak-angular';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [RouterOutlet],
  template: `
    <header>
      <strong>PoC Bank</strong>
      <button (click)="logout()">Logout</button>
    </header>
    <router-outlet></router-outlet>
  `,
})
export class AppComponent {
  private keycloak = inject(KeycloakService);
  logout() { this.keycloak.logout('http://localhost:4200'); }
}
```

- [ ] **Step 5: Commit**

```bash
git add frontend/src/app
git commit -m "feat: accounts list and transfer screens

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 10: Frontend Dockerfile + full-stack bring-up + smoke test

**Files:**
- Create: `frontend/Dockerfile`
- Create: `frontend/nginx.conf`
- Create: `scripts/smoke-test.sh`
- Modify: `docker-compose.yml` (add `frontend` service)

**Interfaces:**
- Consumes: all previous services.
- Produces: full stack on `docker compose up`; `scripts/smoke-test.sh` returns non-zero if any service is unreachable.

- [ ] **Step 1: Write `frontend/nginx.conf`**

```nginx
server {
  listen 4200;
  root /usr/share/nginx/html;
  index index.html;
  location / { try_files $uri $uri/ /index.html; }
}
```

- [ ] **Step 2: Write `frontend/Dockerfile`**

```dockerfile
FROM node:20 AS build
WORKDIR /app
COPY package.json ./
RUN npm install
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/browser /usr/share/nginx/html
EXPOSE 4200
```

- [ ] **Step 3: Add `frontend` service to `docker-compose.yml`**

```yaml
  frontend:
    build: ./frontend
    ports:
      - "4200:4200"
    depends_on:
      - backend
      - keycloak
```

- [ ] **Step 4: Write `scripts/smoke-test.sh`**

```bash
#!/usr/bin/env bash
set -euo pipefail

echo "Checking Keycloak realm..."
curl -sf http://localhost:8080/realms/bank/.well-known/openid-configuration >/dev/null

echo "Getting alice token..."
TOKEN=$(curl -s -X POST http://localhost:8080/realms/bank/protocol/openid-connect/token \
  -d "client_id=bank-frontend" -d "grant_type=password" \
  -d "username=alice" -d "password=password" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
test -n "$TOKEN" || { echo "no token"; exit 1; }

echo "Checking anonymous is rejected..."
code=$(curl -s -o /dev/null -w "%{http_code}" http://localhost:8081/api/accounts)
test "$code" = "401" || { echo "expected 401, got $code"; exit 1; }

echo "Checking alice sees her accounts..."
curl -sf http://localhost:8081/api/accounts -H "Authorization: Bearer $TOKEN" | grep -q '"owner":"alice"'

echo "Checking frontend serves..."
curl -sf http://localhost:4200/ | grep -q "app-root"

echo "SMOKE TEST PASSED"
```

- [ ] **Step 5: Bring up the whole stack and run the smoke test**

Run: `docker compose up -d --build`
Wait ~60s for all services.
Run: `bash scripts/smoke-test.sh`
Expected: ends with `SMOKE TEST PASSED`.

- [ ] **Step 6: Manual browser confirmation (definition of done for topic 01)**

Open `http://localhost:4200`, log in as `alice`/`password`, confirm the accounts table shows account 1001, go to Transfer, send €50 from 1001 to 2002, return to accounts, confirm balance changed.

- [ ] **Step 7: Commit and tear down**

```bash
git add frontend/Dockerfile frontend/nginx.conf scripts/smoke-test.sh docker-compose.yml
git commit -m "feat: frontend docker service and full-stack smoke test

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```
Run: `docker compose down -v`

---

### Task 11: Merge topic 01 to main, tag base state

**Files:** none (git operations)

- [ ] **Step 1: Update root README status and merge**

Edit `README.md`: change topic 01 status to `done`. Then:
```bash
git add README.md
git commit -m "docs: mark topic 01 done

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
git checkout main
git merge --no-ff 01-base-app -m "merge: topic 01 base app"
git tag 01-base-app-complete
git push origin main --tags
git checkout 01-base-app
```

---

# TOPIC 02 — Broken Access Control (branch `02-broken-access-control`)

The app already ships the IDOR flaw from topic 01. Topic 02's job is to prove it with an automated attack test (tag `02-vuln`), then fix it and flip the test (tag `02-fixed`).

### Task 12: Security-test harness + IDOR attack test (proves the flaw)

**Files:**
- Create: `security-tests/pom.xml`
- Create: `security-tests/src/test/java/com/bank/sec/KeycloakTokenClient.java`
- Create: `security-tests/src/test/java/com/bank/sec/AccessControlTest.java`

**Interfaces:**
- Consumes: the running stack (`docker compose up` must be active) at `localhost:8080` / `localhost:8081`.
- Produces: `KeycloakTokenClient.tokenFor(String user)` → raw access token string; `AccessControlTest.aliceCanReadBobsAccount()`.

- [ ] **Step 1: Branch from the merged topic 01 state**

```bash
git checkout main
git checkout -b 02-broken-access-control
```

- [ ] **Step 2: Write `security-tests/pom.xml`**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.bank</groupId>
  <artifactId>security-tests</artifactId>
  <version>0.1.0</version>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
  </properties>
  <dependencies>
    <dependency>
      <groupId>io.rest-assured</groupId>
      <artifactId>rest-assured</artifactId>
      <version>5.5.0</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.11.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
```

- [ ] **Step 3: Write `KeycloakTokenClient.java`**

```java
package com.bank.sec;

import static io.restassured.RestAssured.given;

public final class KeycloakTokenClient {
    private static final String TOKEN_URL =
        "http://localhost:8080/realms/bank/protocol/openid-connect/token";

    public static String tokenFor(String user) {
        return given()
            .formParam("client_id", "bank-frontend")
            .formParam("grant_type", "password")
            .formParam("username", user)
            .formParam("password", "password")
        .when()
            .post(TOKEN_URL)
        .then()
            .statusCode(200)
            .extract().path("access_token");
    }
}
```

- [ ] **Step 4: Write the attack test asserting the flaw SUCCEEDS**

```java
package com.bank.sec;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import org.junit.jupiter.api.Test;

/**
 * Topic 02 — IDOR. At tag 02-vuln this test asserts the attack SUCCEEDS,
 * proving the flaw is real. Task 13 flips the expected status to 403.
 */
public class AccessControlTest {

    @Test
    void aliceCanReadBobsAccount() {
        String aliceToken = KeycloakTokenClient.tokenFor("alice");
        given()
            .header("Authorization", "Bearer " + aliceToken)
        .when()
            .get("http://localhost:8081/api/accounts/2002")
        .then()
            .statusCode(200)                 // FLAW: should be 403
            .body("owner", equalTo("bob"));  // alice reads bob's data
    }
}
```

- [ ] **Step 5: Bring the stack up and run the attack test**

Run: `docker compose up -d --build && sleep 60`
Run: `cd security-tests && mvn -q test; cd ..`
Expected: PASS — proving alice successfully read bob's account (the flaw is real).

- [ ] **Step 6: Commit and tag the vulnerable state**

```bash
git add security-tests
git commit -m "test: prove IDOR — alice can read bob's account

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
git tag 02-vuln
```

---

### Task 13: Fix the IDOR + flip the test to expect 403

**Files:**
- Modify: `backend/src/main/java/com/bank/poc/service/AccountService.java`
- Modify: `backend/src/main/java/com/bank/poc/web/AccountController.java`
- Modify: `security-tests/src/test/java/com/bank/sec/AccessControlTest.java`

**Interfaces:**
- `AccountService.getAccount` signature changes from `getAccount(Long id)` to `getAccount(Long id, String callerUsername)` and throws `AccessDeniedException` when the caller does not own the account.

- [ ] **Step 1: Add ownership enforcement in `AccountService.getAccount`**

Replace the `getAccount` method:
```java
    // TOPIC 02 FIX: enforce ownership. Caller may only read their own account.
    public AccountDto getAccount(Long id, String callerUsername) {
        Account a = accounts.findById(id)
            .orElseThrow(() -> new org.springframework.web.server.ResponseStatusException(
                org.springframework.http.HttpStatus.NOT_FOUND));
        if (!a.getCustomer().getUsername().equals(callerUsername)) {
            throw new org.springframework.security.access.AccessDeniedException("Not your account");
        }
        List<TransactionDto> tx = transactions.findByAccountIdOrderByCreatedAtDesc(id).stream()
            .map(t -> new TransactionDto(t.getId(), t.getDescription(), t.getAmount(), t.getCreatedAt()))
            .toList();
        return toDto(a, tx);
    }
```

- [ ] **Step 2: Pass the caller identity from the controller**

Replace `getAccount` in `AccountController.java`:
```java
    @GetMapping("/{id}")
    public AccountDto getAccount(@PathVariable Long id, @AuthenticationPrincipal Jwt jwt) {
        return service.getAccount(id, jwt.getClaimAsString("preferred_username"));
    }
```

- [ ] **Step 3: Flip the attack test to expect a blocked attack**

Replace the body of `aliceCanReadBobsAccount` and rename it:
```java
    @Test
    void aliceCannotReadBobsAccount() {
        String aliceToken = KeycloakTokenClient.tokenFor("alice");
        given()
            .header("Authorization", "Bearer " + aliceToken)
        .when()
            .get("http://localhost:8081/api/accounts/2002")
        .then()
            .statusCode(403);   // attack now blocked
    }

    @Test
    void aliceCanStillReadHerOwnAccount() {
        String aliceToken = KeycloakTokenClient.tokenFor("alice");
        given()
            .header("Authorization", "Bearer " + aliceToken)
        .when()
            .get("http://localhost:8081/api/accounts/1001")
        .then()
            .statusCode(200)
            .body("owner", equalTo("alice"));
    }
```
Remove the now-unused import of nothing else changes. Keep `equalTo` import.

- [ ] **Step 4: Rebuild backend and run the tests**

Run: `docker compose up -d --build backend && sleep 20`
Run: `cd security-tests && mvn -q test; cd ..`
Expected: PASS — `aliceCannotReadBobsAccount` gets 403, `aliceCanStillReadHerOwnAccount` gets 200.

- [ ] **Step 5: Commit and tag the fixed state**

```bash
git add backend/src security-tests/src
git commit -m "fix: enforce account ownership, closing the IDOR (A01)

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
git tag 02-fixed
```

---

### Task 14: Topic docs + exploit PoC + compliance matrices

**Files:**
- Create: `docs/topics/02-broken-access-control.md`
- Create: `docs/exploits/02-broken-access-control.md`
- Create: `docs/compliance/owasp-top10.md`
- Create: `docs/compliance/asvs-checklist.md`
- Create: `docs/compliance/iso27001-mapping.md`

- [ ] **Step 1: Write `docs/topics/02-broken-access-control.md`**

```markdown
# Topic 02 — Broken Access Control (IDOR)

**OWASP:** A01:2021 Broken Access Control

## The flaw
`GET /api/accounts/{id}` returned any account to any authenticated user. The
backend checked *authentication* (is there a valid token?) but not
*authorization* (does this user own this account?). Alice, logged in normally,
reads Bob's balance by changing `1001` to `2002` in the URL.

## Why it matters in banking
Account enumeration exposes every customer's balance and transaction history —
a mass data breach from a single missing `if`. This is the most common serious
flaw in real banking APIs.

## The fix
Ownership is enforced in the service layer: the account's owner username must
equal the caller's `preferred_username` from the JWT, else `403`. See commit
`02-fixed`. The regression test `AccessControlTest` proves both that the attack
is blocked and that legitimate access still works.

## Compliance impact
- OWASP Top 10: A01 → covered
- ASVS: V4.1.1, V4.1.2, V4.2.1 → pass
- ISO 27001: A.5.15, A.8.2 → evidence added
```

- [ ] **Step 2: Write `docs/exploits/02-broken-access-control.md`**

```markdown
# Exploit — IDOR on /api/accounts/{id}

## Prerequisites
`docker compose up -d --build` and wait ~60s.

## Steps (tag 02-vuln)
```bash
# 1. Log in as alice (the attacker) and grab her token
TOKEN=$(curl -s -X POST http://localhost:8080/realms/bank/protocol/openid-connect/token \
  -d "client_id=bank-frontend" -d "grant_type=password" \
  -d "username=alice" -d "password=password" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

# 2. Read alice's own account — legitimate
curl -s http://localhost:8081/api/accounts/1001 -H "Authorization: Bearer $TOKEN"

# 3. THE ATTACK: read bob's account by changing the id
curl -s http://localhost:8081/api/accounts/2002 -H "Authorization: Bearer $TOKEN"
```

Expected at `02-vuln`: step 3 returns Bob's account (owner `bob`, balance 300.00).
Expected at `02-fixed`: step 3 returns HTTP 403.
```

- [ ] **Step 3: Write `docs/compliance/owasp-top10.md`**

```markdown
# OWASP Top 10 (2021) — Coverage Map

| Category | Branch | Exploit | Fix | Status |
|----------|--------|---------|-----|--------|
| A01 Broken Access Control | 02-broken-access-control | [PoC](../exploits/02-broken-access-control.md) | tag `02-fixed` | covered |
| A02 Cryptographic Failures | — | — | — | not covered |
| A03 Injection | 04-injection-xss | — | — | planned |
| A04 Insecure Design | 05-business-logic | — | — | planned |
| A05 Security Misconfiguration | 06-secrets-and-config | — | — | planned |
| A06 Vulnerable Components | 07-vulnerable-dependencies | — | — | planned |
| A07 Auth Failures | 03-auth-jwt-flaws | — | — | planned |
| A08 Data Integrity Failures | — | — | — | not covered |
| A09 Logging & Monitoring | 08-logging-and-audit | — | — | planned |
| A10 SSRF | — | — | — | not covered |
```

- [ ] **Step 4: Write `docs/compliance/asvs-checklist.md`**

```markdown
# OWASP ASVS Level 1 — Checklist (in progress)

Rule: a `pass` verdict MUST link to a test, commit, or config file. No link, no pass.

## V4 Access Control

| Req | Requirement | Verdict | Evidence | Note |
|-----|-------------|---------|----------|------|
| V4.1.1 | App enforces access control rules on a trusted service layer | pass | `backend/.../service/AccountService.java` (getAccount ownership check) | Topic 02 |
| V4.1.2 | Access control fails securely (deny by default) | pass | `AccessControlTest.aliceCannotReadBobsAccount` (403) | Topic 02 |
| V4.2.1 | Sensitive records protected from IDOR / unauthorized access | pass | tag `02-fixed` | Topic 02 |

_Remaining ASVS sections are filled in as later topics land._
```

- [ ] **Step 5: Write `docs/compliance/iso27001-mapping.md`**

```markdown
# ISO/IEC 27001:2022 Annex A — Control Mapping

> ISO 27001 is an organizational standard. A codebase cannot be "certified"; it
> can only supply evidence for specific controls. This maps technical controls
> this repo implements to Annex A references.

| Control | Title | Evidence | ASVS | Status |
|---------|-------|----------|------|--------|
| A.5.15 | Access control | Ownership enforcement in AccountService (topic 02) | V4.1.1 | evidence added |
| A.8.2 | Privileged access rights | Role mapping in SecurityConfig; deny-by-default | V4.1.2 | evidence added |
| A.8.5 | Secure authentication | Keycloak OIDC, JWT validation | — | planned (topic 03) |
| A.8.15 | Logging | — | — | planned (topic 08) |
| A.8.24 | Use of cryptography | JWT signature validation | — | planned (topic 03) |
| A.8.28 | Secure coding | Vuln→fix discipline across topics | — | ongoing |
| A.8.29 | Security testing in development | security-tests/ attack suite | — | ongoing |
```

- [ ] **Step 6: Commit**

```bash
git add docs/topics docs/exploits docs/compliance
git commit -m "docs: topic 02 lesson, exploit PoC, and compliance matrices

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
```

---

### Task 15: Merge topic 02 to main

**Files:**
- Modify: `README.md` (topic 02 status → done)

- [ ] **Step 1: Update README and merge**

Edit `README.md`: set topic 02 status to `done`. Then:
```bash
git add README.md
git commit -m "docs: mark topic 02 done

Co-Authored-By: Claude Opus 4.8 (1M context) <noreply@anthropic.com>"
git checkout main
git merge --no-ff 02-broken-access-control -m "merge: topic 02 broken access control"
git push origin main --tags
```

- [ ] **Step 2: Final verification on main**

Run: `docker compose up -d --build && sleep 60`
Run: `cd security-tests && mvn -q test; cd ..`
Expected: all tests PASS (attack blocked, legitimate access works).
Run: `docker compose down -v`

---

## Self-Review

**Spec coverage:**
- Architecture (5 services, compose) → Tasks 2,3,7,10 ✓
- Repo layout → Task 1 + created throughout ✓
- Seed identities alice/bob/admin → Task 2 (Keycloak) + Task 3 (DB) ✓
- Base app 4 endpoints → Tasks 4 (/api/me), 6 (accounts, transfers) ✓
- Base app 3 screens → Tasks 8,9 ✓
- Deliberately insecure base → Task 6 (IDOR left in), Task 7 Step 6 confirms exploitable ✓
- Definition of done for 01 → Task 10 Step 6 ✓
- Keycloak-then-backend-then-frontend incremental verification → Tasks 2,4/7,10 ✓
- Topic 02 IDOR vuln→fix with two tags → Tasks 12 (02-vuln), 13 (02-fixed) ✓
- Security test fails-before/passes-after → Task 12 (asserts success) → Task 13 (flips to 403) ✓
- Smoke test → Task 10 ✓
- Compliance: Top10 + ASVS L1 + ISO → Task 14 ✓
- Cumulative branch chain + tags + README index → Tasks 1,11,15 ✓
- Per-branch docs (topics/exploits) → Task 14 ✓

**Placeholder scan:** No TBD/TODO left as work items. The "TOPIC 0N will…" comments are intentional design markers, not placeholders.

**Type consistency:** `getAccount(Long)` (Task 6) → `getAccount(Long, String)` (Task 13) change is called out in the Interfaces block. `findByCustomerUsername`, `findByAccountIdOrderByCreatedAtDesc` consistent between Task 5 and Task 6. `tokenFor`, `preferred_username`, `realm_access` consistent across backend and tests.

**Note on ASVS "~130 requirements":** the checklist ships the V4 rows that topic 02 satisfies and states the rest fill in later — consistent with the design's "honest gaps" rule.
