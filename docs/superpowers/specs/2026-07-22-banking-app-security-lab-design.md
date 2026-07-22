# Banking App Security Lab — Design

**Date:** 2026-07-22
**Repo:** https://github.com/ouniskander/apps-sec-poc
**Status:** Approved design, ready for implementation planning

## 1. Purpose

A self-contained lab for learning application security on a banking-style stack
(Angular, Spring Boot, Keycloak, Docker, PostgreSQL). You build a deliberately
insecure mini-bank, attack it, fix it, and record the result as compliance
evidence against OWASP Top 10, OWASP ASVS Level 1, and ISO 27001 Annex A.

The author is new to both application security and parts of the stack. The design
is therefore biased toward small increments with visible results, and against
breadth that delays the first working exploit.

### Success criteria

1. A clean clone runs the whole stack with one `docker compose up`.
2. For each topic branch, an attack is demonstrated, then blocked, and an
   automated test proves both states.
3. Three compliance documents stay current, and every `pass` verdict links to
   real evidence.

### Non-goals

- Production hardening (TLS termination, HA, real payment rails)
- Kubernetes or cloud deployment
- Testing any system the author does not own; the lab stays on `localhost`

## 2. Architecture

Five Docker services, one compose file.

```
┌─────────────┐   OIDC    ┌──────────────┐
│  Angular    │──────────►│   Keycloak   │
│  (nginx)    │           │  realm: bank │
│  :4200      │◄──────────│  :8080       │
└──────┬──────┘  id/access└──────┬───────┘
       │  Bearer JWT              │ JWKS
       ▼                          ▼
┌─────────────────────────────────────┐
│  Spring Boot  :8081                 │
│  resource server (validates JWT)    │
│  /api/accounts  /api/transfers      │
└──────────────┬──────────────────────┘
               ▼
        ┌─────────────┐
        │ PostgreSQL  │
        └─────────────┘
        ┌─────────────┐
        │  OWASP ZAP  │   attacker container, added at topic 04
        └─────────────┘
```

Spring Boot acts purely as an OAuth2 resource server. It never handles passwords;
it validates the JWT that Keycloak issued. The ZAP container keeps the attack
tooling inside the disposable lab rather than on the host machine.

### Repository layout

Constant across every branch:

```
apps-sec-poc/
├── README.md              index: table of all topics + status
├── docker-compose.yml
├── frontend/              Angular
├── backend/               Spring Boot
├── keycloak/realm.json    realm as code
├── docs/
│   ├── topics/NN-name.md
│   ├── exploits/NN-name.md
│   └── compliance/
│       ├── owasp-top10.md
│       ├── asvs-checklist.md
│       └── iso27001-mapping.md
└── security-tests/
```

### Seed identities

Created from `keycloak/realm.json` and a database seed script, so the lab is
reproducible from a clean clone.

| User | Role | Owns | Purpose |
|---|---|---|---|
| `alice` | customer | account 1001 | the attacker's identity |
| `bob` | customer | account 2002 | the victim |
| `admin` | admin | — | privilege-escalation target |

Two peers plus one privileged user is the minimum needed to demonstrate every
access-control lesson in the roadmap.

## 3. Base app — branch `01-base-app`

Scaffolding, not a lesson. The goal is reaching "log in as alice, see her
balance" quickly, because every later topic depends on it.

### Backend endpoints

| Endpoint | Purpose |
|---|---|
| `GET /api/me` | identity from JWT claims |
| `GET /api/accounts` | caller's accounts and balances |
| `GET /api/accounts/{id}` | one account with its transactions |
| `POST /api/transfers` | `{fromId, toId, amount}` |

Three entities: `Customer`, `Account`, `Transaction`. Flat layering —
`controller → service → repository`, one file per concern.

### Frontend

Three screens: login redirect via `keycloak-angular`, account list, transfer
form. An HTTP interceptor attaches the bearer token. Styling effort stops at
legibility.

### Deliberately insecure at this stage

Topic 01 ships the app working, not hardened: no ownership checks, permissive
CORS, verbose errors, secrets in `docker-compose.yml`. These are the raw material
for topics 02–08. The branch README states this prominently so the branch is
never mistaken for a reference implementation.

### Definition of done

Clean clone → `docker compose up` → log in as alice → see balance → transfer €50
to bob → refresh → balance changed. Nothing more.

### Known risk

Wiring Keycloak, Angular, and Spring Boot together is the fiddliest part of the
project and it lands first, while the author is least experienced. The
implementation plan must break topic 01 into independently verifiable steps —
Keycloak alone, then backend token validation, then frontend login — so that no
step debugs more than one unknown at a time.

## 4. Topic roadmap

Each branch covers one vulnerability class and carries two tags: `NN-vuln` and
`NN-fixed`.

| # | Branch | Planted flaw | Fix | Top 10 |
|---|---|---|---|---|
| 01 | `01-base-app` | *(scaffolding)* | — | — |
| 02 | `02-broken-access-control` | `GET /accounts/{id}` returns any account; alice reads bob's balance (IDOR) | ownership check in service layer + `@PreAuthorize` | A01 |
| 03 | `03-auth-jwt-flaws` | issuer/audience/expiry unverified; a self-signed JWT is accepted | full JWT validation, short TTL, refresh flow, Keycloak hardening | A07 |
| 04 | `04-injection-xss` | transfer description rendered via `innerHTML` → stored XSS steals the token from `localStorage`; one raw-SQL search endpoint | Angular sanitization + CSP, parameterized queries, token out of `localStorage` | A03 |
| 05 | `05-business-logic` | negative transfer amounts; concurrent transfers race and create money | server-side validation, DB constraints, `@Transactional` + locking | A04 |
| 06 | `06-secrets-and-config` | DB password and client secret in compose file, stack traces exposed, CORS `*` | externalized secrets, error sanitization, security headers | A05 |
| 07 | `07-vulnerable-dependencies` | a pinned known-CVE library | OWASP Dependency-Check + `npm audit` in CI, upgrade path | A06 |
| 08 | `08-logging-and-audit` | transfers leave no audit trail | structured audit log, no PII or tokens in logs | A09 |
| 09 | `09-compliance-audit` | *(no code)* | full ZAP scan, completed matrices, findings report | — |

### Ordering rationale

Access control comes first: it is the most common real-world banking flaw and
needs no tooling beyond `curl`, so there is a result on day one. JWT validation
follows because it is the control that should have prevented topic 02. XSS comes
next because stealing a token only matters once tokens are load-bearing. Business
logic flaws are where banking gets genuinely interesting and where scanners are
useless. The final three are audited-but-unglamorous controls that feed the
topic 09 report.

### Branching model

Cumulative chain. Each topic branches from the previous one, so the app grows and
progressively hardens. `main` holds the latest stable state; each branch merges
back when complete. The root `README.md` indexes all topics with their status.

## 5. Compliance layer

Three documents in `docs/compliance/`, each for a different reader, all fed by
the same facts.

### `owasp-top10.md` — the map

Ten rows, one per category: covering branch, link to the exploit PoC, link to the
fix commit. Categories not yet covered are marked "not covered"; honest gaps are
preferred to invented coverage.

### `asvs-checklist.md` — the working document

OWASP ASVS **Level 1** (~130 requirements). Level 2 is rejected as out of scope
for a demo app — it would produce hundreds of "N/A" rows, which is the compliance
theatre that makes such documents untrustworthy.

Columns: requirement ID, verdict (`pass` / `fail` / `n/a`), evidence link, note.

**Rule:** a `pass` requires a link to a test, a commit, or a config file. No link,
no pass. This rule is what separates evidence from a wish list.

### `iso27001-mapping.md` — the executive view

Annex A controls a technical codebase can supply evidence for: A.5.15 access
control, A.8.2 privileged access rights, A.8.5 secure authentication, A.8.15
logging, A.8.24 use of cryptography, A.8.28 secure coding, A.8.29 security
testing in development. Roughly ten to twelve controls, each mapping down to the
ASVS items and branches that implement it.

The document states plainly that ISO 27001 is an organizational standard: a
codebase can supply evidence for controls but cannot itself be certified.

### Keeping the matrices current

Every topic branch README ends with a "compliance impact" block listing the
Top 10 / ASVS / ISO rows it moved. The three matrices are updated in the same
commit that merges the branch, never as a separate catch-up effort.

## 6. Testing and tooling

Principle: **every vulnerability gets an automated test that fails before the fix
and passes after.** The test suite is simultaneously the regression net and the
ASVS evidence.

### Test layers

1. **Security tests** (`security-tests/`) — plain Java with REST-assured, one
   class per topic. Each authenticates as alice and attacks bob. At tag
   `NN-vuln` the test asserts the attack succeeds, proving the flaw is real; the
   fix commit flips the assertion to `403` and ships the patch. The flipped
   assertion is the artifact linked from the ASVS row.
2. **Backend unit tests** — service-layer rules only: ownership checks, transfer
   validation, balance arithmetic. Thin; no coverage targets.
3. **Smoke test** — one script proving the stack is up, so a failed exploit is
   never actually a container that never started.

### Manual tooling, introduced in learning order

- `curl` from topic 02 — sufficient for IDOR, and typing the attack by hand is
  what makes it click
- **ZAP** in the compose stack from topic 04, where a proxy is needed to observe
  and replay traffic
- **jwt.io** for topic 03, to decode tokens by eye

Burp and heavier tooling are deferred until the fundamentals are routine.

### CI

GitHub Actions, added at topic 07. On push: build both applications, run unit
tests, run OWASP Dependency-Check and `npm audit`. CI is deliberately not added
on day one — a red pipeline during the Keycloak learning curve is a distraction.
Topic 07 is the point at which CI has something real to catch.

### Per-branch documentation

- `docs/topics/NN-name.md` — the flaw, why it matters in banking terms, how the
  fix works
- `docs/exploits/NN-name.md` — reproducible steps, copy-pasteable, with the
  expected output
- branch README — the compliance impact block

## 7. Implementation scope

The implementation plan covers **topics 01 and 02 only**. The remaining topics
are mapped here so the direction is fixed, but they will be planned individually:
each depends on what the previous one taught, and a nine-topic plan is a plan
nobody follows.
