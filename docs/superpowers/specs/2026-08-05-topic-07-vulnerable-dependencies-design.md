# Topic 07: Vulnerable and Outdated Components — Design

**Date:** 2026-08-05
**Branch:** `07-vulnerable-dependencies`
**Vulnerability class:** A06:2021 Vulnerable and Outdated Components
**Tags:** `07-vuln` (exploitable) → `07-fixed` (patched)
**Status:** Approved design, ready for implementation planning

## Goal

Demonstrate and fix OWASP A06 by shipping a backend dependency with a known,
critical CVE (Apache Commons Text 1.9 — CVE-2022-42889, "Text4Shell",
CVSS 9.8), proving the flaw is reachable through the application, then removing
it with the upstream fix (upgrade to 1.10.0). This is also the topic at which
continuous integration lands: a GitHub Actions pipeline runs software-composition
analysis (OWASP Dependency-Check for Maven, `npm audit` for the frontend) so the
CVE is caught automatically, red at `07-vuln` and green at `07-fixed`.

## Background: why the exploit shape differs from prior topics

Topics 02–06 each proved their flaw with a live runtime attack (a REST-assured
test that succeeds at `NN-vuln` and fails at `NN-fixed`). Topic 07 keeps that
rhythm — the vulnerable dependency is wired into a reachable endpoint and attacked
— but two facts shape exactly what the automated test asserts:

1. **Java 21 has no script engine.** Nashorn was removed from the JDK in Java 15.
   The canonical Text4Shell payload
   `${script:javascript:java.lang.Runtime.getRuntime().exec(...)}` therefore cannot
   execute on this stack — there is no engine to invoke. The vulnerability is still
   real and reachable; literal command execution simply is not assertable in a
   deterministic, offline test here.

2. **The 1.10.0 fix disables `script`, `dns`, and `url` — not `env`/`system`.**
   For the vuln→fixed contrast to flip on the upgrade *alone*, the proof payload
   must use a lookup the fix removes. `script` needs Nashorn (absent). `url` needs
   network egress and a listener. `dns` resolving `localhost` is deterministic and
   offline (returns `127.0.0.1` from the resolver) and is disabled by the upgrade.

**Decision:** the automated test asserts the `dns` lookup firing
(`${dns:address|localhost}` → `127.0.0.1`) at `07-vuln`, and the same input
rendering inertly at `07-fixed`. The exploit document additionally explains the
`${url:...}` SSRF and `${script:...}` RCE potential of the same injection point,
so the full A06 impact is taught even though the machine assertion uses the safe,
deterministic `dns` path.

## The vulnerable feature

A new, isolated endpoint — deliberately *not* grafted onto the existing transfer
description (which topic 04 already hardened for stored XSS), so the lesson stays
clean and the topics do not entangle.

```
POST /api/notifications/preview
Authorization: Bearer <token>
Content-Type: application/json

{ "template": "Payment received from ${...}" }

→ 200 OK  { "preview": "<rendered string>" }
```

The handler renders the caller's template with the Commons Text interpolating
substitutor:

```java
String preview = StringSubstitutor.createInterpolator().replace(template);
```

This mirrors the real-world footgun exactly: applications use `StringSubstitutor`
for user-facing templating without realizing its default lookups include `script`,
`dns`, `url`, and `env`. The endpoint requires authentication (like every other
`/api/**` route) and is owned by the caller — the point is dependency risk, not
access control.

## Components

| Path | Responsibility |
|---|---|
| `backend/pom.xml` | pins `org.apache.commons:commons-text` (1.9 → 1.10.0); adds `dependency-check-maven` plugin |
| `backend/.../web/NotificationController.java` | the `POST /api/notifications/preview` endpoint |
| `backend/.../web/dto/*` | request/response records for the endpoint |
| `security-tests/.../security/Text4ShellTest.java` | black-box proof, flipped across the tags |
| `.github/workflows/ci.yml` | GitHub Actions: backend build+SCA, frontend `npm audit` |
| `docs/topics/07-vulnerable-dependencies.md` | lesson |
| `docs/exploits/07-vulnerable-dependencies.md` | PoC (dns proof + RCE/SSRF context) |
| `docs/compliance/*` | move A06 / V14.2.1 / A.8.8 rows |

## Data flow

1. Client POSTs a JSON template string to `/api/notifications/preview` with a valid
   bearer token.
2. `NotificationController` passes the raw template to
   `StringSubstitutor.createInterpolator().replace(template)`.
3. **At 1.9:** the interpolator resolves nested lookups. `${dns:address|localhost}`
   triggers a DNS resolution and the rendered string contains `127.0.0.1`. The
   attacker controls which lookup runs.
4. **At 1.10.0:** `dns`/`url`/`script` are no longer default lookups, so the same
   input is returned unresolved (`${dns:address|localhost}` literally). Legitimate
   templating still works; the injection primitive is gone.

## The tests

One black-box test class, `Text4ShellTest` (REST-assured, against the live
four-container stack via `host.docker.internal`, run with
`.\scripts\mvn.ps1 security-tests test`), flipped across the tags exactly as
`CorsMisconfigTest`/`VerboseErrorTest` were in topic 06:

- **`07-vuln` — `templateInjectionResolvesDnsLookup()`**
  POST `{"template":"${dns:address|localhost}"}` → the `preview` field contains
  `127.0.0.1`. FLAW: the interpolation fired.

- **`07-fixed` — `templateInjectionIsInert()`**
  Same request → `preview` equals the literal `${dns:address|localhost}`. The
  dangerous lookups are gone.

The endpoint returns the template unchanged for inputs with no placeholders, so a
benign template round-trips at both tags (a sanity assertion the test may include).

## The fix

Upgrade `commons-text` from `1.9` to `1.10.0`. No application-code change beyond
the version bump — the endpoint stays. This is the authentic A06 lesson: **the fix
is the upgrade.** The very version the SCA scanner flags (1.9) is the one the
runtime test exploits, and one line turns both green.

## CI (GitHub Actions)

New `.github/workflows/ci.yml`, triggered on `push` and `pull_request` — the
"CI lands at topic 07" point from the master design (deliberately not added on day
one, to avoid a red pipeline during the Keycloak learning curve).

- **`backend` job:** `mvn -DskipTests package`, then `mvn org.owasp:dependency-check-maven:check`
  with the plugin configured to fail the build on CVSS ≥ 7. Reads `NVD_API_KEY`
  from repository secrets; caches the NVD data directory between runs. Catches
  `commons-text` CVE-2022-42889 (CVSS 9.8) at `07-vuln`; passes at `07-fixed`.
- **`frontend` job:** `npm ci`, then `npm audit --audit-level=high`.
- **security-tests are NOT in CI.** They need the full four-container stack
  (Keycloak + Postgres seeded) and remain a local check, consistent with how the
  repository already treats black-box attack tests. CI covers build, unit tests,
  and SCA only.

The `dependency-check-maven` plugin version is pinned (its embedded NVD schema
shifts between releases). The plugin is declared in `backend/pom.xml` so it is
runnable both in CI and, if desired, locally.

### Operational prerequisites (documented, not blockers to building)

For the CI SCA scan to run green on GitHub, two things are required on the
repository side and will be called out in the topic doc:

1. An `NVD_API_KEY` stored as a GitHub Actions repository secret (free from NVD;
   without it Dependency-Check is heavily rate-limited).
2. Actions enabled for the repository.

These are environment configuration, not code. The workflow and the pom plugin are
authored regardless; the doc states the one-time setup.

## Error handling

- The endpoint validates that `template` is present and non-null (`400` otherwise),
  matching the existing controllers' `@Valid`/record style.
- Rendering exceptions from the interpolator are allowed to surface as the standard
  sanitized error (topic 06 already set `include-stacktrace: never`), so a
  malformed template does not leak internals.
- The `dns` lookup against `localhost` is offline and deterministic; the test does
  not depend on external network egress.

## Compliance impact

| Framework | Row | From → To | Evidence |
|---|---|---|---|
| OWASP Top 10 | A06 Vulnerable and Outdated Components | not covered → covered | `docs/exploits/07-vulnerable-dependencies.md`, tag `07-fixed` |
| ASVS L1 | V14.2.1 (components up to date, free of known vulns) | fail → pass | `backend/pom.xml` (commons-text 1.10.0), Dependency-Check in CI |
| ISO 27001 | A.8.8 Management of technical vulnerabilities | not started → evidenced | SCA in CI (Dependency-Check + `npm audit`), documented upgrade path |

## Constraints (inherited)

- PowerShell host; host Java 8, so Maven runs in a JDK 21 container via
  `scripts/mvn.ps1`. Capture long Maven output via background tasks.
- Ports, seed users, Keycloak issuer pinned via `KC_HOSTNAME` — unchanged.
- Conventional Commits. Tags `07-vuln` and `07-fixed` are mandatory.
- Branch off current `main` (topics 01–06). Merge `--no-ff`, push with tags,
  following the topic-06 flow.
- Smoke checks use `127.0.0.1` (topic-06 fix for the Windows IPv6-loopback issue).

## Out of scope

- No true remote-code-execution assertion (no script engine on Java 21; adding
  Nashorn purely to demo RCE would be contrived and is rejected).
- No frontend dependency CVE is planted; `npm audit` is wired as a real gate but
  the demonstrated CVE is the backend one. If `npm audit` reports pre-existing
  advisories, they are triaged in the topic doc, not silenced.
- security-tests are not moved into CI (they require the running stack).
