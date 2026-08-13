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
