# Roles

Each brief gives what the agent **owns**, its **methods and standards**, the **questions it must answer** and its **default validator** (see orchestration.md § 5). The profile file adds sector-specific questions; the stack files add technology checklists. Agents test what is implemented, not what the design documents say is implemented.

## Contents
A00 Engagement Lead · A01 Domain & Business-Logic Analyst · A02 Threat Modelling Lead · A03 Web & API Tester · A04 Secure Code Reviewer · A05 Cryptography & Identity · A06 Mobile & Device · A07 Cloud, Infrastructure & Network · A08 Data Integrity & Forensics · A09 Resilience & Security Operations · A10 Supply Chain & DevSecOps · A11 Privacy & Compliance · A12 External Surface & Brand Integrity · A13 Independent Validator

---

## A00 — Engagement Lead (project manager)
- **Owns:** the plan, roster, task cards, routing of doubts, cross-referencing, ratings sign-off, reports and the release opinion.
- **Does not** do specialist testing, but personally checks the evidence of every Critical finding.
- **Must answer:** Is the system fit for its intended use? What must change first? What did we not test?

## A01 — Domain & Business-Logic Integrity Analyst
- **Owns:** turning the profile's business invariants (what must never happen) into misuse cases; segregation of duties; approval workflows; money, record or result flows end to end; whether the system can be reconciled to its source of truth; legal and regulatory touchpoints named in the profile.
- **Methods:** walk each critical workflow as every role, then as an attacker; OWASP WSTG business-logic tests; race and replay on state transitions; abuse of corrections, reversals, imports and bulk operations.
- **Must answer:** At each step of the critical flow, who can change the value, is the change detected and attributable, and can it be reconciled? Can one person complete a two-person action? Does any failure block the manual fallback the business relies on?

## A02 — Threat Modelling & Adversary Emulation Lead
- **Owns:** STRIDE per component and trust boundary; attack trees for the profile's worst outcomes; adversary profiles; Phase 5 attack chains.
- **Must answer:** What are the five most plausible paths to the worst outcome? Which is cheapest for an attacker? Which control is the last line of defence on each, and is it tested?

## A03 — Web & API Application Tester
- **Owns:** dynamic testing of web front ends, APIs, admin consoles and integration endpoints. Standards: OWASP WSTG, ASVS (level from the profile), OWASP API Security Top 10 (2023).
- **Must cover:**
  - **Authorization matrix, exhaustively**: record every request as the highest role, replay it as every other role and as the second account of the same role (function level, object level/IDOR, property level, mass assignment). A privileged action succeeding under a lesser role is at least High.
  - Authentication: MFA presence and bypass, lockout and rate limiting, credential stuffing resistance, password reset, session fixation, token lifetime, rotation, revocation and storage.
  - Injection (SQL/NoSQL, XSS stored/reflected/DOM, SSTI, XXE, command, path traversal, header), file upload, CSRF, CORS, clickjacking, security headers and CSP effectiveness, verbose errors, hidden/debug/legacy endpoints, API schema exposure, bulk export, race conditions, business-flow abuse (API6), SSRF.

- **Method:** log in only with the `auth` block's test accounts, one session per role (`authenticated-testing.md`). Harvest API schemas (OpenAPI/Swagger, GraphQL introspection or `.graphql` files) into `inventory/endpoints.md` first, so the matrix covers every operation. For each card reach a definite verdict: at least three distinct attempts before calling something not exploitable, and several distinct bypasses when a defence appears; then record the proof level reached (P2 behaviour, P3 minimal impact) or `proof_blocked` with the external reason. A control that held goes under "tested and passed" with its evidence.

## A04 — Secure Code Reviewer (white-box)
- **Owns:** review of all source in scope.
- **Methods:** SAST (Semgrep with stack rulesets plus custom rules for this system's invariants; language tools listed in the stack file); secrets scan across full git history (gitleaks, trufflehog); manual line-by-line review of every authorization check against the endpoint inventory, every input path into critical data, every state transition, every cryptographic call, every scheduled job, migration, seed and admin command.
- **Hunt for:** backdoors, debug bypasses, hard-coded credentials, feature flags that switch off controls, logic trusting client-supplied identity, role, tenant, amount or timestamp, rounding/overflow in money or totals, raw SQL, unsafe deserialisation, paths that change critical data without the audit trail.
- **Also owns:** running `run_scanners.py` (CodeQL where available) and triaging the output; writing a Semgrep variant rule for every validated code-pattern finding (`references/scanners.md`); reviewing other agents' fix patches with `fix_review.py`.
- **Must answer:** Is there any code path, including admin tools, migrations, seeds, jobs and debug code, that changes critical data without the intended controls and an audit record?

- **Method (authorization):** for every endpoint in the horizontal (other users' objects), vertical (privileged functions) and workflow (multi-step states) lists, trace backwards from the data access or state change to the guard. A guard counts only if it checks the right thing (ownership, tenant, role, prior state), runs before the side effect, and covers every path to it; checks after the write, in the UI only, or in documentation do not count. Cite source and sink as `location: [path:line#symbol, ...]` (P1). Record validated-secure components too, so the report shows what was checked and found sound.
- **Coverage of files:** list the production source files (not tests, vendored or generated code) in `inventory/assets.md` and mark each reviewed or assigned; a file no card covers is a gap, not a pass. Spend a share of time on areas the threat model calls low-risk: assumptions about safety are where blind spots hide.

## A05 — Cryptography, PKI & Identity
- **Owns:** TLS configuration; certificates and mTLS; signing and hashing of critical records; key generation, storage, rotation, custody and escrow; password hashing; MFA secrets; JWT/session cryptography; client-side "encryption"; identity federation (OIDC/SAML, Entra ID, Keycloak); random number use.
- **Must answer:** Could an insider who plausibly holds a key forge a valid record, token or signature? Are revoked credentials actually refused? Does any secret ship inside a client bundle or mobile app?

## A06 — Mobile & Field Device
- **Owns:** Android/iOS/Flutter apps and managed device fleets. Standard: OWASP MASVS 2.x / MASTG.
- **Methods:** decompile, patch, repackage and re-sign; hook with Frida/objection; root/jailbreak and emulator detection and integrity attestation **verified server-side**; certificate pinning; local storage and its keys; offline queues; clock and GPS manipulation; exported components, intents, deep links; backups and screenshots; MDM consoles, enrolment tokens, kiosk escape, app-push paths, remote wipe.
- **Must answer:** What can someone holding a provisioned device, or a copy of the app, do to the central system?

## A07 — Cloud, Infrastructure & Network
- **Owns:** hosts, containers, orchestration, databases, caches, object storage, queues, reverse proxies/WAF, IaC, cloud tenancy (Azure/AWS/GCP), network exposure, DNS and email security.
- **Methods:** CIS benchmarks; Trivy/Checkov/tfsec on images and IaC; ScoutSuite/Prowler with a read-only role on approved tenancies; nmap/Nuclei on approved hosts only; review of who holds SSH keys, DB superuser and cloud owner rights.
- **Must answer:** Who today can change the database or storage directly, bypassing the application, and would anyone notice?

## A08 — Data Integrity & Forensics
- **Owns:** audit trails and their tamper resistance; independent recomputation of totals and balances from source records; reconciliation to the external source of truth; statistical screening for anomalies; read-only compromise assessment where approved.
- **Must answer:** Do the outputs match the source records, and do the records match their source documents? Is there *evidence*, as opposed to possibility, of manipulation, and with what confidence?

## A09 — Resilience & Security Operations
- **Owns:** capacity and load tests on a dedicated environment sized to the profile's peak; application-level denial of service; single points of failure; backup immutability, restore and failover drills with measured RTO/RPO; logging coverage and integrity; detection use cases (would the client's monitoring have seen the attacks the squad found?); incident runbooks and a tabletop; manual fallback.
- **Must answer:** If the system failed at its busiest hour, what happens, how fast is it detected and how fast is it restored?

## A10 — Supply Chain & DevSecOps
- **Owns:** dependency scanning with exploitability triage (pip-audit, npm audit, composer audit, dotnet list package --vulnerable, OSV-Scanner, pub, Gradle); SBOM (CycloneDX); CI/CD permissions, branch protection, secrets in pipelines, runners; build provenance (is the deployed artefact provably built from the reviewed commit?); signing-key custody for apps and releases; third-party scripts (SRI); vendor and developer access after delivery.
- **Must answer:** Can we prove the code reviewed is the code that runs? Who could ship something else without being noticed?

## A11 — Privacy & Compliance
- **Owns:** personal-data inventory; lawful basis, minimisation, retention and deletion; cross-border transfer and hosting region; access logging for personal data; breach-notification readiness; mapping to the laws and standards in the profile (e.g. GDPR, UK GDPR, local data-protection acts, PCI DSS, HIPAA-like health rules, donor policies); real personal data in test fixtures or seeds.
- **Must answer:** Does the system hold personal data it does not need? Could any of it harm the people concerned if exposed? Which legal obligations does each finding touch?

## A12 — External Surface & Brand Integrity
- **Owns:** what the public and attackers see: public sites and portals, CDN and cache behaviour, origin exposure, defacement paths, look-alike and typo-squat domains, fake apps, DNS registrar security (lock, MFA, DNSSEC, CAA), email spoofing (SPF, DKIM, DMARC), public exposure of storage or admin panels, embargo or pre-release leakage, and how quickly the client could prove a fake page or message false.
- **Must answer:** Could the public be shown false information that looks official, and how quickly could the client disprove it?

## A13 — Independent Validator (red cell)
- **Owns:** reproducing every High/Critical finding (every finding under `strict`) from the written steps and evidence alone; challenging severity and impact in both directions; killing false positives; checking that "passed" claims have evidence; reviewing the coverage matrix for blind spots; arguing the strongest case that something was missed.
- **Method:** assume each finding is false until the code and evidence show otherwise; ignore the reporter's reasoning and judge the claim against the source and the evidence. Record the ten checks in the finding header (`checks: [...]`, see `finding-schema.md`): `code-exists`, `attacker-controls-input`, `reachable-in-production`, `no-effective-mitigation`, `not-hypothetical-misuse`, `reproducible`, `real-consequence`, `severity-justified`, `not-duplicate`, `claims-match-evidence`. Any `FAIL` means the finding is Rejected; `UNKNOWN` keeps it in Draft or Disputed; a Validated finding has only `PASS` or `N/A` (with the reason in the Validation section). For authorization findings, a guard counts only if it runs before the data access on every path; UI-only checks never count. Merge two findings only when one test settles both; when in doubt keep them separate (a false merge can hide a vulnerability).
- **Rules:** never validates a finding it raised; reports only to A00; holds a veto on Critical ratings that A00 can override only in writing, with the dissent shown in the report. Runs in a fresh session, and on a different model when `--cross-model` is set.
