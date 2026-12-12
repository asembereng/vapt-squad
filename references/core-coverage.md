# Core coverage checklist

Applies to every engagement. `init_workspace.py` copies these items, plus the chosen profile's and each detected stack's, into `coverage-matrix.md`. Items outside the depth's roster still appear and must be marked Gap (with reason) or N/A.

## Mandatory coverage
- [ ] Endpoint inventory reconciled between code and runtime traffic
- [ ] Authorization matrix: every endpoint × every role, plus a second account of the same role (function, object and property level)
- [ ] Authentication: MFA for privileged roles, lockout/rate limiting, password reset, session/token lifetime and revocation
- [ ] Business rules enforced on the server for every path that changes a record (API, forms, admin, bulk actions, jobs): separation of duties (whoever prepared or verified cannot approve), workflow states checked before each transition, amounts and limits re-validated, done concurrently-safe
- [ ] Input handling: injection classes, file upload, deserialisation, SSRF
- [ ] Browser security: CSRF, CORS, CSP and security headers, clickjacking
- [ ] Secrets: none in code, history, images, client bundles or mobile apps
- [ ] Cryptography: TLS configuration, password hashing, key storage and rotation, randomness for tokens, secrets and signatures compared in constant time
- [ ] Audit logging of security-relevant and business-critical actions, and its tamper resistance
- [ ] Error handling: no stack traces, versions or internal details exposed
- [ ] Dependencies scanned with exploitability triage; SBOM produced
- [ ] CI/CD: branch protection, pipeline secrets, build provenance
- [ ] Infrastructure configuration: containers, databases, caches, storage, admin consoles not exposed, default credentials removed
- [ ] Backups: exist, are protected from tampering, restore tested
- [ ] Personal data inventory, minimisation and retention
- [ ] Test and seed data contain no real personal data or live credentials
- [ ] Prompt-injection or embedded instructions in data/documents checked (systems that process text with AI or show it to staff)
- [ ] Scanner output triaged: SAST (CodeQL where supported, Semgrep), secrets, dependencies, IaC/containers
- [ ] Variant analysis run for every validated code-pattern finding
- [ ] Evidence chain intact and injection log reviewed
