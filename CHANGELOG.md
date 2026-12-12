# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [1.3.0] – 2026-12-12

### Added
- Six technology packs: **Go** (net/http, Gin, Echo, Fiber, gRPC), **Rust** (Axum, Actix, Rocket, Tonic, Tauri), **Java/Kotlin server** (Spring Boot and Security, Jakarta, Quarkus, Micronaut), **Python web** (FastAPI, Flask, Starlette), **containers and IaC** (Docker, Compose, Kubernetes, Helm, Terraform, CI pipelines) and **WordPress/WooCommerce**. 14 packs in total.
- Detection, tool checks and scanner runs for the new packs: gosec, govulncheck, cargo-audit, cargo-deny, OWASP Dependency-Check, `trivy config`, phpcs (WordPress security sniffs), Semgrep rule packs, and CodeQL for Go and Rust.
- A deliberately vulnerable **sample app for every pack** with its planted issues (123 in total) under `benchmarks/`, plus `benchmarks/run.py` (`list`, `check`, `prepare`, `score`). Repository only: not shipped with the skill.
- **Invented code locations are rejected**: `validate_findings.py` checks that every `location` (`path:line`, `path:start-end`, optional `#symbol`) exists in the target.
- **Validator checklist**: ten checks recorded in each finding (`checks:`); a failed check means Rejected, and nothing is Validated with an open question.
- **Severity reasoning** (four questions, the "no consequence" floor, rising burden of proof, choose the lower band when in doubt) and **writing rules** (titles name the defect and location, no hedging, test credentials as placeholders); the validator warns on hedged or impact-led titles.
- `status.py` (`--json`): one snapshot with complete / incomplete (with reasons) / stopped / expired.
- SARIF results carry stable `partialFingerprints`, so code scanning tracks the same issue across runs; the SARIF tool version follows the skill version.
- 16 CWEs added to the crosswalk, including a memory-safety family (CWE-119, -125, -787, -416).
- `doctor` reports missing tools per technology.

### Changed
- `gate.py` never reports an incomplete assessment as a pass: undecided coverage items, open doubts, unvalidated findings or an active kill switch fail the gate (exit 2) unless `--on-incomplete warn` (the default in diff mode).
- Container, Kubernetes, Terraform and CI checks moved from `generic-web` to the new `containers-iac` pack; `generic-web` now covers web servers, hosts and network services. A07 joins when containers, IaC or cloud configuration are actually present.
- `benchmark_score.py` credits each finding once when it matches only by CWE family, and reports exact severity agreement as well as within one band.
- GitHub Actions pinned to commit SHAs, checkout without persisted credentials, and signed build-provenance attestations for release assets.
- Contribution guide: step-by-step template for new stack packs; the tests fail if a pack lacks its checklist, detection or sample app.

## [1.2.0] – 2026-12-12
### Added
- Open-source release under the MIT licence.
- `npx` installer (`bin/vapt-squad.js`): `install`, `uninstall`, `doctor`, `where`; per-agent and per-project installs; optional Claude Code hooks. Works with `npx github:asembereng/vapt-squad` and the Agent Skills CLI (`npx skills add asembereng/vapt-squad`).
- File-based report brands (`assets/brands/`): `neutral` (default), `noir-gold`, or any brand JSON.
- Release workflow that attaches a `.skill` package to every GitHub release and can publish to npm.
- CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, issue and pull-request templates.
### Changed
- Author: Asembereng. Default report brand is `neutral`.

## [1.1.0] – 2026-12-12
### Added
- Enforced guardrails: scope gate with lab-network fence, end date and production read-only rule; kill switch; tamper-evident evidence hash chain with credential redaction; prompt-injection tripwire. Claude Code hooks and a guarded runner for other harnesses.
- `run_scanners.py` (Semgrep, CodeQL, Bandit, gitleaks, Trivy, OSV-Scanner, pip-audit, npm/composer/dotnet audits, Checkov, hadolint), offline-safe.
- Variant analysis with per-finding Semgrep rules.
- CWE crosswalk to OWASP Top 10 2021, ASVS 4.0.3, ISO/IEC 27001:2022, PCI DSS 4.0 and MITRE ATT&CK.
- Schema-validated JSON and SARIF 2.1.0 export.
- `--mode diff` for pull requests with `gate.py`, PR comment and a GitHub Actions template.
- `--fix` with `fix_review.py` in a throwaway git worktree.
- Benchmark scorer and guide; JSON Schemas; automated tests and CI.

## [1.0.0] – 2026-12-12
### Added
- Initial multi-agent VAPT skill: engagement lead plus 13 specialist roles and an independent validator, flags with best-practice preflight checks, 9 sector profiles and an elections annex, 8 technology packs, EN/FR reports (Markdown, Word, PDF), Excel register, evidence hashing, redaction for data residency, multi-session launcher for cross-model validation.
