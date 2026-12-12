# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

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
