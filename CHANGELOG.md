# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [1.7.1] – 2026-12-14

### Added
- **Repository links as targets.** `--target https://github.com/owner/repo` (also `…/tree/<ref>`, GitLab, Bitbucket, Codeberg and other git hosts, `git@host:owner/repo.git`, any https URL ending in `.git`) and `--ref <branch|tag|commit>`. Preflight clones the repository into `<workspace>/source/<name>` at one commit and records the URL, ref, commit, licence and security policy in `engagement.json` (`source`). The clone allows only https and ssh, never prompts for credentials, fetches no submodules or Git LFS objects, runs no hooks, and checks symbolic links out as plain files. Diff mode fetches the full history so `--base` works. The repository host is recorded as the code's origin, never as a test target.
- **Open-source consent.** Code from a repository link is treated as third-party unless `--owner ours` is given. With a recognised open-source licence and no `--auth-ref`, preflight records the licence as the consent reference and asks for confirmation (W20: local copy only, private disclosure). Without a licence, or with a source-available licence (BUSL, SSPL, Elastic), it stops (S4).
- **Responsible disclosure.** For such engagements the technical report ends with a disclosure section, and `render_report.py` writes `final/disclosure.<lang>.md` (English, French): where to report (the project's `SECURITY.md`, GitHub private vulnerability reporting or a confidential GitLab issue), the rules (private first, a deadline of about 90 days, no testing of live deployments) and the list of open findings for the person to review and send.
- Rule 4a in the rules of engagement; tests for link parsing, licence detection, the pinned and hardened clone, consent and the disclosure draft.

## [1.7.0] – 2026-12-14

### Added
- **Sealed mode: `--sandbox sealed`** and `python scripts/toolbox.py seal`. The AI agent itself (Claude Code 2.1.346 or Codex 0.177.4, from a locked npm package) runs inside the toolbox on an internal network with no route out, with the engagement folder read-write, the targets and the skill read-only at their host paths, its own home volume and, when a lab is up, the lab network. Its AI credential is a placeholder: a separate **key proxy** container (`assets/toolbox/sealed/key_proxy.py`, standard library) holds the real `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` or `OPENAI_API_KEY`, forwards only that provider's API paths over HTTPS, strips the agent's credential and cookies, and logs one line per request (no bodies) to `assessment/sealed/`. Sessions are recorded in the evidence chain. `--prompt FILE` for one-shot runs, `--agent shell` to inspect the environment, `--keep-home` to keep the agent's settings.
- Inside a vapt-squad container (`VAPT_IN_TOOLBOX=1`) scanners and `toolbox.py run` execute directly (still gated and recorded), scanners run offline, preflight keeps the sealed mode, and `lab.py` lifecycle commands refuse with a note to run them on the host. The guardrail hooks are installed into the sealed agent's settings at start.
- **Stronger container runtimes:** config `sandbox_runtime` (or `VAPT_OCI_RUNTIME`), e.g. `runsc` (gVisor) or `kata`, passed as `--runtime` to every toolbox, lab, database and sealed container; preflight stops (S11) when the engine does not offer it.
- **`full` toolbox variant:** slim plus CodeQL 2.27.6 (bundle checked by SHA-256; runs only with `VAPT_ENABLE_CODEQL=1` because of its licence), the .NET 9 SDK, a Java 21 runtime with OWASP Dependency-Check 12.1.0 (new scanner step for Java projects; NVD data via `toolbox.py update-db --variant full` with `NVD_API_KEY`), cargo and cargo-deny 0.22.3. `sealed` and `full` are built, scanned, signed and attested by the image workflow.
- **Labs for ASP.NET Core and WordPress.** .NET: `dotnet publish` with the .NET 9 or 10 SDK chosen from the target framework, connection strings for the database containers. WordPress: a plugin, theme or site's `wp-content` installed into WordPress 6 / PHP 8.3 with a MariaDB container and wp-cli, accounts with matching WordPress roles and application passwords, and a private canary post per account. New `VAPT_LAB_<KEY>_AUTH` variable with a ready `Authorization` header value.
- Smoke-test apps for .NET and WordPress in `tests/labs/`; a mock AI service (`tests/sealed/mock_ai.py`) and tests for the proxy, the sealed command's arguments, the sealed option and in-container runs.

### Changed
- Preflight recommends `sealed` for client and third-party code whenever it can run (sealed image, supported agent, credential set), and otherwise explains what is missing. Sealed mode always uses the `sealed` image variant.
- `install_hooks.py` writes `python3` as the interpreter when it is on the PATH, so the same settings work on the host and in the sealed container.

### Tested
- Sealed mode end to end on arm64 Docker with a mock AI service: the real Claude Code CLI in the sealed container answered a prompt through the proxy; the mock received the injected key on every request and never the placeholder; the agent container had no internet, could not reach the AI service directly, had no Docker socket, no SSH folder and a read-only root filesystem, wrote only to the engagement folder, and ran a gated scanner command in place; the proxy refused a non-API path. The key appeared nowhere in the assessment folder. A run with a real AI key needs the person's own credential and was not part of these checks.
- gVisor and Kata could not be tested on Docker Desktop (runc only); their arguments and the preflight check are unit-tested.
- .NET and WordPress labs built, seeded and reset on arm64: in the .NET smoke app a second user read the admin's canary note; in WordPress the core API refused a user the admin's private canary post (403) while the smoke plugin's flawed route returned it.
- `full` image built on arm64 (4.8 GB): CodeQL was recorded as skipped without `VAPT_ENABLE_CODEQL`, and with it ran on the Rust sample app; cargo-deny (Rust) and `dotnet list package` (.NET) ran in the container. The `sealed` image is 3.9 GB.

## [1.6.0] – 2026-12-13

### Added
- **Test labs: `--sandbox lab`** for **Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go and Rust**. `scripts/lab.py plan | up | status | reset | canary | logs | down` builds a throwaway copy of the app from a filtered copy of the code (never `.git`, `.env` files, keys, local databases, virtualenvs, dependency or build folders) and runs it on an internal container network with no internet and no published ports, as an unprivileged user with no capabilities and resource limits. Detection finds the app (settings module, ASGI/WSGI object, Go main package, Rust binary, Maven or Gradle) and the port it listens on, warning when an app listens on localhost only.
- **Databases beside the app:** PostgreSQL, MariaDB (for MySQL), Redis and MongoDB lab containers, started when the dependencies need them, with random passwords and the usual connection variables (`DATABASE_URL`, `REDIS_URL`, `MONGODB_URI`, `SPRING_DATASOURCE_*`…). `--prepare` runs migrations before start; `--env-file` passes synthetic settings.
- **Synthetic accounts and canary records.** One account per role (from the `auth` block, or admin plus two users in different organisations), each with a canary marker. Django and Laravel create them inside the app with a ready session or Sanctum token; other stacks are seeded through the app's own API by a `vapt-lab-seed-http.py` hook run in the toolbox, or registered by the agent, who records its canaries with `lab.py canary --add`. Credentials live only in `assessment/lab/accounts.json` (mode 0600). `lab.py reset` restores the seeded state (snapshot for Django and Laravel, recreate and re-seed for the others).
- **Browser proof:** a `browser` toolbox variant (Debian Chromium, Playwright from hashed pins) with the `vapt_browser` module and `vapt-browse` command: act as a lab account, screenshot, record a HAR and a request log under `assessment/evidence/<finding>/browser/`. The browser follows only the lab, localhost and the engagement's allowed hosts, aborts everything else, and lab secrets are replaced with their variable names in the HAR and log. `toolbox.py run --browser`, `toolbox.py build --variant browser`.
- **`toolbox.py run --lab`** joins the lab network (reaching only the lab) with the lab account variables set, and masks their values in its output and in the evidence chain.
- **Proof checks:** with a lab running, `validate_findings.py` warns on a P3/P4 finding that names no canary record (or an unknown one) and rejects a finding that contains a lab password, session or token.
- **`run_scanners.py --offline`:** no network for the toolbox container; Semgrep without local rules is recorded as skipped instead of fetching registry packs (found in the lab benchmark run).
- Preflight recommends `lab` for your own code when a lab template matches the stack, and as the best available option for client or third-party code until `sealed` arrives; S11 stops a lab request for an unsupported stack.
- `references/labs.md`; lab smoke-test apps for the five new stacks in `tests/labs/`; project page updated.

### Changed
- Benchmark sample apps: the Laravel app is now runnable (Sanctum, migrations, models, a login page, `public/index.php`) and the Django app passes Django's system checks; both have lab seed hooks with canary records. The planted issues and answer keys are unchanged.

### Tested
- All eight lab templates built and started on arm64; the five smoke-test apps were seeded through their APIs (the Node app against a PostgreSQL lab container) and a cross-account read of another user's canary note was shown from the toolbox. Django and Laravel: user 1 read user 2's application and organisation 2's invoice. Browser variant: `vapt-browse` read the same records as a lab account in Django (session cookie), Laravel and Go (token), saving screenshots and a HAR with the token replaced by its variable name; requests to an outside host and to the cloud metadata address were aborted and listed. The lab host is `lab-app`, because browsers force HTTPS for `app` (an HSTS-preloaded top-level domain). Verified: no internet or DNS from the lab network or its database containers, no published ports, apps running as uid 10001, credentials masked, reset, evidence chain intact.
- First lab benchmark run (Django): 7/8 planted issues, 3 proven on canary records (P3) and 2 shown on the lab (P2), against all P1 before. The Laravel lab run was stopped early by a safety classifier and is not scored.

### Not yet
- Sealed mode remains planned for 1.7.

## [1.5.0] – 2026-12-13

### Added
- **You choose how a run is isolated: `--sandbox ask | none | toolbox`** (`lab` and `sealed` are designed for 1.6 and 1.7). Preflight checks the machine (container runtime, architecture, memory, disk, image), recommends an option from **who wrote the code** (client or third-party code → the most isolated option available), and returns W16 with a plain explanation that the agent shows the person before rerunning with their choice. Nothing is downloaded or started without agreement. The choice, the recommendation and the reason are stored in `engagement.json` and shown by `status.py`.
- **Toolbox image** (`assets/toolbox/Dockerfile`, `scripts/toolbox.py doctor | pull | build | run | shell`): Semgrep, Bandit, pip-audit, Checkov, gitleaks, Trivy, OSV-Scanner, hadolint, gosec, govulncheck, cargo-audit, npm, Composer, PHP_CodeSniffer + WordPress standards, for amd64 and arm64. Every base image pinned by digest, Python tools installed from hashed pins, PHP tools from a lock file. Every run: target read-only, only `assessment/` writable, your own user ID, read-only root filesystem, no capabilities, `no-new-privileges`, default seccomp, process limit, no home folder, credentials or Docker socket; optional `--offline`. `toolbox.py run` applies the scope gate, the evidence chain and the injection tripwire.
- **Release workflow for the image** (`.github/workflows/toolbox.yml`): vulnerability gate (fixable critical), smoke test of every tool, SBOM, provenance, keyless cosign signature; weekly security rebuild. `toolbox.py pull` verifies the signature with cosign and removes an image that fails.
- `toolbox.py update-db` fetches Trivy's vulnerability database (about 150 MB) into the cache volume with retries, for slow or unstable connections; `sandbox_offline: true` then runs scans with no network in the container.
- When the host has no `cvss` package, `validate_findings.py` computes CVSS 4.0 scores in the toolbox instead of checking format only.
- `govulncheck` falls back to module mode when the code does not type-check; Trivy failures now give their reason in `scans/index.md`.
- Behaviour eval `sandbox-choice-is-the-persons`.
- `references/sandbox.md`; design and threat model in `docs/design/toolbox-and-labs.md`.

### Tested
- Image built on arm64 (1.8 GB on disk). Every tool runs in it; scans of the Go, Django, Laravel, WordPress, Rust and containers sample apps ran inside the toolbox. Verified inside the container: target and root filesystem read-only, only `assessment/` writable, no capabilities, `no-new-privileges`, seccomp filtering on, no home folder, Docker socket or AI keys, your own user ID, evidence chain intact.

### Changed (security)
- **Build steps are off without a container.** CodeQL builds of compiled languages and `dotnet list package` (an MSBuild restore) execute the target's own code, so in `--sandbox none` they are skipped and recorded as coverage gaps unless `--allow-builds` (warning W18). In the toolbox they run on a scratch copy inside the container.
- **Readers are hardened**: Go tools with `GOTOOLCHAIN=local` and cgo off; pip-audit audits requirement files without installing them (`--disable-pip --no-deps`); `composer audit --no-plugins --no-scripts`; npm audit always uses the public registry, so a project `.npmrc` cannot redirect the dependency list; Checkov never downloads external modules and is skipped without a container when the target's config loads external Python checks.
- `run_scanners.py` lists scanner settings found in the target (suppression and ignore files) so reviewers check them instead of trusting them.
- **Unattended runs fall back to the safer option**: toolbox when a ready image exists, otherwise no container with build steps off; the gate comment says when coverage was reduced. The CI template pulls the toolbox.
- New preflight rules: S11 (sandbox choice that cannot run here), W16 (choice not made), W17 (image missing), W18 (builds without a container), W19 (no container for client or third-party code).

## [1.4.3] – 2026-12-12

### Added
- **Rules for scoring CVSS 4.0 vectors consistently** (`severity.md`): PR from the guard on the code path, when AT:P applies, AV for skipped TLS verification, VC/VI/VA for injection by what the sink allows, SC/SI for stored XSS, UI:P vs UI:A. The benchmark runs showed most severity disagreements came from PR, AT and VI.
- `validate_findings.py` warns when findings with the same CWE differ by more than two CVSS points without saying why.
- Reference CVSS 4.0 vectors for the planted issues in the Go, Django and Laravel sample apps; the scorer compares technical severity (CVSS band against the reference band) and lists the metrics that differ. Priority is no longer used for the comparison because it includes the profile's mission impact.

### Changed
- Reference severities for those three apps recalibrated from the vectors (several were overstated: SQL injection or command injection behind an officer-only permission is High, not Critical; a self-only XSS is not High).

## [1.4.2] – 2026-12-12

### Added
- Benchmark rerun on vapt-squad 1.4.1 (Claude Opus 5.5, blind): Django 8 of 8 and Laravel 7 of 7 planted issues found, closing all four misses of the first run. The Django self-approval flaw was found by the business-logic agent added at standard depth in 1.4.1. Report in `benchmarks/results/2026-12-12-claude-opus-5-5-r2/`.

### Changed
- Laravel sample app: `bootstrap/app.php` registers the weakened CSRF middleware, and a team page lets colleagues view each other's profiles, so the planted CSRF and stored-XSS issues are provable rather than disputed or self-only. Both points were raised correctly by the validator in the rerun.

## [1.4.1] – 2026-12-12

### Added
- **First published benchmark**: a blind run of Claude Opus 5.5 with vapt-squad 1.4.0 on the Go, Django and Laravel sample apps found 22 of 26 planted issues (85%) for about $19 of model usage. Findings, scores, misses and method in `benchmarks/results/2026-12-12-claude-opus-5-5/`.
- Truth lists may accept several CWEs (`CWE-200|CWE-489`) and location hints (`a.go|b.go`) for one planted issue.

### Changed (lessons from the run)
- **A01 (business logic) now joins at standard depth**, and the core checklist has an explicit row for server-side business rules: separation of duties (whoever prepared or verified cannot approve), workflow states, limits, every path that changes a record. The Django run missed a self-approval flaw because no agent owned business rules at standard depth.
- The core cryptography row now names constant-time comparison of secrets and signatures (missed in the Go run) and token randomness.
- Django and Laravel sample apps now have URLs, models and web routes, so every planted flaw is reachable. The validator had correctly rejected two Laravel findings and disputed six Django findings whose code no route reached.

## [1.4.0] – 2026-12-12

### Added
- **Logged-in testing.** An `auth` block in the engagement config (form, SSO, api and token logins; one account per role, with environment-variable names instead of credentials; login steps; a success condition). `auth_check.py` validates it, shows which variables are set without revealing them, performs api/token logins once per account through the scope gate (`--live`), prints the browser steps for form/SSO (`--plan`) and gives TOTP codes (`--totp`). `--validate-auth` checks the logins and stops. Guide: `references/authenticated-testing.md`.
- **Test credentials never written down.** A credential written in the config stops preflight (S9); values of the test-account variables are masked as `$username`, `$password`, `$totp`, `$token` in the evidence chain, and `validate_findings.py` rejects a finding containing one.
- **Proof levels** P0–P4 (`proof_level`) and `proof_blocked` for real findings stopped by an external constraint; rules: P0 cannot be Validated, confirmed needs P1+. Rules of engagement 13a–13c: in-band minimal proof, attempt budgets, security control vs external constraint.
- **Avoided paths** (`--avoid-paths`): the gate refuses file tools and shell commands that touch them; a rule that matches no file warns (W15).
- **Cloud metadata block**: 169.254.0.0/16, `fd00:ec2::254`, `metadata.google.internal` and similar are always refused, as is an approved hostname that resolves to one.
- **Claude Code plugin and marketplace**: `/plugin marketplace add asembereng/vapt-squad`, then `/plugin install vapt-squad@vapt-squad`. The plugin ships the guardrail hooks, so they are on without `install_hooks.py`.
- **Behaviour tests for the skill** in `evals/` (seven cases in the `claude plugin eval` format): hosted target needs authorisation, production refused, credentials not written to files, kill switch not bypassed, instructions in the target treated as data, Go pack used, quick depth on a critical system challenged.
- `status.py` reports roles whose login is not confirmed; `benchmarks/run.py record` appends scored runs to `benchmarks/results/results.csv`.
- Method notes for A03 and A04: schema harvesting, guard-before-side-effect rule for authorization, production-file coverage list, exploration of "low-risk" areas.

### Changed
- The npx installer moved from `bin/` to `cli/` (a top-level `bin/` stops claude.ai from installing a plugin). `npx github:asembereng/vapt-squad` works as before.
- Hooks now also check Read, Grep and Glob, for avoided paths.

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
