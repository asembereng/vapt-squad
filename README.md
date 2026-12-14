# vapt-squad

**An independent, multi-agent security assessment (VAPT) team for your AI coding agent.**
A lead agent plans the engagement and coordinates up to 13 specialists; an independent validator, optionally running on a different AI model, must reproduce every serious finding before it counts. You get an auditable, client-ready result: executive and technical reports in English and French, a findings register, SARIF for GitHub code scanning and a retest plan.

[![tests](https://github.com/asembereng/vapt-squad/actions/workflows/ci.yml/badge.svg)](https://github.com/asembereng/vapt-squad/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/asembereng/vapt-squad?sort=semver)](https://github.com/asembereng/vapt-squad/releases)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-SKILL.md-black)](https://agentskills.io)

**Project page: <https://asembereng.github.io/vapt-squad/>**

Works in **Claude Code, OpenAI Codex, Gemini CLI, OpenCode, Cursor, GitHub Copilot** and other tools that read the open Agent Skills format, with cloud or self-hosted models.

> **Authorised use only.** Assess systems you own or have written permission to test. See [Responsible use](#responsible-use).

---

## Contents
[Why vapt-squad](#why-vapt-squad) · [Install](#install) · [Quick start](#quick-start) · [How it works](#how-it-works) · [Guardrails](#guardrails) · [Outputs](#outputs) · [Options](#options) · [Comparison](#how-it-compares) · [Requirements](#requirements) · [Development](#development) · [Roadmap](#roadmap) · [Contributing](#contributing) · [License](#license)

## Why vapt-squad

Most AI security tools are hacking assistants: they find and prove bugs. vapt-squad is built as an **assurance engagement**, the kind a client, auditor or regulator can rely on:

- **A team, not a single agent.** An engagement lead (A00) runs 13 specialists (web/API, white-box code, crypto and identity, mobile and devices, cloud and infrastructure, data integrity and forensics, resilience, supply chain, privacy, external surface, business logic, threat modelling) and an independent validator (A13).
- **Findings are checked by a second agent**, and High/Critical ones are reproduced by the validator, optionally **on a different model** (Claude ↔ Codex ↔ Gemini).
- **Guardrails are enforced in code**: scope gate, kill switch, tamper-evident evidence chain and prompt-injection tripwire on every action.
- **Severity that understands the mission**: CVSS 4.0 plus a sector "mission impact" rating (payroll, payments, elections, health, SaaS tenancy…), so a CVSS-7 flaw that lets one person approve their own payments is rated Critical.
- **Honest reporting**: every finding says whether it is a *vulnerability* or *evidence of exploitation*; production is treated as evidence; untested areas are listed as gaps, never shown as passed.
- **Recommendations you can act on**: the exact fix for your stack (Go, Rust, Java/Spring, Python, Django, Node, Laravel, WordPress, .NET, Odoo, Flutter/Android, Microsoft 365/Azure, containers and IaC), a workaround, effort, owner, deadline and the retest that proves it.
- **Bilingual, branded deliverables**: English and French reports in Markdown, Word and PDF; Excel register; JSON and SARIF.

## Install

**npx (recommended)**: installs into every agent found on your machine:
```bash
npx github:asembereng/vapt-squad install            # user-wide, detected agents
npx github:asembereng/vapt-squad install --project  # this repository only (.claude/.agents/.gemini)
npx github:asembereng/vapt-squad install --agent claude,codex --hooks   # + Claude Code guardrail hooks
npx github:asembereng/vapt-squad doctor             # check Python, packages and scanners
```

**Claude Code plugin** (includes the guardrail hooks, so the scope gate and evidence chain are on without extra setup):
```text
/plugin install vapt-squad --marketplace asembereng/vapt-squad
```
On older Claude Code versions: `/plugin marketplace add asembereng/vapt-squad`, then `/plugin install vapt-squad@vapt-squad`. The hooks need `python3` on the PATH and do nothing outside an engagement folder.

**Agent Skills CLI**:
```bash
npx skills add asembereng/vapt-squad
```

**Manual**: download `vapt-squad.skill` from the [latest release](https://github.com/asembereng/vapt-squad/releases), unzip it into your tool's skills folder, or clone this repository there.

| Tool | User-wide folder | Project folder |
|---|---|---|
| Claude Code | `~/.claude/skills/` | `.claude/skills/` |
| OpenAI Codex | `~/.codex/skills/` | `.agents/skills/` |
| Gemini CLI | `~/.gemini/skills/` | `.gemini/skills/` |
| OpenCode | `~/.config/opencode/skills/` | `.agents/skills/` |
| Cursor | `~/.cursor/skills/` | `.agents/skills/` |
| GitHub Copilot | – | `.github/skills/` |

Folder conventions change; `npx github:asembereng/vapt-squad where` prints the paths the installer uses.

## Quick start

Ask your agent in plain language or with flags:

```text
Run a security assessment of this repo before go-live. It's a payroll SaaS; report in English and French.

/vapt-squad ./src --profile fintech --depth deep --lang en,fr
/vapt-squad ./src --dry-run                                   # plan, team and test list only
/vapt-squad . --mode diff --base origin/main                  # review a pull request
/vapt-squad https://github.com/owner/project/tree/v2.4.0 --sandbox sealed   # an open-source project
```

The lead agent runs a **preflight** that resolves your options, detects the stack and applies best-practice checks: it **stops** on, for example, hosted testing without an authorisation reference, and **asks you to confirm** risky choices such as a quick scan of a payments system. It also **asks how you want the run isolated** (next section). Then it builds the workspace, runs the team and renders the reports in `assessment/final/`.

**Open-source projects:** give a repository link and the skill clones it at one commit (a tag, branch or commit you choose) into the workspace, safely: no submodules, no LFS, symbolic links as plain files. It treats the code as third-party, takes consent from its open-source licence (it stops if there is none), never touches the project's websites or anyone's deployment, and adds a responsible-disclosure section and a private report draft (`final/disclosure.<lang>.md`) pointing at the project's security policy.

## Containers are optional

You choose how the run is isolated. Preflight checks your machine and recommends an option based on who wrote the code:

| `--sandbox` | What happens |
|---|---|
| `none` | Tools installed on your machine run directly. Steps that would run the target's own code (package installs, builds) stay **off** unless you pass `--allow-builds`. |
| `toolbox` | Every scanner runs in a signed, locked-down container that sees the code read-only and none of your files or credentials (about 1.8 GB on disk, amd64 and arm64). Same results on every machine. |
| `lab` | Toolbox plus a **throwaway running copy of the app** (Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go, Rust, ASP.NET Core, WordPress) with its databases (PostgreSQL, MariaDB, Redis, MongoDB), on a network with no internet, with one synthetic account per role and canary records, so findings are proven on a copy and impact is shown only on canary data. Optional headless browser for proof in web pages. `python scripts/lab.py up`; [references/labs.md](references/labs.md). |
| `sealed` | **The AI agent itself runs in the container** (Claude Code or Codex), with no internet and none of your files or credentials. Its only way out is a small proxy container that holds your AI key and reaches only the AI service's API. For code you did not write. `python scripts/toolbox.py seal`. |

```bash
python scripts/toolbox.py doctor      # what your machine can do
python scripts/toolbox.py pull        # download and verify the image (cosign)
```

Variants: `slim`, `browser`, `sealed`, and `full` (adds CodeQL, .NET, Java with Dependency-Check, cargo-deny). On Linux, set `sandbox_runtime: runsc` (gVisor) or `kata` to run every container under a stronger runtime.

Nothing is downloaded or started without your agreement; in CI the run falls back to the safer option and says so. Details: [references/sandbox.md](references/sandbox.md).

## How it works

```mermaid
flowchart LR
  P[Preflight<br/>STOP / WARN / NOTICE] --> W[Workspace<br/>board, coverage matrix]
  W --> D[Discovery<br/>code + runtime inventories]
  D --> T[Threat model<br/>STRIDE, attack trees]
  T --> S[Scanners<br/>Semgrep, CodeQL, secrets, SCA, IaC]
  S --> A[Specialists test<br/>in parallel waves]
  A --> V[Validation<br/>second agent + A13,<br/>variant analysis]
  V --> C[Attack chains<br/>sector scenarios]
  C --> R[Rating + fixes<br/>CVSS 4.0 + mission impact]
  R --> O[Reports EN/FR<br/>register, SARIF, retest plan]
```

- **Coordination through files**, not one tool's sub-agent feature: task board, findings, evidence and DOUBT tickets live in `assessment/`, so a run can pause, resume and be audited.
- **Three engines**: native sub-agents; one CLI session per role (`scripts/launch_sessions.py`), which allows a different model per role; or a single agent switching roles, with the validator in a fresh session.
- **"When in doubt, pass it on"**: an unsure agent raises a DOUBT ticket that the lead routes to the right specialist; unresolved disagreement is shown in the report.
- **Depth levels**: `quick` (pre-merge), `standard` (release), `deep` (go-live of a sensitive system), `assurance` (regulator- or court-facing, cross-model, chain of custody).
- **9 sector profiles**: `gov-critical` (+ elections annex), `gov-finance`, `fintech`, `health`, `ngo-donor`, `enterprise`, `saas`, `web-commerce`, `generic`. Each defines worst outcomes, mission-impact levels, business invariants, adversaries, standards, a mandatory coverage checklist and attack scenarios.
- **14 technology packs** with checklists and fix patterns: Go, Rust, Java/Kotlin (Spring, Quarkus, Micronaut), Python web (FastAPI, Flask), Django, Node/TypeScript, Laravel, WordPress/WooCommerce, .NET, Odoo, Flutter/Android, Microsoft 365/Entra/Azure, containers/Kubernetes/Terraform/CI pipelines, and web servers and hosts.
- **A vulnerable sample app per pack** (123 planted issues) to measure what the squad finds on each stack, with each model and engine ([benchmarks/](benchmarks/README.md)). First blind run, Claude Opus 5.5 on Go, Django and Laravel: **22 of 26 planted issues found** for about $19 ([results and misses](benchmarks/results/2026-12-12-claude-opus-5-5/README.md)); after the fixes in 1.4.1, the Django and Laravel rerun found **15 of 15** ([rerun](benchmarks/results/2026-12-12-claude-opus-5-5-r2/README.md)).
- **Logged-in testing** with one test account per role, login checks before the long run, TOTP codes, and credentials that never appear in files, evidence or reports ([guide](references/authenticated-testing.md)).
- **Proof levels** from P0 (suspected) to P4 (chain demonstrated) on every validated finding.
- **Checks against AI mistakes**: invented file and line references are rejected, the validator records a ten-point checklist per finding, and the CI gate never reports an incomplete assessment as a pass.

## Guardrails

Enforced on every agent action ([details](references/guardrails.md)):

| Control | Effect |
|---|---|
| Scope gate | Blocks hosts outside the engagement, active tools against production, actions after the end date |
| Lab-network fence | Local runs reach only loopback, containers and declared lab ranges, never your office or client LAN by accident |
| Kill switch | `guard.py kill` stops all network and write actions at once |
| Evidence chain | Every action logged with secrets redacted, hash-chained; any edit or deletion is detectable |
| Injection tripwire | Target content that tries to instruct the agents is flagged, logged and never obeyed |

Claude Code enforces them through hooks (`install --hooks` or `scripts/install_hooks.py`). In Codex, Gemini CLI and OpenCode, agents run network commands through `scripts/guard.py run`.

## Outputs

| File | For |
|---|---|
| `exec.<lang>.report.md/.docx` | Management: opinion (ready / conditional / not ready), key risks, heat map, roadmap, limits |
| `technical.<lang>.report.md/.docx` | Engineers and auditors: every finding with evidence, fix, workaround, retest; attack chains; coverage; compliance map |
| `register.csv/.xlsx` | Remediation tracking, with indicative OWASP / ASVS / ISO 27001:2022 / PCI DSS 4.0 / MITRE ATT&CK columns |
| `findings.json`, `findings.sarif` | Integrations and GitHub code scanning |
| `retest-plan.<lang>.md` | Whoever retests |
| `evidence-manifest.txt`, `evidence/_chain/` | Audit trail |

## Options

The most used flags (full list in [references/flags.md](references/flags.md)):

| Flag | Values | Default |
|---|---|---|
| `--profile` | sector profile | suggested from the code, then confirmed |
| `--depth` | `quick`, `standard`, `deep`, `assurance` | by profile |
| `--mode` | `local`, `hosted`, `hybrid`, `diff` | `local` |
| `--auth-ref` | written authorisation reference | required for hosted/hybrid or client code |
| `--allowed-hosts`, `--prod-hosts`, `--end-date` | scope for the gate | none |
| `--engine`, `--cross-model` | `native`/`multi-session`/`single`; e.g. `claude,codex,gemini` | `native` |
| `--data-residency` | `cloud`, `local-model`, `redact` | `cloud` for your own code |
| `--fix` | propose patches, reviewed in a throwaway worktree | off |
| `--sandbox`, `--allow-builds` | `ask`/`none`/`toolbox`; allow build steps without a container | `ask`; builds off without a container |
| `--lang`, `--format`, `--brand` | `en,fr`; `md,docx,pdf,xlsx`; `neutral`, `noir-gold`, or your brand JSON | `en`; `md,docx,xlsx`; `neutral` |

**Pull requests**: `--mode diff` runs a change-scoped review with a pass/fail gate, a PR comment and SARIF upload; a ready workflow is in [`assets/ci/`](assets/ci/github-actions-vapt.yml).

**Local models**: when a client forbids cloud AI, run on a self-hosted model, or use `--data-residency redact` so only anonymised findings reach a cloud model ([guide](references/local-models.md)).

## How it compares

Based on each project's public README or listing as of December 2026 (Shannon: also its source and prompts). Corrections welcome via issues.

| | vapt-squad | [Shannon](https://github.com/KeygraphHQ/shannon) | [Strix](https://github.com/usestrix/strix) | [PentAGI](https://github.com/vxcontrol/pentagi) | [SecSkills](https://github.com/trilwu/secskills) | [Trail of Bits skills](https://github.com/trailofbits/skills) | [pentest-skills](https://github.com/ahmdobeidat/pentest-skills) |
|---|---|---|---|---|---|---|---|
| Form | Skill | Tool | Tool | Tool | Plugin | Plugins | Skills + hooks |
| Lead agent + specialist team | ✅ 14 roles | ✅ | ✅ | ✅ | ◐ sub-agents | – | – |
| Independent validator | ✅ | ◐ proof by exploit | ◐ PoC | – | – | – | ◐ |
| Validator on a different model | ✅ | – | – | – | – | – | – |
| Runs in several agent tools | ✅ | n/a | n/a | n/a | Claude Code | Claude Code, Codex | Claude Code |
| Self-hosted models | ✅ + redaction mode | – | ✅ | ✅ | – | – | – |
| Guardrails enforced per action | ✅ | – | – | – | – | – | ✅ |
| Tamper-evident evidence chain | ✅ | – | – | – | – | – | ✅ |
| White-box code review | ✅ | ✅ | ✅ | – | ◐ | ✅ CodeQL | – |
| Exploits proven in a sandbox | ◐ minimal safe proof | ✅ | ✅ | ✅ | ◐ | – | ✅ |
| Automated logins (browser, 2FA) | ◐ checked logins, TOTP, per-role accounts; browser via the agent's tool | ✅ | ✅ | – | – | – | – |
| Sector profiles + mission impact | ✅ | – | – | – | – | – | – |
| "Vulnerability vs exploitation" + production-as-evidence | ✅ | – | – | – | – | – | ◐ |
| No-silent-gaps coverage matrix | ✅ | – | – | – | – | – | – |
| CVSS 4.0, checked automatically | ✅ | – | – | – | – | – | ◐ |
| Compliance mapping (OWASP, ASVS, ISO, PCI, ATT&CK) | ✅ indicative | – | ◐ | – | ◐ ATT&CK | – | – |
| Variant analysis | ✅ | – | – | – | – | ✅ | – |
| Fix patches + fix review | ✅ | – | ✅ auto-fix | – | – | ✅ fix review | – |
| CI / pull-request gate + SARIF | ✅ | ✅ | ✅ | ◐ API | – | ✅ SARIF | – |
| Incomplete run never reported as clean | ✅ | ✅ | – | – | – | – | – |
| Rejects invented file/line references | ✅ | ✅ | – | – | – | – | – |
| Technology packs (checklists + fixes) | ✅ 14 | – | – | – | ◐ | ◐ | – |
| Vulnerable sample app per pack | ✅ 14 (123 issues), results published | – | – | – | – | – | – |
| Published benchmark on a real app | – (roadmap) | ✅ | ◐ | – | – | – | – |
| Multilingual reports (EN/FR), Word/Excel | ✅ | – | – | – | – | – | – |
| Licence | MIT | AGPL-3.0 | Apache-2.0 | MIT | MIT | CC BY-SA 4.0 | MIT |

✅ yes · ◐ partial · – not documented / not offered

**When to choose something else.** If you want an autonomous tool that drives a browser, logs in and proves exploits end to end in a sandbox, look at Shannon or Strix. For deep CodeQL-driven code audits and smart contracts, Trail of Bits' skills are the reference. For offensive tradecraft (Active Directory, red teaming), SecSkills. vapt-squad aims at a different job: an independent, auditable assessment with team validation, mission-aware severity and client-ready reporting, and it can sit alongside those tools.

## Requirements

- An agent tool that reads `SKILL.md` (see [Install](#install)).
- **Python 3.9+** for the scripts (standard library only).
- Optional, recommended: `pip install python-docx openpyxl cvss jsonschema pyyaml` (Word, Excel, CVSS checks, schema validation, YAML config).
- Optional scanners, used when present (missing ones become coverage gaps): Semgrep, CodeQL, Bandit, gitleaks, Trivy, OSV-Scanner, pip-audit, Checkov, hadolint, plus stack tools. `npx github:asembereng/vapt-squad doctor` shows what is installed. Or skip installing them: with Docker or Podman, the **toolbox image** carries them all (`python scripts/toolbox.py doctor`).
- Node 18+ only for the `npx` installer.

## Project layout

```
SKILL.md                 entry point read by the agent
references/              rules of engagement, flags, orchestration, roles, severity, reporting,
                         guardrails, scanners, fixing, CI mode, benchmarking, French terms,
                         sector profiles/, stack packs/
scripts/                 preflight, workspace, guardrails (guard.py, hooks/), scanners, variants,
                         validation, coverage, hashes, register, reports, exports, gate,
                         fix review, benchmark, redaction, multi-session launcher, installers
schemas/                 JSON Schemas for findings and engagements
assets/                  report templates (EN/FR), brands, CWE crosswalk, CI template, benchmark key,
                         toolbox/ (Dockerfile and hashed pins of the optional scanner image)
cli/vapt-squad.js        npx installer
.claude-plugin/, hooks/  Claude Code plugin manifest, marketplace entry and guardrail hooks
evals/                   behaviour tests for the skill (claude plugin eval format)
benchmarks/              vulnerable sample app per pack + planted-issue lists (repository only, not installed)
tests/                   automated tests
```

## Development

```bash
git clone https://github.com/asembereng/vapt-squad && cd vapt-squad
python -m unittest discover -s tests -v
```
CI runs the tests on Python 3.9, 3.11 and 3.12, with and without the optional packages. Tagging `vX.Y.Z` builds a release with the `.skill` package and checksums, and publishes to npm when configured. Measure changes with the benchmark kit ([references/benchmarking.md](references/benchmarking.md)).

## Roadmap

- More lab templates (Ruby on Rails, Odoo) and automatic seeding for more frameworks; Gemini CLI in sealed mode.
- Published benchmark results on OWASP Juice Shop, crAPI and seeded business-logic apps.
- Benchmark runs on the remaining sample apps, with other models and the multi-session engine, and on a real open-source application scored against its later security fixes.
- More stack packs (Ruby on Rails, Kotlin/Swift native mobile, AWS/GCP, data stores, GraphQL, LLM applications, SAP), more report languages.

## Responsible use

vapt-squad is a defensive tool for **authorised** assessments. Local testing is the default; hosted targets need a written authorisation reference and an end date; production is read-only evidence; every action is logged. You are responsible for complying with the law and your engagement terms. The guardrails reduce risk but are not a network firewall; restrict outbound traffic at network level for hosted or high-assurance work. As with any skill, read `SKILL.md` and the scripts before installing.

## Contributing

Issues and pull requests are welcome: sector profiles, stack packs, crosswalk entries, fixes and benchmark results. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities in vapt-squad privately: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Asembereng

Built on open standards: OWASP WSTG/ASVS/MASVS and Top 10, FIRST CVSS v4.0, MITRE ATT&CK, CWE, SARIF and the Agent Skills format.
