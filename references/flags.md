# Flags, defaults and best-practice checks

Flags can come from the command line, from a config file (`--config engagement.yaml` or `.json`, same keys without the leading dashes, underscores instead of hyphens) or from plain language. Command-line flags override the config file. `scripts/preflight.py` resolves them and writes `assessment/engagement.json`.

## Contents
1. Flag reference
2. Depth levels and team roster
3. Plain-language mapping
4. Best-practice checks (STOP / WARN / NOTICE)

## 1. Flag reference

### Scope and safety
| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--target` | path(s), URL(s) or one repository link, comma-separated | required | What is assessed. Paths are source code; URLs are hosted targets. A repository link (`https://github.com/o/r`, `…/tree/<ref>`, GitLab, Bitbucket, Codeberg, `git@host:o/r.git`, any https URL ending in `.git`) is cloned into `<workspace>/source/<name>` at one commit and assessed as source code; its host is not a target. |
| `--ref` | branch, tag or commit | default branch | What to clone when `--target` is a repository link (also `…/tree/<ref>` in the link). Pin a release tag or commit so the findings refer to a known version. |
| `--mode` | `local`, `hosted`, `hybrid`, `diff` | `local` | `local`: build and test a copy from source. `hosted`: test approved running systems. `hybrid`: both. `diff`: review only the change since `--base` (CI / pull requests). |
| `--base` | git ref | none | Required with `--mode diff`, e.g. `origin/main`. |
| `--allowed-hosts` | hosts, `*.domains`, CIDRs | none | Hosted targets the scope gate lets through (hosted/hybrid only). |
| `--prod-hosts` | hosts | none | Production hosts: never actively tested; read-only only with `--prod readonly`. |
| `--lab-networks` | CIDRs | `127.0.0.0/8,::1/128,172.16.0.0/12` | Networks local testing may reach. Add a range only if it is an isolated lab. |
| `--end-date` | YYYY-MM-DD | none | Last authorised day; the gate refuses actions after it. |
| `--auth-ref` | text | none | Reference of the written approval for hosted targets (letter, contract clause, email ID). Required for `hosted`/`hybrid`. |
| `--prod` | `none`, `readonly` | `none` | Whether read-only evidence collection from production is allowed. |
| `--data-residency` | `cloud`, `local-model`, `redact` | none (must be set for client code) | Where client material may be processed. |
| `--client` | text | none | Client name (used in reports and to decide ownership checks). |
| `--owner` | `ours`, `client`, `third-party` | `ours` (`third-party` for a repository link) | Who owns the code. `client`/`third-party` with local mode still needs the owner's consent reference in `--auth-ref`; for an open-source repository link the licence is used (W20). |
| `--out-of-scope` | comma-separated | none | Hosts, paths or modules never to touch. |
| `--avoid-paths` | files, folders or globs | none | Code no agent may read, search or change (another client's data, vendored code under separate review). Enforced by the gate on file tools and shell commands. |
| `--validate-auth` | flag | off | Check the test logins (`auth_check.py`), report, and stop before the assessment. Needs an `auth` block in the config. |

### Isolation (containers are optional)
| Flag | Values | Default | Meaning |
|---|---|---|---|
| `--sandbox` | `ask`, `none`, `toolbox`, `lab`, `sealed` | `ask` | How the run is isolated. `ask`: preflight checks the machine, recommends an option from who wrote the code, and the agent shows the options to the person, who chooses. `none`: tools on this machine. `toolbox`: scanners in a locked-down container that sees the code read-only (`scripts/toolbox.py`). `lab`: toolbox plus a throwaway running copy of the app for P2/P3 proof (`scripts/lab.py`, `references/labs.md`). `sealed`: the agent itself runs in the container with no internet and its AI key held by a proxy (`toolbox.py seal`). See `references/sandbox.md`. |
| `--allow-builds` | flag | off without a container, on in the toolbox | Allow steps that execute the target's own code: package installs, Gradle/Maven/MSBuild, CodeQL builds of compiled languages. Without a container they run on your machine with your rights. |
| `--unattended` | flag | auto (CI variables) | No person is present to choose. With `--sandbox ask` the run uses `toolbox` when a ready image exists, otherwise `none` with build steps off, and records the decision. |
| config `sandbox_pull` | true/false | false | Unattended runs may download the toolbox image. |
| config `sandbox_offline` | true/false | false | No network inside the toolbox: tools use the vulnerability databases already in the `vapt-squad-cache` volume. |
| config `sandbox_variant` | `slim`, `browser`, `full` | `slim` | Toolbox image variant. `full` adds CodeQL (runs only with `VAPT_ENABLE_CODEQL=1`, see sandbox.md §5), .NET, Java with Dependency-Check, cargo-deny. Sealed mode always uses the `sealed` variant. |
| config `sandbox_agent` | `claude`, `codex` | `claude` | Agent CLI started by `toolbox.py seal` in sealed mode. |
| config `sandbox_runtime` | e.g. `runsc`, `kata` | unset | Stronger OCI runtime for every container vapt-squad starts (also `VAPT_OCI_RUNTIME`); preflight stops if the engine does not offer it. |

### What to apply
| Flag | Values | Default |
|---|---|---|
| `--profile` | `gov-critical`, `gov-finance`, `fintech`, `health`, `ngo-donor`, `enterprise`, `saas`, `web-commerce`, `generic` | suggested by preflight, confirmed by user |
| `--annex` | e.g. `elections` | none; loads `profiles/annex-<name>.md` on top of the profile |
| `--stack` | `auto` or list: `django`, `odoo`, `m365-azure`, `flutter-android`, `laravel`, `dotnet`, `node`, `go`, `rust`, `java-spring`, `python-web`, `containers-iac`, `wordpress`, `generic-web` | `auto` (detected from files) |
| `--standards` | list, e.g. `asvs-l3,api-top10,masvs,pci-dss,iso27001,cis` | profile defaults |
| `--focus` | `authz`, `business-logic`, `crypto`, `mobile`, `infra`, `cloud`, `supply-chain`, `privacy`, `availability` | all relevant to depth |
| `--exclude` | same values as `--focus` | none |

### How deep
| Flag | Values | Default |
|---|---|---|
| `--depth` | `quick`, `standard`, `deep`, `assurance` | `standard` (`deep` for `gov-critical` and `fintech`) |

### Team and validation
| Flag | Values | Default |
|---|---|---|
| `--engine` | `native`, `multi-session`, `single` | `native` if the harness can spawn sub-agents, else `single` |
| `--model` | the harness/model running A00, e.g. `claude`, `codex`, `gemini`, `ollama:qwen-coder`, `lmstudio:<name>`, `vllm:<name>` | `unknown`; set it so preflight can check data residency |
| `--cross-model` | list of CLIs/models, e.g. `claude,codex,gemini` | none; required at `assurance` |
| `--validation` | `two-key`, `strict` | `two-key` (`strict` at `assurance`) |

`two-key`: every finding confirmed by a second specialist; High/Critical also reproduced by A13. `strict`: every finding, whatever its priority, reproduced by A13 from the written steps alone.

### Inputs and repeat runs
| Flag | Values | Meaning |
|---|---|---|
| `--prior` | path | Earlier findings, sealed until Phase 4, then compared (Fixed / Still present / Regressed / Not reproducible / Not tested). |
| `--retest` | path to `register.csv` | Retest only those findings against their retest criteria. |
| `--resume` | flag | Continue from `assessment/board.md`. |
| `--dry-run` | flag | Produce the plan only: roster, task cards, coverage matrix, tool gaps. No testing. |

### Fixes and CI
| Flag | Values | Default |
|---|---|---|
| `--fix` | flag | off; lets agents propose patches reviewed by `fix_review.py` (references/fixing.md) |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `none` | `high` in diff mode, else `none`; threshold for `gate.py` |

### Output
| Flag | Values | Default |
|---|---|---|
| `--report` | `exec`, `technical`, `register`, `roadmap`, `compliance`, `retest` | all |
| `--format` | `md`, `docx`, `pdf`, `xlsx` | `md,docx,xlsx` |
| `--brand` | `neutral`, `noir-gold`, `client`, or a path to a brand JSON file (`assets/brands/README.md`) | `neutral` |
| `--lang` | `en`, `fr`, `en,fr` | `en` |

## 2. Depth levels and team roster

| Depth | Purpose | Agents | Validation | Typical effort |
|---|---|---|---|---|
| `quick` | Pre-merge or sprint check | A00, A04 (code), A10 (supply chain), A07 if IaC present, A13 | two-key on High/Critical | hours |
| `standard` | Release check | quick + A01 (business logic: approval rules, limits, workflow states), A03 (web/API), A05 (crypto/identity), A11 (privacy), A06 if mobile present | two-key | 1–2 days |
| `deep` | Go-live of a sensitive system | standard + A02 (threat model), A08 (data integrity), A09 (resilience), A12 (external surface) | two-key + chained scenarios | several days |
| `assurance` | Critical systems, regulator- or court-facing | all agents, cross-model validator, evidence chain of custody | strict | 1–3 weeks equivalent |

A00 may add an agent below its depth when the stack needs it (e.g. A06 whenever there is an Android/iOS app) and records why in `decisions.md`.

## 3. Plain-language mapping

| User says | Flags |
|---|---|
| "quick check", "before I merge" | `--depth quick` |
| "full review", "before go-live", "pentest" | `--depth deep` |
| "for the regulator / auditor / court", "highest assurance" | `--depth assurance` |
| "our live system", "the server at …" | `--mode hosted` (needs `--auth-ref`) |
| "in French", "en français" | `--lang fr` |
| "both languages" | `--lang en,fr` |
| "client doesn't allow AI in the cloud" | `--data-residency local-model` |
| "anonymise what goes to the cloud" | `--data-residency redact` |
| "check if last time's issues are fixed" | `--retest <register>` |
| "just show me the plan" | `--dry-run` |
| "check this pull request / branch" | `--mode diff --base <ref>` |
| "and suggest the fixes / give us patches" | `--fix` |
| "the test window ends on …" | `--end-date` |

## 4. Best-practice checks

Preflight applies these rules. They encode practice from OWASP WSTG/ASVS, PTES, NIST SP 800-115, CREST and common rules-of-engagement standards.

### STOP: run will not proceed
| ID | Rule | Why |
|---|---|---|
| S1 | `--mode hosted` or `hybrid` without `--auth-ref` | Testing a system without the owner's written approval is unlawful in most countries and breaks every pentest standard. |
| S2 | `--prod` set to anything other than `none`/`readonly` | Active tests against production can corrupt live data or take services down. |
| S3 | A URL target while `--mode local` | Mode and targets contradict each other; fix one. |
| S4 | `--owner client` or `third-party` without `--auth-ref` (for a repository link: no open-source licence found) | Even local testing of someone else's code needs their consent; code without a licence is all rights reserved. |
| S5 | `--data-residency local-model` while the configured engine/model is a known cloud CLI | Client material would leave the approved environment. |
| S6 | No target, or target path does not exist | Nothing to assess. |
| S7 | `--mode diff` without `--base`, or the target is not a git repository | There is no change to review. |
| S8 | `--end-date` in the past or malformed | The authorisation window has closed. |
| S9 | A credential written literally in the config's `auth` block | Credentials in files end up in repositories and reports. Name environment variables instead, and rotate anything already shared. |
| S10 | `--validate-auth` without an `auth` block | There is nothing to validate. |
| S11 | `--sandbox` choice that cannot run here: no working container runtime, an image that does not match this version, `lab` for a stack without a lab template, `sealed` without its image, agent or AI credential, or a `sandbox_runtime` the engine does not offer | Choose an available option; preflight lists them. |

### WARN: needs explicit confirmation
| ID | Rule | Why |
|---|---|---|
| W1 | `--depth quick` with profile `gov-critical`, `gov-finance`, `fintech` or `health` | A quick pass skips business-logic and authorization depth, where most serious flaws in these systems sit. |
| W2 | `--engine single` without `--cross-model` | The validator shares the tester's context, so independence is weaker. The report will say so. |
| W3 | `--data-residency` not set and `--owner` is not `ours` | Client code is about to be processed with no residency decision recorded. |
| W4 | `--prod readonly` | Production is evidence; every action must be logged and hashed. |
| W5 | `--depth assurance` without `--cross-model` | Assurance claims model independence it would not have. |
| W6 | Key security tools missing for the detected stack | Those checks become coverage gaps; install them or accept the gaps. |
| W7 | `--validation two-key` at depth `assurance` | Assurance normally needs `strict`. |
| W8 | Profile chosen differs from the one suggested by detection | Severity calibration depends on the profile; confirm it is intentional. |
| W9 | Hosted/hybrid without `--allowed-hosts` or URL targets | The scope gate will block every remote host. |
| W10 | Hosted/hybrid without `--end-date` | Testing should stop when the authorisation ends. |
| W11 | `--fix` on code we do not own | The client may not want proposed patches. |
| W12 | `--lab-networks` set | Confirm the ranges are an isolated lab, not an office or client network. |
| W13 | `auth` block incomplete, or credential variables not set | Logged-in testing will fail partway; fix it and run `auth_check.py` first. |
| W14 | Fewer than two test accounts | Horizontal and vertical authorization tests need at least two accounts; otherwise they become coverage gaps. |
| W15 | An `--avoid-paths` entry matches no file | A rule that matches nothing protects nothing; check the spelling. |
| W16 | `--sandbox ask` with a person present | Show the sandbox options and recommendation from the preflight report, then rerun preflight with `--sandbox <choice>`. |
| W17 | `--sandbox toolbox` but the image is not on the machine | Pull or build it first (`scripts/toolbox.py pull`, with the person's agreement). |
| W18 | `--allow-builds` without a container | Build steps run the target's own code on this machine with your rights. |
| W19 | `--sandbox none` on client or third-party code | Hidden instructions in code you did not write are stopped only by guardrails, not by isolation. |
| W20 | Repository link with an open-source licence and no `--auth-ref` | Consent is taken from the licence, which covers a local copy only. Confirm local-only testing and private disclosure to the maintainers. |

### NOTICE: informational
- Standards added automatically by the profile.
- Agents added because of detected stacks (e.g. A06 for a Flutter app).
- Tools found and their versions.
- Languages that will be produced.
