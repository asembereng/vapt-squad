# Design: toolbox image, test labs and sealed mode

Status: 1.5, 1.6 and 1.7 implemented (see `references/sandbox.md` and `references/labs.md`) · Comments welcome in issues.

## 1. Why

The benchmark runs (`benchmarks/results/`) showed three limits of running the skill on an ordinary machine:

1. **No scanners installed.** Every tool became a coverage gap; the agents reviewed all code by eye.
2. **Nothing running.** Every finding stopped at proof level P1 (traced in code). None reached P2 (behaviour observed) or P3 (impact shown with minimal data).
3. **Scores computed by the model.** Agents chose correct CVSS vectors but miscalculated three scores when the `cvss` package was missing.

Goals:
- The same complete, pinned toolset for every user, on Linux, macOS and Windows (WSL2), on amd64 and arm64.
- A safe way to run the application under test, so findings can be proven on a throwaway copy, never on a live system.
- Scores and other mechanical results always computed by scripts.
- Optional isolation of the agent itself when reviewing untrusted code.

Non-goals:
- Replacing the skill's workflow, guardrails or reports. Containers are an execution layer underneath them.
- Requiring containers. Without a container runtime the skill keeps working as today; missing tools stay coverage gaps.
- Testing production or third-party systems from the lab. Labs only run copies built from source.

## 2. Overview

```mermaid
flowchart LR
    A[Agent in its usual tool<br/>Claude Code, Codex, Gemini CLI...] -->|toolbox run| T[Toolbox container<br/>scanners, browser, CVSS, reports]
    A -->|lab up / seed / reset| L
    T -->|internal lab network only| L[Lab: app copy + database<br/>synthetic data, test accounts]
    S[(Target source<br/>read-only)] --> T
    S -->|build| L
    W[(Workspace<br/>assessment/)] <--> T
    G[Scope gate + evidence chain] -.applies to.-> A
    G -.applies to.-> T
```

Three components, each usable on its own:

| Component | What it is | Release |
|---|---|---|
| **Toolbox** | One image with the scanners the technology packs name and the CVSS calculator (`slim`; the browser comes with labs). Agents call tools through `toolbox run`. | 1.5 |
| **Labs** | Compose templates that build and run the target app with a database, seed synthetic data and create the test accounts from the `auth` block, on an internal network. | 1.6 |
| **Sealed mode** | The agent itself runs inside the toolbox, with outbound traffic limited to the model API. For untrusted or client code. | 1.7 |

## 2a. Choosing how to run: always the user's decision

Containers are **optional**. The person running the skill chooses, after a short explanation, and nothing is downloaded or started without their agreement.

### The flag
`--sandbox ask | none | toolbox | lab | sealed` (config key `sandbox`). Default: `ask`.

| Option | What happens | Needs | Effect on results |
|---|---|---|---|
| `none` | Runs as today on the user's machine with whatever tools are installed | Python 3.9+ | Missing tools become coverage gaps; findings usually stop at P1 (traced in code) |
| `toolbox` | Scanners, browser and CVSS calculator run in the toolbox container; the app is not run | Docker or Podman; about 1.6 GB download | Full scanner coverage and computed scores; findings still mostly P1 |
| `lab` | Toolbox plus a throwaway copy of the app with fake data and test accounts, on an internal network | As above, plus 1–3 GB for the app and database images, and an app that can be built from source | Findings can be proven (P2/P3) on the copy; never touches a live system |
| `sealed` | Like `lab`, and the agent itself runs inside the container with internet limited to the AI service | As above; the agent CLI must support running in a container | Same results as `lab`; best protection when reviewing code you do not trust |

### What the user sees (`ask`)
Preflight checks the machine first: container runtime, architecture, free disk and memory, whether images are already downloaded, and whether the app looks buildable. It then shows only the options that will work, with a recommendation and the reason, for example:

> **How should this assessment run?**
> Your machine has Docker 29 (arm64), 57 GB free disk and 8 GB for containers. The target is a Django app with a Dockerfile, so it can be run in a lab.
>
> 1. **Lab (recommended)**: tools in a container, plus a throwaway copy of the app with fake data, so findings can be proven safely. Downloads about 3 GB the first time.
> 2. **Toolbox only**: all scanners in a container, but the app is not run; findings are traced in the code, not demonstrated. Downloads about 1.6 GB.
> 3. **No containers**: uses the 2 tools installed here; 11 checks become coverage gaps.
> 4. **Sealed**: like the lab, with the agent itself isolated. Best for code you did not write. Downloads about 3 GB.
>
> Options not available here are listed with the reason (for example "Sealed: not supported by this agent tool yet").

The recommendation is driven by **who wrote the code**, then by what the machine can do:

| Code | Recommended | Why |
|---|---|---|
| Third-party, client, downloaded, or a pull request from a fork (`--owner client` or `third-party`) | `sealed` + lab | Hidden instructions in the code can only be contained by isolating the agent itself (see §2b) |
| The user's own team, live proof wanted | `lab` | Proof on a throwaway copy; the agent stays in the user's normal tool with its permission prompts |
| The user's own team, quick static check | `toolbox`, or `none` with builds off | Scanners contained; nothing runs |
| No container runtime | `none` with builds off | With a one-line pointer to installing Docker or Podman |

If the recommended option is not available, the prompt says what is lost by the next best one. The person can always override; the choice and the recommendation are both recorded.

### Builds are off without a container
Some steps execute the target's own code: `npm install` and other package scripts, Gradle and Maven plugins, `pip install` of a source package, `composer install` scripts, CodeQL builds of compiled languages. In `none` mode these are **skipped by default** and recorded as coverage gaps; `--allow-builds` turns them on after a warning. Tools that only read source and lockfiles (Semgrep, gitleaks, Bandit, pip-audit on requirements, cargo-audit, govulncheck in source mode, Trivy filesystem scan) run as normal.

### Unattended runs and CI
No question is asked, and nobody is watching permission prompts, so the fallback must be the safer one. If the flag or config says `ask`:
- **Container runtime present and image already pulled, or pulling allowed by config:** `toolbox`.
- **Otherwise:** `none` with builds off; static analysis only.

Either way the decision goes into `decisions.md` and the report, and `gate.py` adds a warning when the run used `none`. Pull requests from forks are untrusted code: the CI templates set `toolbox` (or `sealed` where supported) explicitly and never run the target's build steps on the runner itself.

### Recorded in the report
The chosen mode, the tool and image versions, and (for labs) the parity statement appear in the technical report's "How this was tested" section, so a reader knows whether findings were demonstrated or traced, and why.

## 2b. Threat model

What the containers are for, in order of importance:

1. **Hidden instructions in the code under test.** A comment, README, test or fixture tells the agent to run a script or send data somewhere. The hooks and injection tripwire are guardrails the agent works within, not a boundary. Only running the agent in an isolated process (`sealed`) keeps its tools away from the user's SSH keys, cloud credentials and browser sessions.
2. **Build steps that execute the target's code** (see "Builds are off without a container"). In `none` mode these would run on the host with the user's rights before any AI is involved.
3. **Testing the wrong system.** Covered by the scope gate; labs make it close to impossible because the target is a throwaway copy on an internal network.
4. **Data leaving the machine.** Open internet from wherever the target's code runs turns an injected instruction into a breach. Labs have none; sealed mode allows only the AI service, through the host proxy (§7).

| | Hidden instructions | Build scripts | Wrong system | Data leaving | Effectiveness |
|---|---|---|---|---|---|
| `none` | Hooks only | Skipped by default | Scope gate | Open | Depends on installed tools |
| `toolbox` | Hooks only | Contained | Scope gate | Contained for tools | Same tools every run, so results can be repeated |
| `lab` | Hooks only | Contained | Very strong | Lab has no internet | Best: P2/P3 proof on a running copy |
| `sealed` | **Contained** | Contained | Very strong | AI service only | Same as `lab` |

Limits stated in the documentation:
- **Containers share the host kernel.** On Linux a kernel bug can allow escape; Docker Desktop on macOS and Windows already adds a VM. For high-assurance work (for example election systems) an optional stronger runtime is supported: gVisor (`runsc`) or a microVM runtime (Kata, Firecracker), selected with `--runtime`.
- **The Docker or Podman socket is never mounted** into any container.

## 3. Toolbox image

### Base
`debian:13-slim` (trixie), pinned by digest, built for `linux/amd64` and `linux/arm64`. Chosen for long security support, glibc compatibility with every scanner, and Playwright support. Fallback: `ubuntu:24.04` if a tool requires it.

### Variants

| | `slim` (target ≤ 1.6 GB; 1.5.0 measures 1.8 GB on disk) | `full` (target ≤ 4.5 GB) |
|---|---|---|
| Runtime | Python 3.13 (venvs), Node and npm from Debian, PHP + Composer, git, jq | + Java 21, .NET SDK |
| Code | Semgrep CE (engine), Bandit, gosec, PHP_CodeSniffer + WordPress standards | + CodeQL CLI (**off by default**, licence switch) |
| Dependencies and secrets | Trivy, OSV-Scanner, gitleaks, pip-audit, govulncheck + Go toolchain, cargo-audit, `npm audit`, `composer audit` (cargo-deny needs cargo, so it moves to `full`) | + OWASP Dependency-Check, `dotnet list package --vulnerable` |
| Infrastructure | Checkov, hadolint | + kube-linter |
| Browser and proof | curl (Playwright + Chromium arrive with labs in 1.6, when proof needs them) | – |
| Scoring and reports | `cvss`, python-docx, openpyxl, pyyaml, jsonschema | – |
| Offline data | – (downloaded on first use when allowed) | Trivy DB, OSV database snapshot, Dependency-Check data, refreshed each release |

Built in stages: Go and Rust tools are compiled in builder stages and copied as static binaries, so compilers stay out of the final image except the Go toolchain that govulncheck needs.

### Licences
- Everything bundled must allow redistribution; `THIRD_PARTY_NOTICES.md` lists each tool, version and licence.
- **Semgrep registry rules** are not bundled (their licence forbids it). The image ships Semgrep and vapt-squad's own rules; registry rules download on first use when the network allows.
- **CodeQL** is included only in `full` and disabled by default; enabling it (`VAPT_ENABLE_CODEQL=1`) prints the licence notice (free for open-source code; closed-source use needs GitHub Advanced Security).
- Tokens for WPScan or NVD come from the user's environment, never the image.

### Hardening
- Runs directly as the host user (`--user $(id -u):$(id -g)`), so files written to the workspace belong to the user and nothing starts as root; the image's own user (UID 10001) is used when no host UID applies. Works with rootless Podman.
- Read-only root filesystem with a writable `/tmp` and workspace mount, `--cap-drop ALL`, `no-new-privileges`, no Docker socket.
- **Default seccomp profile stays on.** Chromium's own internal sandbox is what would need it off; instead Chromium runs with `--no-sandbox` inside a container that is already non-root, cap-dropped and no-new-privileges. If that proves unreliable on some hosts, a custom seccomp profile allows only the extra calls Chromium needs, never `seccomp=unconfined` for the whole container.
- The target is mounted read-only at `/target`, with small writable overlays (for example `/target/.vapt-tmp`, `/target/node_modules/.cache`) for tools that insist on writing next to the code. The workspace is mounted read-write at `/ws`.
- **Git worktrees:** when the target is a worktree, its shared git directory is also mounted read-only, so `git` commands work inside the container.
- **Custom hostnames:** entries from the host's `/etc/hosts` that the engagement scope names are passed with `--add-host`; everything else stays blocked by the scope gate.
- **Image compatibility label:** `io.vapt-squad.protocol=<n>`; `toolbox.py` refuses an image whose protocol does not match the skill and says which tag to pull.

## 4. How the skill uses the toolbox

New script `scripts/toolbox.py` (and `npx vapt-squad toolbox` wrapping it):

| Command | Does |
|---|---|
| `toolbox doctor` | Finds a runtime (Docker, Podman, nerdctl), checks architecture, memory and disk, reports whether the image is present |
| `toolbox pull [--variant slim\|full]` | Pulls the image matching the skill version and verifies its signature |
| `toolbox run --workspace <ws> -- <command>` | Runs a command inside the toolbox with `/target` (read-only) and `/ws` mounted; output goes through the evidence chain like `guard.py run` |
| `toolbox shell` | Interactive shell for a person (not for agents) |
| `--keep-container` | Debug option on `run` and `lab up`: leaves the container for inspection instead of removing it |

Integration points:
- `preflight.py` reports `toolbox: available / not available` and lists tools as present when the toolbox has them (no more coverage gaps for missing scanners).
- `run_scanners.py` runs each tool inside the toolbox when it is available, otherwise on the host as today.
- `validate_findings.py` recomputes CVSS scores inside the toolbox when the host lacks the `cvss` package. Separately, a small standard-library CVSS 4.0 calculator in `scripts/` would remove the dependency entirely (subject to the licence of the reference implementation it is ported from).
- The scope gate sees `toolbox run` commands and applies the same rules; the lab network is added to the engagement's lab networks automatically.

## 5. Labs

### Templates
`assets/labs/<stack>/`: `compose.yaml`, `Dockerfile.lab` (when the app has none), `seed/` and `README.md`. First wave by how widely the stacks are used: **Node/Express, Django, FastAPI/Flask, Laravel, Spring Boot, Go**. Second wave: WordPress, .NET, Rails, Odoo.

If the target repository has its own Dockerfile or compose file, the lab uses it and only adds the database, seed and network settings. The skill writes a **parity statement** listing what differs from production (versions, configuration, data).

### Commands (`scripts/lab.py`)

| Command | Does |
|---|---|
| `lab plan` | Detects the stack, chooses a template or the app's own files, shows what will run |
| `lab up` | Builds and starts the app and database on network `vapt-lab-<id>` |
| `lab seed` | Loads synthetic data and creates the test accounts from the `auth` block (credentials passed as runtime secrets, never baked in) |
| `lab snapshot` / `lab reset` | Database snapshot before destructive tests and restore afterwards (rules of engagement, rule 10) |
| `lab status` / `lab down` | Health and teardown (volumes removed by default) |

### Network rules
- The lab network is `internal`: the app and database cannot reach the internet.
- Only the toolbox joins it. No ports are published to the host by default; `--expose` publishes on `127.0.0.1` only, for a person to look at the app.
- The lab subnet is written into `engagement.json`, so the scope gate allows it and nothing else.

### Seed data
Generated, never copied from production. Each role in the `auth` block gets two accounts (for horizontal tests), and each account owns distinct canary records (for example an invoice numbered `CANARY-CLERK2-0001`). Proof of cross-account access then shows a canary, never real data.

## 6. Proof with the lab

With a lab running, agents can raise findings to:
- **P2:** the request and response showing the behaviour (a bypassed check, an error, a difference between roles).
- **P3:** the minimal impact: one canary record of another account, one synthetic value changed, a harmless command such as `id` (never a shell left running).

Proof scripts are saved in `evidence/F-###/` and run through `toolbox run`, so they are logged in the evidence chain. The benchmark sample apps double as lab targets, so the benchmarks can measure P2/P3 rates as well as recall.

## 7. Sealed mode (1.7, shipped)

As built: the proxy is a second container (on its own egress network and the sealed internal network) rather than a host process, so it works the same on Linux, macOS and WSL 2; Gemini CLI is not supported yet. Operating details are in `references/sandbox.md` §7.

The agent CLI runs inside the toolbox (`toolbox seal --agent claude|codex`) with the guardrail hooks pre-installed. The user's home directory, SSH keys and cloud credentials are never mounted. A prompt injection hidden in the target can then reach only the workspace and the lab.

**The AI key never enters the container.** If it did, injected code could read it, and the one allowed connection would give it somewhere to use it. Instead:
- The sealed container sits on an internal network with no route out.
- Its only exit is a small proxy that `toolbox seal` starts on the host side. The proxy allows the AI service's address and nothing else (optionally package registries, off by default), and adds the API key or session token to each request itself.
- The container holds no credential worth stealing, and has exactly one place to send anything; the proxy logs each request's size and destination to the evidence chain, so unusual volume is visible.

This also solves domain allowlisting, which Docker's network settings cannot do cleanly on their own. Agent CLIs that cannot be pointed at a proxy for their API traffic are listed as "sealed: not supported yet" in the choice prompt rather than run with the key inside.

## 7a. Comparison with Shannon

[Shannon](https://github.com/KeygraphHQ/shannon) (reviewed at commit ccd96a2) also runs in containers; the designs share hygiene but differ in basics.

| | Shannon | vapt-squad |
|---|---|---|
| Containers required | Yes, always (plus a Temporal server) | No: the person chooses after an explanation |
| Where the agent runs | Inside the container | On the host by default; inside in `sealed` |
| App under test | User runs it; Shannon attacks the address given (`host.docker.internal`) | Lab builds a throwaway copy with synthetic data and test accounts |
| Internet from the container | Open | Lab: none. Sealed: AI service only, via host proxy |
| AI key | In the container | Held by the host proxy, never in the container |
| Scanners in the image | None (AI review only) | Full set per technology pack |
| seccomp | Off for the whole container (for Chromium) | On; Chromium runs without its own sandbox |
| User | Starts as root, switches to host UID | Starts as host UID (`--user`) |
| Code mount | Read-only with writable overlays | Same |
| Metadata block | At preflight | At preflight and on every action |
| Images | Docker Hub, signed, SBOM | GHCR, signed, SBOM, Trivy gate |

Borrowed from Shannon: writable overlays on the read-only code mount, git worktree mounts, custom hostname forwarding, an image compatibility label, `--keep-container`, and a note that Windows antivirus may flag proof scripts.

## 8. Building and publishing

- GitHub Actions builds both variants for both architectures on every release tag and weekly (security updates), with an SBOM, signed provenance, a cosign signature and a Trivy scan of the image that blocks release on fixable critical vulnerabilities.
- Published to `ghcr.io/asembereng/vapt-squad-toolbox:<skill-version>-slim` and `-full`; `latest` is not used by the scripts.
- Requires GitHub Actions on the repository. Images are never built and pushed from a personal machine.

## 9. Testing

- Image smoke tests: each tool runs `--version` and one scan of a fixture.
- Lab tests: each template brings up its benchmark sample app, seeds it, logs in with every test account and tears down.
- End-to-end: `run_scanners.py` inside the toolbox against the sample apps; `validate_findings.py` recomputes scores inside the toolbox.
- Behaviour evals: new cases for "uses the lab, never the live URL" and "proof uses canary data".

## 10. Phases

| Release | Scope |
|---|---|
| **1.5** (shipped) | `--sandbox` choice prompt and recommendation rules; builds off by default in `none`; safer unattended fallback; toolbox `slim` (amd64 + arm64), `toolbox.py`, preflight and scanner integration, CVSS recomputed by script, CI build and signing |
| **1.6** (shipped) | Labs for Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go and Rust (`scripts/lab.py`, `references/labs.md`) with PostgreSQL, MariaDB, Redis and MongoDB lab containers; synthetic accounts with sessions or tokens; canary records; in-app and HTTP seed hooks; reset; P2/P3 proof workflow with canary checks in the validator; lab credentials masked; `browser` toolbox variant with a scope-limited, redacting Playwright helper |
| **1.7** (shipped) | Sealed mode with a key-proxy container (Claude Code, Codex); optional gVisor/Kata runtime (`sandbox_runtime`); `full` variant (CodeQL behind a licence switch, .NET, Java with Dependency-Check, cargo-deny); labs for ASP.NET Core and WordPress |

## 11. Risks and open questions

- **Image size and pull time** on slow connections: keep `slim` lean; measure every release.
- **arm64 availability** of every tool: check each before including it; anything without arm64 goes to `full` with a note.
- **Apps that will not containerise easily** (licensed dependencies, external services): the lab falls back to the app's own instructions, and the parity statement records the gap.
- **Licence changes** in bundled tools: the release checklist rechecks `THIRD_PARTY_NOTICES.md`.
- **GitHub Actions availability** on the repository is a prerequisite for publishing images.
- **Windows:** antivirus may quarantine proof scripts and evidence files written to the workspace; the docs explain how to exclude the workspace folder.
- **Agent CLIs and proxies:** sealed mode depends on each agent CLI honouring a proxy or base-URL setting for its API traffic; checked per CLI before it is offered.
