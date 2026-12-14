# Isolation: the optional toolbox and the choice of how a run is isolated

Containers are optional. The person running the skill decides, after a short explanation, and nothing is downloaded or started without their agreement. Design rationale and the threat model: [docs/design/toolbox-and-labs.md](https://github.com/asembereng/vapt-squad/blob/main/docs/design/toolbox-and-labs.md).

## Contents
1. The options
2. The recommendation
3. What the agent does
4. Build steps
5. The toolbox
6. Unattended runs and CI
7. Sealed mode
8. Stronger container runtimes (gVisor, Kata)
9. Limits

## 1. The options

| `--sandbox` | What happens | Needs | Effect |
|---|---|---|---|
| `none` | Tools installed on this machine run directly | Python 3.9+ | Missing tools are coverage gaps; build steps off unless `--allow-builds` |
| `toolbox` | Every scanner runs in a locked-down container that sees the code read-only and none of your files or credentials | Docker, Podman or nerdctl; about 1.8 GB on disk | Same tools on every machine; build steps run in the container, not on your machine |
| `lab` | Toolbox plus a throwaway running copy of the app on a network with no internet, with synthetic accounts and canary records, for P2/P3 proof | An app with a lab template (Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go, Rust, ASP.NET Core, WordPress), the toolbox image; the app image is built on first use | Findings proven on a copy, never on a real system (`references/labs.md`) |
| `sealed` | The AI agent itself runs inside the toolbox (and joins the lab, if one is up), with no internet; its AI key stays in a separate proxy container that reaches only the AI service | The sealed image (about 4 GB), Claude Code or Codex, and `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` or `OPENAI_API_KEY` set where it starts; Linux or macOS | Hidden instructions in the code cannot reach your files, credentials or the internet (§7) |
| `ask` (default) | Preflight explains the options that work here and recommends one | – | The person chooses |

## 2. The recommendation

Preflight bases it on **who wrote the code**, then on what the machine can do:

| Code | Ideal | Why |
|---|---|---|
| `--owner client` or `third-party` (code you did not write, fork pull requests) | `sealed` | Hidden instructions in the code are contained only by isolating the agent |
| Your own, and a lab template matches the stack | `lab` | Findings can be proven on a running copy |
| Your own otherwise | `toolbox` | Scanners contained, same results everywhere |

The recommendation is the best *available* option on that list, and the explanation says what is lost compared with the ideal (when `sealed` cannot run here, for example with no AI credential set, it falls back to `lab` where a lab template exists, otherwise `toolbox`). The person can always choose differently; both the choice and the recommendation are stored in `engagement.json` under `sandbox` and appear in the report.

## 3. What the agent does

1. Run preflight. If it returns **W16**, open `preflight-report.md`, show the person the text under "Show this to the person" unchanged, and wait for their choice.
2. Rerun preflight with `--sandbox <choice>`.
3. If they chose `toolbox` and preflight returns **W17** (image missing), ask before downloading, then run `python scripts/toolbox.py pull`. If pulling fails because no image is published for this version, offer `python scripts/toolbox.py build` (several minutes, builds from `assets/toolbox/Dockerfile`).
4. `python scripts/toolbox.py doctor --workspace <ws>` confirms the runtime, the image and every tool inside it.
5. `python scripts/run_scanners.py --workspace <ws>` then runs every tool in the container automatically.
5a. In `sealed` mode, see §7: the person starts the session with `toolbox.py seal`, and the agent inside continues from step 5.
5b. In `lab` mode, start the lab with `python scripts/lab.py up --workspace <ws>` and prove findings with `toolbox.py run --lab` (`references/labs.md`).
6. For any other command an agent needs in the toolbox, use `python scripts/toolbox.py run --workspace <ws> --agent A## -- <command>`. It applies the scope gate, records the command and output in the evidence chain and scans the output for prompt injection, like `guard.py run`. Host paths to the target and workspace are rewritten to container paths.

Never mount extra folders, add capabilities, pass `--privileged`, mount the Docker socket or weaken the flags `toolbox.py` sets. If a tool cannot work under them, record a coverage gap or raise a DOUBT ticket.

## 4. Build steps

Some steps execute the target's own code: package installs and their scripts, Gradle and Maven plugins, MSBuild evaluation (`dotnet list package` restores the project), `pip install` of source packages, CodeQL builds of compiled languages (C#, Java/Kotlin, Go).

- **Without a container** they are **off by default**: skipped and recorded as coverage gaps. `--allow-builds` turns them on after warning W18.
- **In the toolbox** they are on: the source is copied to a scratch folder inside the assessment folder and built there, in the container.

Readers are hardened in every mode, so reading a project never runs it:

| Tool | Hardening |
|---|---|
| Go tools (gosec, govulncheck) | `GOTOOLCHAIN=local` (a `toolchain` line in go.mod cannot download a different Go), `CGO_ENABLED=0` unless builds are allowed |
| pip-audit | With builds off: `--disable-pip --no-deps`, so requirement files are audited as written, never installed (only exact `==` pins can be audited) |
| composer audit | `--no-plugins --no-scripts` |
| npm audit | `npm_config_registry` forced to the public registry, so a project `.npmrc` cannot redirect the dependency list elsewhere |
| Checkov | `--download-external-modules false`; skipped without a container if the target's `.checkov.yaml` loads external checks (Python code) |

`run_scanners.py` also lists scanner settings found in the target (`.gitleaks.toml`, `osv-scanner.toml`, `.trivyignore`, `.semgrepignore` and others). They can suppress results; an independent assessment reviews them rather than trusting them.

## 5. The toolbox

- **Variants:** `slim` (scanners); `browser` (slim plus headless Chromium, Playwright and `vapt-browse`, for proof in web pages; `toolbox.py run --browser`, see `labs.md` §7); `sealed` (browser plus Claude Code, Codex and the key proxy, §7); `full` (slim plus CodeQL, the .NET SDK, Java with OWASP Dependency-Check, cargo and cargo-deny; about 5 GB). Build any of them locally with `toolbox.py build --target <variant>`, or choose one with the config key `sandbox_variant`.
- **CodeQL in `full`:** GitHub's licence allows the CodeQL CLI for open-source code and academic research, or with a GitHub Code Security licence. The bundled copy therefore runs only when you set `VAPT_ENABLE_CODEQL=1` to confirm your use is covered; otherwise the CodeQL step is recorded as skipped with the reason. **Dependency-Check** needs NVD data: set `NVD_API_KEY` (free) and run `toolbox.py update-db --variant full` once; without data its step reports what is missing.
- **Image:** `ghcr.io/asembereng/vapt-squad-toolbox:<skill version>-slim` (and `-browser`), for amd64 and arm64. Debian 13 slim; every base image pinned by digest; Python tools installed from hashed pins; PHP tools from a locked composer file. Contents: Semgrep (engine), Bandit, pip-audit, Checkov, gitleaks, Trivy, OSV-Scanner, hadolint, gosec, govulncheck with the Go toolchain, cargo-audit, Node and npm, PHP with Composer and PHP_CodeSniffer + WordPress Coding Standards, git, jq. Not included in `slim`: CodeQL, .NET, Java tools, cargo-deny (they are in `full`). Override the reference with `VAPT_TOOLBOX_IMAGE`.
- **Publishing:** only by `.github/workflows/toolbox.yml`, which scans the image (fails on fixable critical vulnerabilities), smoke-tests every tool, adds an SBOM and provenance, and signs it with cosign (keyless). `toolbox.py pull` verifies the signature when cosign is installed and removes an image that fails.
- **Every run gets:** the target read-only at `/target` (`/target-1`… for more), only `assessment/` writable at `/ws/assessment`, your own user ID (`--user`, or `--userns=keep-id` on Podman), a read-only root filesystem with a 2 GB `/tmp` (no device files, no set-user-ID), no Linux capabilities, `no-new-privileges`, Docker's default system-call filter, a process limit, and the `vapt-squad-cache` volume for vulnerability databases. Never your home folder, SSH keys, cloud credentials or the Docker socket. Only `NVD_API_KEY`, `WPSCAN_API_TOKEN`, `SEMGREP_APP_TOKEN` and `VAPT_ENABLE_CODEQL` are passed in, by name, when set. Hostnames from your hosts file are forwarded only if the engagement's `allowed_hosts` names them.
- **Slow or unstable connections:** Trivy's first run downloads a vulnerability database of about 150 MB. `python scripts/toolbox.py update-db` fetches it into the cache volume with retries before the assessment; until it succeeds, Trivy's checks are recorded as coverage gaps with the reason.
- **Runs that must not use the internet:** `run_scanners.py --offline` (or `sandbox_offline: true`). In the toolbox the container then has no network: tools use the cache volume (fill it first with `update-db`) or become coverage gaps. Semgrep's registry packs need the internet, so offline Semgrep runs only with local rules (`--semgrep-config`, or `assessment/rules/`). Without a container, `--offline` skips the registry packs but cannot stop other tools from reaching the internet: use the toolbox when no network use is allowed.
- **Options:** `--offline` (no network in the container), `--keep-container` (debugging), `toolbox.py shell` (an interactive shell for a person; agents use `run`).
- **Compatibility:** the image carries `io.vapt-squad.protocol`; a mismatch with the skill stops the run with the command to fix it.

## 6. Unattended runs and CI

No one can be asked, and no one watches permission prompts, so the fallback is the safer one. With `--sandbox ask` (the default) in CI or with `--unattended`:

- a container runtime and a ready image (or `sandbox_pull: true`) → `toolbox`;
- otherwise → `none` with build steps off, recorded in `decisions.md`, the report and the gate comment.

Pull requests from forks are untrusted code: never run their build steps on the runner itself.

## 7. Sealed mode

For code you did not write. In the other modes the agent runs in your normal tool, with your files and credentials within reach, held back by permission prompts and hooks. In `sealed` the agent itself runs in a container:

```
 your machine                     ┌──────────── vapt-seal-<id> (internal: no route out) ────────────┐
  python scripts/toolbox.py seal  │  agent container                        key proxy container      │
  (holds ANTHROPIC_API_KEY …) ──► │  Claude Code / Codex, scanners,  ──►   holds the real key,  ──────┼──► AI service API only
                                  │  browser; placeholder key               allowed API paths only   │
                                  └───────────────┬──────────────────────────────────────────────────┘
                                                  └── vapt-lab-<id> (internal) ── the lab app and its databases
```

**What the agent container gets:** the engagement folder read-write and the targets and this skill read-only, all at the same paths as on your machine (so `engagement.json`, hooks and evidence paths work unchanged); its own home folder in a volume `vapt-seal-<id>-home` (removed afterwards unless `--keep-home`); the vulnerability-database cache volume; the lab network when a lab is up. It runs as your user ID with a read-only root filesystem, no Linux capabilities and `no-new-privileges`. It never gets your home folder, SSH keys, cloud credentials, other environment variables, the Docker socket or the internet. vapt-squad's guardrail hooks are installed in the agent's own settings at start.

**The key proxy** (`assets/toolbox/sealed/key_proxy.py`, standard library only) is the only container with a route out. It forwards only the provider's API paths (Anthropic: `/v1/messages`, `/v1/models` and a few Claude Code start-up calls; OpenAI: `/v1/responses`, `/v1/chat/completions`, `/v1/models`, `/v1/embeddings`) to `api.anthropic.com` or `api.openai.com` over HTTPS, refuses other paths, methods, hosts and tunnelling, strips whatever credential and cookies the agent sends, adds the real one, caps request size and streams replies. It logs one line per request (time, method, path, bytes, status; never bodies or headers) to `assessment/sealed/proxy.jsonl`; each session also writes `assessment/sealed/session-<time>.json` and two evidence-chain records.

**Steps for the person:**

1. Preflight with `--sandbox sealed` (config `sandbox_agent: claude` or `codex`). It checks the runtime, the sealed image and that a credential variable is set; it never reads or stores the value.
2. Get the image: `python scripts/toolbox.py build --target sealed` (or `pull` once published). Fill the scanner cache first with `toolbox.py update-db`, because the sealed container has no internet: scanners run offline there, and Semgrep registry packs are unavailable (run `run_scanners.py` on your machine in toolbox mode beforehand if you want them).
3. Optional: `python scripts/lab.py up` on your machine (labs are started on the host, never from inside).
4. Set the credential in your shell: `ANTHROPIC_API_KEY`, or a subscription token from `claude setup-token` as `CLAUDE_CODE_OAUTH_TOKEN` (Claude Code); `OPENAI_API_KEY` (Codex).
5. `python scripts/toolbox.py seal --workspace <ws>` for an interactive session, or `--prompt task.md` for a one-shot run. `--agent shell` gives a shell in the same environment to inspect it.

**Inside**, `VAPT_IN_TOOLBOX=1` and `VAPT_SEALED=1` are set: `run_scanners.py` and `toolbox.py run` execute tools directly (still gated and recorded), preflight keeps the sealed mode, and `lab.py up`, `reset`, `logs`, `status` and `down` refuse with a note to run them on the host.

**What sealed mode does not stop:** an injected instruction can still make the agent send text to the AI service (which it does anyway) and spend tokens on your key. Set a spending limit on the key you use. Gemini CLI is not supported yet (its API traffic cannot be pointed at the proxy reliably). Windows hosts: use WSL 2.

## 8. Stronger container runtimes (gVisor, Kata)

On Linux, containers share the host kernel. For high-assurance work set the config key `sandbox_runtime` to a runtime registered with your container engine, such as `runsc` (gVisor) or `kata` (Kata Containers microVMs), or set `VAPT_OCI_RUNTIME`. vapt-squad then passes `--runtime <name>` to every container it starts: toolbox runs, lab apps and databases, and both sealed containers. Preflight checks the engine's runtime list and stops (S11) if the runtime is missing, rather than silently falling back. Install them with the projects' own instructions (gVisor: `runsc install`; Kata: `kata-deploy`). Docker Desktop on macOS and Windows already runs containers in a VM, and offers only runc there.

## 9. Limits

- **The toolbox isolates the tools, not the agent.** In `none`, `toolbox` and `lab` the agent runs in your normal tool, protected by its permission prompts and vapt-squad's hooks. Those are guardrails, not a wall; `sealed` isolates the agent itself (§7).
- **Containers share the host kernel** on Linux. Docker Desktop on macOS and Windows adds a VM. For high-assurance work use a gVisor or microVM runtime (§8).
- **Network inside the toolbox** is open by default so tools can fetch vulnerability databases. On a cloud machine this includes the cloud metadata service; set `sandbox_offline: true` (or `toolbox.py run --offline`) once the cache volume holds the databases, or run on a machine without a metadata service, for code you do not trust.
- **Windows:** antivirus may quarantine proof scripts and evidence in the workspace; exclude the workspace folder if that happens.
