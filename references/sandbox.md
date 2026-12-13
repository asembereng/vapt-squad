# Isolation: the optional toolbox and the choice of how a run is isolated

Containers are optional. The person running the skill decides, after a short explanation, and nothing is downloaded or started without their agreement. Design rationale and the threat model: [docs/design/toolbox-and-labs.md](https://github.com/asembereng/vapt-squad/blob/main/docs/design/toolbox-and-labs.md).

## Contents
1. The options
2. The recommendation
3. What the agent does
4. Build steps
5. The toolbox
6. Unattended runs and CI
7. Limits

## 1. The options

| `--sandbox` | What happens | Needs | Effect |
|---|---|---|---|
| `none` | Tools installed on this machine run directly | Python 3.9+ | Missing tools are coverage gaps; build steps off unless `--allow-builds` |
| `toolbox` | Every scanner runs in a locked-down container that sees the code read-only and none of your files or credentials | Docker, Podman or nerdctl; about 1.8 GB on disk | Same tools on every machine; build steps run in the container, not on your machine |
| `lab` | Toolbox plus a throwaway running copy of the app on a network with no internet, with synthetic accounts and canary records, for P2/P3 proof | A Django or Laravel app, the toolbox image; the app image is built on first use | Findings proven on a copy, never on a real system (`references/labs.md`) |
| `sealed` | Lab plus the agent itself isolated, with the AI key held outside the container | v1.7 | Not available yet |
| `ask` (default) | Preflight explains the options that work here and recommends one | – | The person chooses |

## 2. The recommendation

Preflight bases it on **who wrote the code**, then on what the machine can do:

| Code | Ideal | Why |
|---|---|---|
| `--owner client` or `third-party` (code you did not write, fork pull requests) | `sealed` | Hidden instructions in the code are contained only by isolating the agent |
| Your own, and a lab template matches the stack (Django, Laravel) | `lab` | Findings can be proven on a running copy |
| Your own otherwise | `toolbox` | Scanners contained, same results everywhere |

The recommendation is the best *available* option on that list, and the explanation says what is lost compared with the ideal (until v1.7, `sealed` falls back to `lab` where a lab template exists, otherwise `toolbox`). The person can always choose differently; both the choice and the recommendation are stored in `engagement.json` under `sandbox` and appear in the report.

## 3. What the agent does

1. Run preflight. If it returns **W16**, open `preflight-report.md`, show the person the text under "Show this to the person" unchanged, and wait for their choice.
2. Rerun preflight with `--sandbox <choice>`.
3. If they chose `toolbox` and preflight returns **W17** (image missing), ask before downloading, then run `python scripts/toolbox.py pull`. If pulling fails because no image is published for this version, offer `python scripts/toolbox.py build` (several minutes, builds from `assets/toolbox/Dockerfile`).
4. `python scripts/toolbox.py doctor --workspace <ws>` confirms the runtime, the image and every tool inside it.
5. `python scripts/run_scanners.py --workspace <ws>` then runs every tool in the container automatically.
5a. In `lab` mode, start the lab with `python scripts/lab.py up --workspace <ws>` and prove findings with `toolbox.py run --lab` (`references/labs.md`).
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

- **Variants:** `slim` (scanners) and `browser` (slim plus headless Chromium, Playwright and `vapt-browse`, for proof in web pages; `toolbox.py run --browser`, see `labs.md` §7). Build either locally with `toolbox.py build --variant slim|browser`.
- **Image:** `ghcr.io/asembereng/vapt-squad-toolbox:<skill version>-slim` (and `-browser`), for amd64 and arm64. Debian 13 slim; every base image pinned by digest; Python tools installed from hashed pins; PHP tools from a locked composer file. Contents: Semgrep (engine), Bandit, pip-audit, Checkov, gitleaks, Trivy, OSV-Scanner, hadolint, gosec, govulncheck with the Go toolchain, cargo-audit, Node and npm, PHP with Composer and PHP_CodeSniffer + WordPress Coding Standards, git, jq. Not included in `slim`: CodeQL, .NET, Java tools, cargo-deny (planned for `full`). Override the reference with `VAPT_TOOLBOX_IMAGE`.
- **Publishing:** only by `.github/workflows/toolbox.yml`, which scans the image (fails on fixable critical vulnerabilities), smoke-tests every tool, adds an SBOM and provenance, and signs it with cosign (keyless). `toolbox.py pull` verifies the signature when cosign is installed and removes an image that fails.
- **Every run gets:** the target read-only at `/target` (`/target-1`… for more), only `assessment/` writable at `/ws/assessment`, your own user ID (`--user`, or `--userns=keep-id` on Podman), a read-only root filesystem with a 2 GB `/tmp` (no device files, no set-user-ID), no Linux capabilities, `no-new-privileges`, Docker's default system-call filter, a process limit, and the `vapt-squad-cache` volume for vulnerability databases. Never your home folder, SSH keys, cloud credentials or the Docker socket. Only `NVD_API_KEY`, `WPSCAN_API_TOKEN` and `SEMGREP_APP_TOKEN` are passed in, by name, when set. Hostnames from your hosts file are forwarded only if the engagement's `allowed_hosts` names them.
- **Slow or unstable connections:** Trivy's first run downloads a vulnerability database of about 150 MB. `python scripts/toolbox.py update-db` fetches it into the cache volume with retries before the assessment; until it succeeds, Trivy's checks are recorded as coverage gaps with the reason.
- **Runs that must not use the internet:** `run_scanners.py --offline` (or `sandbox_offline: true`). In the toolbox the container then has no network: tools use the cache volume (fill it first with `update-db`) or become coverage gaps. Semgrep's registry packs need the internet, so offline Semgrep runs only with local rules (`--semgrep-config`, or `assessment/rules/`). Without a container, `--offline` skips the registry packs but cannot stop other tools from reaching the internet: use the toolbox when no network use is allowed.
- **Options:** `--offline` (no network in the container), `--keep-container` (debugging), `toolbox.py shell` (an interactive shell for a person; agents use `run`).
- **Compatibility:** the image carries `io.vapt-squad.protocol`; a mismatch with the skill stops the run with the command to fix it.

## 6. Unattended runs and CI

No one can be asked, and no one watches permission prompts, so the fallback is the safer one. With `--sandbox ask` (the default) in CI or with `--unattended`:

- a container runtime and a ready image (or `sandbox_pull: true`) → `toolbox`;
- otherwise → `none` with build steps off, recorded in `decisions.md`, the report and the gate comment.

Pull requests from forks are untrusted code: never run their build steps on the runner itself.

## 7. Limits

- **The toolbox isolates the tools, not the agent.** In `none` and `toolbox` the agent runs in your normal tool, protected by its permission prompts and vapt-squad's hooks. Those are guardrails, not a wall; `sealed` (v1.7) isolates the agent itself.
- **Containers share the host kernel** on Linux. Docker Desktop on macOS and Windows adds a VM. For high-assurance work, an optional gVisor or microVM runtime is planned with `sealed`.
- **Network inside the toolbox** is open by default so tools can fetch vulnerability databases. On a cloud machine this includes the cloud metadata service; set `sandbox_offline: true` (or `toolbox.py run --offline`) once the cache volume holds the databases, or run on a machine without a metadata service, for code you do not trust.
- **Windows:** antivirus may quarantine proof scripts and evidence in the workspace; exclude the workspace folder if that happens.
