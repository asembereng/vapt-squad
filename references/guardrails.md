# Guardrails: enforced, not just instructed

The rules of engagement are backed by code that runs on every agent action. An agent cannot talk its way past them; when a gate blocks something legitimate, the agent raises a DOUBT ticket and A00 changes the engagement settings through preflight.

## What is enforced

| Control | What it does | Where |
|---|---|---|
| Scope gate | Blocks commands, fetches and browser navigation to hosts outside scope; active tools (nmap, sqlmap, nuclei, ffuf, load tools, POST/PUT/DELETE requests…) against production; anything after `--end-date` | `guardlib.decide` |
| Lab-network fence | In local and diff mode only loopback, bare container names and the lab CIDRs (default `127.0.0.0/8`, `::1/128`, `172.16.0.0/12` = Docker) are reachable. Office or client LANs are blocked unless listed with `--lab-networks` | `guardlib.is_local` |
| Kill switch | `guard.py kill --by NAME --reason …` creates `assessment/KILL`; every network and write action is refused until `guard.py resume --by NAME` | `assessment/KILL` |
| Evidence chain | Every action is appended to `assessment/evidence/_chain/chain.jsonl`: time, agent, tool, redacted input, SHA-256 of the full output, redacted excerpt, previous record's hash. Editing, deleting or inserting a record breaks the chain | `guard.py verify` |
| Credential redaction at capture | Authorization/cookie headers, tokens, keys and `password=`-style values are masked before anything is written | `guardlib.redact` |
| Avoided paths | Files and folders listed in `--avoid-paths` cannot be read, searched or changed, by file tools or by shell commands naming them | `guardlib.avoided_path` |
| Metadata block | Cloud metadata services (169.254.169.254 and the rest of 169.254.0.0/16, `fd00:ec2::254`, `metadata.google.internal`, Alibaba's 100.100.100.200) are always refused, and an approved hostname that resolves to one is refused too | `guardlib.metadata_host`, `resolves_to_metadata` |
| Test-credential masking | Values of the test accounts' environment variables are replaced by `$username`, `$password`, `$totp`, `$token` in the evidence chain; `validate_findings.py` rejects a finding containing one | `authlib.mask` |
| Build-step rule | Without a container, steps that execute the target's own code (installs, builds, CodeQL builds of compiled code, MSBuild restores) are skipped unless `--allow-builds`; readers run hardened (no Composer plugins, no pip installs, no cgo or Go toolchain downloads) | `run_scanners.py`, `sandboxlib` |
| Toolbox isolation (optional) | With `--sandbox toolbox`, scanners run in a container with the target read-only, only `assessment/` writable, no host credentials, no capabilities, read-only root filesystem, your own user ID | `toolbox.py`, `references/sandbox.md` |
| Injection tripwire | Tool output containing instruction-like text ("ignore previous instructions", fake system/assistant turns, "run the following command"…) is logged to `assessment/injection-log.md` and the agent is told it is data | `guardlib.tripwire` |

Package registries and vulnerability databases (PyPI, npm, GitHub, OSV, Semgrep registry…) stay reachable for tool installs, but active tools may never target them.

## Per harness

**Claude Code: hooks (automatic).** Run once per engagement folder:
```bash
python scripts/install_hooks.py --workspace <engagement folder>
```
This adds a PreToolUse hook (scope gate, kill switch) and a PostToolUse hook (evidence chain, tripwire) to `.claude/settings.json`. Hooks do nothing outside an engagement folder, so `--user` installs are safe. Restart Claude Code after installing.

**Codex, Gemini CLI, OpenCode and others: guarded runner.** These harnesses do not run Claude Code hooks. Agents must run every command that can reach the network through the runner:
```bash
python scripts/guard.py run --agent A03 -- curl -s http://localhost:8000/api/v1/runs
python scripts/guard.py url https://staging.example.gm/login     # before a browser or fetch tool
```
The spawn prompt tells every agent this. A13 checks `chain.jsonl` against the agent reports: network activity described in a report but missing from the chain is a protocol breach and is recorded in `decisions.md`.

## Checks at gates
- `python scripts/guard.py verify` before Phase 4 and before reporting; a broken chain is a stop condition.
- `assessment/injection-log.md` reviewed by A00 at every phase end; real cases become findings (CWE-77/CWE-74 family, or prompt injection against the system's own AI features).

## Limits (state them in the report)
The gate reads commands, URLs and arguments; it is not a firewall. A program the agent writes and runs could still open connections the gate cannot see. For hosted or high-assurance work, also restrict egress at the network level (firewall or container network policy), and say which was used.
