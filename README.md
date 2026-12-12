# vapt-squad

Independent, multi-agent vulnerability assessment and penetration testing (VAPT) skill by 2M Corp.
A project-manager agent coordinates up to 13 specialist agents and an independent validator, and produces detailed reports with stack-specific recommendations in English and/or French.

It follows the open Agent Skills format (`SKILL.md`), so the same folder works in Claude Code, OpenAI Codex, Gemini CLI, OpenCode, Cursor, GitHub Copilot and other compatible tools, with cloud or self-hosted models.

## Install

Copy the whole `vapt-squad` folder into your tool's skills folder, or run:

```bash
bash scripts/install.sh            # personal install for every tool found on this machine
bash scripts/install.sh --project  # into ./.agents/skills, ./.claude/skills, ./.gemini/skills of the current repo
```

Usual locations (check your tool's documentation; they change):

| Tool | Personal | Project |
|---|---|---|
| Claude Code | `~/.claude/skills/` | `.claude/skills/` |
| OpenAI Codex | `~/.codex/skills/` or `~/.agents/skills/` | `.agents/skills/` |
| Gemini CLI | `~/.gemini/skills/` (or `gemini skills install <path>`) | `.gemini/skills/` |
| OpenCode, Cursor, Copilot and others | `~/.agents/skills/` | `.agents/skills/` (Copilot also `.github/skills/`) |

Optional Python packages for richer output: `pip install python-docx openpyxl cvss pyyaml`.
Security tools the agents use when present: semgrep, gitleaks, trivy, osv-scanner, bandit, pip-audit, checkov, hadolint, and stack-specific tools listed in `references/stacks/`.

## Use

In your agent tool, ask in plain language or with flags:

```
/vapt-squad ./src --profile fintech --depth deep --lang en,fr
Run a security assessment of our payroll SaaS before go-live; report in French.
/vapt-squad ./repo --depth quick --dry-run
```

See `references/flags.md` for every flag, the depth levels and the best-practice checks (STOP / WARN / NOTICE).

## What you get

`assessment/final/`: executive report and technical report (Markdown and Word, PDF when LibreOffice is installed) per language, findings register (CSV/Excel), retest plan and evidence manifest.

## Folder

```
SKILL.md                 entry point read by the agent
references/              rules, flags, orchestration, roles, severity, reporting, French terms,
                         sector profiles, stack packs, local-model guide
scripts/                 preflight, workspace, validation, coverage, hashes, register, reports,
                         redaction, multi-session launcher, installer
assets/templates/        board, logs, finding and report templates (EN/FR)
```

## Safety design

Local testing by default; hosted or client-owned targets need a written authorisation reference; production is treated as evidence (read-only, logged, hashed); every finding states whether it is a vulnerability or evidence of exploitation; untested areas are recorded as gaps, never as passes.
