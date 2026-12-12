# Contributing to vapt-squad

Thanks for helping. Contributions of every size are welcome: a better recommendation in a stack pack, a new sector profile, a CWE added to the crosswalk, a bug fix, a benchmark result.

## Ground rules
- **Defensive purpose only.** This skill runs authorised assessments. Do not contribute exploit kits, malware, credential-stuffing lists, evasion techniques aimed at real defenders, or anything that weakens the guardrails.
- **Keep the guardrails strong.** Changes to `scripts/guardlib.py`, the hooks or the rules of engagement need tests that show the gate still blocks what it blocked before.
- **No client data.** Never include real code, findings, hostnames or personal data from an engagement, even redacted.

## Development
```bash
git clone https://github.com/asembereng/vapt-squad && cd vapt-squad
pip install python-docx openpyxl cvss jsonschema pyyaml bandit semgrep   # optional, widens test coverage
python -m unittest discover -s tests -v
node cli/vapt-squad.js install --project --dir /tmp/try                  # try the installer
```
Behaviour tests of the skill itself live in `evals/` (one folder per case, `claude plugin eval` format). They are real, billed model runs, so they are not part of CI: run them before a release with `claude plugin eval . --allow-tools Write,Edit,Bash --scaffold`, and add a case when you change how the skill should behave. `claude plugin validate .` checks the plugin manifest and hooks.

Scripts use the Python standard library only (3.9+); optional packages must stay optional. The installer uses Node 18+ with no dependencies.

## What makes a good pull request
- One topic per PR, with tests for script changes.
- For a new **sector profile**: worst outcomes, MI4–MI1 definitions, business invariants, adversaries, default standards, a `## Mandatory coverage` checklist and scenarios (copy an existing profile's structure).
- For a new **stack pack** (`references/stacks/<name>.md`):
  1. Start with `# Stack: <name> (<frameworks>)` and a "Detected by" line; add the detection rule in `scripts/preflight.py` (`detect_stacks`) and the name to `STACKS` in `scripts/_common.py`.
  2. `## Tools` (scanners, with the exact commands where useful), then `## Mandatory coverage` with at least 8 `- [ ]` items (these become coverage-matrix rows), then `## Common flaws and fixes` with real code.
  3. Add scanner wiring in `scripts/run_scanners.py` (`SEMGREP_PACKS`, `CODEQL_LANGS`, a tool block) and tool names in `STACK_TOOLS`.
  4. Add a small vulnerable sample app in `benchmarks/fixtures/<name>/` and its planted issues in `benchmarks/truth/<name>.csv`; `python benchmarks/run.py check` must pass. The tests fail if any pack lacks these.
- For the **CWE crosswalk**: cite the control sources you used in the PR description; keep mappings at control-family level.
- Update `CHANGELOG.md` under "Unreleased".

## Releases
Maintainers tag `vX.Y.Z`; the release workflow runs the tests, builds `vapt-squad.skill`, attaches it to the GitHub release and publishes to npm when an `NPM_TOKEN` secret is set.
