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
node bin/vapt-squad.js install --project --dir /tmp/try                  # try the installer
```
Scripts use the Python standard library only (3.9+); optional packages must stay optional. The installer uses Node 18+ with no dependencies.

## What makes a good pull request
- One topic per PR, with tests for script changes.
- For a new **sector profile**: worst outcomes, MI4–MI1 definitions, business invariants, adversaries, default standards, a `## Mandatory coverage` checklist and scenarios (copy an existing profile's structure).
- For a new **stack pack**: detection markers, tools, a `## Mandatory coverage` checklist and concrete fix patterns with code.
- For the **CWE crosswalk**: cite the control sources you used in the PR description; keep mappings at control-family level.
- Update `CHANGELOG.md` under "Unreleased".

## Releases
Maintainers tag `vX.Y.Z`; the release workflow runs the tests, builds `vapt-squad.skill`, attaches it to the GitHub release and publishes to npm when an `NPM_TOKEN` secret is set.
