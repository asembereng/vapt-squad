# CI / pull-request mode (`--mode diff`)

A fast security review of a code change, for every pull request, alongside full engagements.

```bash
python scripts/preflight.py --target . --mode diff --base origin/main --out ci-vapt/assessment
python scripts/init_workspace.py --workspace ci-vapt
python scripts/diff_scope.py --workspace ci-vapt          # diff-scope.md + diff.patch
python scripts/run_scanners.py --workspace ci-vapt --skip codeql
# agent reviews the change (single engine, quick depth by default)
python scripts/export_findings.py --workspace ci-vapt --include-draft --target-root "$PWD"
python scripts/gate.py --workspace ci-vapt               # exit 1 blocks the merge; exit 2 = incomplete
```

Defaults in diff mode: depth `quick`, `fail_on: high`, no network targets (local code only; URL targets stop preflight). `diff_scope.py` lists changed files with security-sensitive areas first (authentication, authorization, money/results data, crypto, configuration, migrations, dependencies, CI files, parsers, admin jobs). Agents review the change **and** the unchanged code it relies on.

`gate.py` writes `final/pr-comment.md` and fails when an open finding is at or above the threshold. `Fixed`, `Rejected` and `Accepted-Risk` findings never block.

**Isolation in CI.** No one can choose, so with the default `--sandbox ask` an unattended run uses the toolbox when a ready image exists (the template pulls it) and otherwise the runner's own tools with build steps off; the decision is recorded and the PR comment says when coverage was reduced. Pull requests from forks are untrusted code: never run their install or build steps on the runner itself. See `references/sandbox.md` §6.

An **incomplete assessment is never reported as a clean pass**. The gate reads the engagement's state: coverage items still undecided, open doubt tickets, findings still Draft or Disputed, an active kill switch. With `--on-incomplete fail` (the default for full engagements) the gate exits 2 and the comment lists the reasons; with `warn` (the default in diff mode, where the coverage matrix is not filled) it passes and warns. `python scripts/status.py --workspace <ws> --json` gives the same picture as one machine-readable snapshot for dashboards and pipelines. Findings go to GitHub code scanning through `findings.sarif`, whose `security-severity` reflects our priority, so a CVSS-7 finding we rate Critical for mission impact also shows as critical there.

A ready workflow is in `assets/ci/github-actions-vapt.yml` (Claude Code; Codex and Gemini lines included). It needs an API key secret and read access to the vapt-squad repository. Diff mode is a gate, not an assessment: it does not replace a periodic `deep` engagement.
