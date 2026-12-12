# Fix patches and fix review (`--fix`)

Off by default. With `--fix`, agents may propose patches for validated findings; on code the client owns, confirm first that the client wants proposed patches (preflight warns, W11).

## Rules
- Patches are proposals for the developers, never applied to the real working copy, never committed, never pushed.
- One patch per finding: `assessment/patches/F-###.patch`, a unified diff against the commit under test.
- Fix the root cause in every instance the variant rule finds, not just the reported line.
- Keep patches minimal; no refactoring or style changes mixed in.

## How an agent writes a patch
```bash
git -C <target> worktree add --detach /tmp/fix-F-301 HEAD
# edit files in /tmp/fix-F-301
git -C /tmp/fix-F-301 diff > assessment/patches/F-301.patch
git -C <target> worktree remove --force /tmp/fix-F-301
```

## Review (by a different agent than the author, normally A04 for A03's finding, or A13)
```bash
python scripts/fix_review.py --workspace <ws> --finding F-301 --test-cmd "python manage.py test payroll"
```
In a throwaway worktree it checks: the patch applies; the project's tests pass; the finding's variant rule no longer matches anywhere; no new Bandit/Semgrep issues appear in the changed files. It writes `assessment/fix-reviews/F-301.md` and sets `fix_status: reviewed-pass` or `reviewed-fail` in the finding.

`reviewed-pass` is not "fixed". The finding moves to status `Fixed` only after the developers merge the change and the retest criteria pass against the running system.

## In reports
The technical report lists, per finding, whether a reviewed patch is available. The register's Fix column still carries the written recommendation, so clients who do not want patches lose nothing.
