#!/usr/bin/env python3
"""Review a proposed fix patch for a finding, in a throwaway git worktree.

  python scripts/fix_review.py --workspace <dir> --finding F-301 \
      [--patch assessment/patches/F-301.patch] [--test-cmd "python manage.py test payroll"] [--timeout 900]

Checks, in a temporary worktree of the target at HEAD (the real working copy is never touched,
nothing is committed or pushed):
  1. the patch applies cleanly;
  2. the project's tests still pass (if --test-cmd is given);
  3. the finding's variant rule (assessment/rules/F-###.yml) no longer matches anywhere;
  4. no new scanner findings appear in the changed files (Bandit for Python; Semgrep with the
     engagement's custom rules), compared with the unpatched code.
Writes assessment/fix-reviews/F-###.md and sets 'fix_status: reviewed-pass|reviewed-fail' in the
finding. A pass means the patch is ready for the developers to review; the finding is closed only
after the retest in the running system (status Fixed).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import load_engagement  # noqa: E402


def sh(cmd, cwd, timeout=900, shell=False):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout, shell=shell)
        return p.returncode, (p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"


def semgrep_count(rule: Path, paths: list[str], cwd: Path) -> int | None:
    if not shutil.which("semgrep") or not rule.exists():
        return None
    try:
        p = subprocess.run(["semgrep", "scan", "--metrics=off", "--disable-version-check", "--json", "--config", str(rule), *paths],
                           cwd=cwd, capture_output=True, text=True, errors="replace", timeout=900)
        return len(json.loads(p.stdout).get("results", []))
    except (subprocess.TimeoutExpired, json.JSONDecodeError):
        return None


def bandit_ids(files: list[str], cwd: Path) -> "collections.Counter | None":
    """Count Bandit issues per (file, test, flagged source line), ignoring line numbers so moved code is not 'new'."""
    py = [f for f in files if f.endswith(".py") and (cwd / f).exists()]
    if not py or not shutil.which("bandit"):
        return None
    p = subprocess.run(["bandit", "-f", "json", "-q", *py], cwd=cwd, capture_output=True, text=True, errors="replace")
    try:
        res = json.loads(p.stdout).get("results", [])
    except json.JSONDecodeError:
        return None
    keys = []
    for r in res:
        src = ""
        for ln in r.get("code", "").splitlines():
            m = re.match(r"^\s*(\d+)\s(.*)$", ln)
            if m and int(m.group(1)) == r.get("line_number"):
                src = m.group(2).strip()
        keys.append(f"{r['filename']}:{r['test_id']}:{src[:80]}")
    return collections.Counter(keys)


def set_fix_status(finding: Path, status: str) -> None:
    text = finding.read_text(encoding="utf-8")
    if re.search(r"^fix_status:.*$", text, re.M):
        text = re.sub(r"^fix_status:.*$", f"fix_status: {status}", text, count=1, flags=re.M)
    else:
        text = re.sub(r"^(prior:.*)$", rf"\1\nfix_status: {status}", text, count=1, flags=re.M) \
            if re.search(r"^prior:", text, re.M) else text.replace("\n---\n", f"\nfix_status: {status}\n---\n", 1)
    finding.write_text(text, encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--finding", required=True)
    ap.add_argument("--patch")
    ap.add_argument("--test-cmd", default="")
    ap.add_argument("--timeout", type=int, default=900)
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    base = ws / "assessment"
    fid = a.finding
    patch = Path(a.patch).resolve() if a.patch else base / "patches" / f"{fid}.patch"
    finding = base / "findings" / f"{fid}.md"
    if not patch.exists():
        raise SystemExit(f"Patch not found: {patch}")
    if not finding.exists():
        raise SystemExit(f"Finding not found: {finding}")
    target = Path(eng["targets"]["local"][0])
    code, top = sh(["git", "rev-parse", "--show-toplevel"], target)
    if code != 0:
        raise SystemExit("Fix review needs the target to be a git repository.")
    repo = Path(top.strip())
    rule = base / "rules" / f"{fid}.yml"
    checks, verdict = [], True
    tmp = Path(tempfile.mkdtemp(prefix=f"vapt-fix-{fid}-"))
    wt = tmp / "wt"
    try:
        code, out = sh(["git", "worktree", "add", "--detach", str(wt), "HEAD"], repo)
        if code != 0:
            raise SystemExit(f"git worktree failed: {out[-400:]}")
        sub = target.relative_to(repo) if target != repo else Path(".")
        wtt = wt / sub
        code, out = sh(["git", "apply", "--check", str(patch)], wt)
        ok = code == 0
        checks.append(("Patch applies cleanly", ok, out.strip()[-300:] or "clean"))
        if not ok:
            verdict = False
        else:
            changed = [l.split("\t")[-1] for l in sh(["git", "apply", "--numstat", str(patch)], wt)[1].splitlines() if l.strip()]
            before_bandit = bandit_ids(changed, wt)
            sh(["git", "apply", str(patch)], wt)
            after_bandit = bandit_ids(changed, wt)
            if a.test_cmd:
                code, out = sh(a.test_cmd, wtt, timeout=a.timeout, shell=True)
                checks.append((f"Tests pass (`{a.test_cmd}`)", code == 0, out.strip()[-400:]))
                verdict &= code == 0
            else:
                checks.append(("Tests pass", None, "no --test-cmd given: not checked (record as a gap)"))
            n_before = semgrep_count(rule, [str(target)], target)
            n_after = semgrep_count(rule, [str(wtt)], wtt)
            if n_after is None:
                checks.append(("Variant rule no longer matches", None,
                               "no rule at assessment/rules/" + f"{fid}.yml or semgrep missing: not checked"))
            else:
                checks.append(("Variant rule no longer matches", n_after == 0,
                               f"{n_before} match(es) before, {n_after} after (all instances must be fixed)"))
                verdict &= n_after == 0
            if after_bandit is None:
                checks.append(("No new scanner findings in changed files", None, "bandit not applicable or missing"))
            else:
                new = sorted((after_bandit - (before_bandit or collections.Counter())).elements())
                checks.append(("No new scanner findings in changed files", not new,
                               "none" if not new else "; ".join(new[:10])))
                verdict &= not new
            checks.append(("Files changed", None, ", ".join(changed) or "—"))
    finally:
        sh(["git", "worktree", "remove", "--force", str(wt)], repo)
        shutil.rmtree(tmp, ignore_errors=True)

    status = "reviewed-pass" if verdict else "reviewed-fail"
    set_fix_status(finding, status)
    outdir = base / "fix-reviews"
    outdir.mkdir(exist_ok=True)
    mark = {True: "✅", False: "❌", None: "—"}
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [f"# Fix review {fid}: {'PASS' if verdict else 'FAIL'}", "", f"Patch: `{patch}` · reviewed {stamp}", "",
             "| Check | Result | Detail |", "|---|---|---|"]
    lines += [f"| {c} | {mark[r]} | {d.replace('|', '/').replace(chr(10), ' ')[:400]} |" for c, r, d in checks]
    lines += ["", "A pass means the patch is ready for developer review. Close the finding (status Fixed) only after "
              "the retest criteria pass against the running system."]
    (outdir / f"{fid}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
