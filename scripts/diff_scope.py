#!/usr/bin/env python3
"""Diff mode: scope the assessment to what changed between --base and HEAD.

  python scripts/diff_scope.py --workspace <dir>

Writes assessment/diff-scope.md (changed files, security-sensitive ones flagged first) and
assessment/diff.patch (unified diff with context). Agents in diff mode review the changed code
and anything it calls into; unchanged areas are marked N/A in the coverage matrix with the
reason "not affected by this change".
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import load_engagement  # noqa: E402

SENSITIVE = [
    (r"auth|login|session|token|jwt|oauth|saml|password|mfa|otp", "authentication / session"),
    (r"permission|policy|polic|role|acl|rbac|guard|middleware|decorator|access", "authorization"),
    (r"payment|ledger|wallet|transfer|payroll|salary|invoice|refund|fx|balance|tally|result|vote|collat", "business-critical data"),
    (r"crypt|sign|hash|cert|tls|ssl|key|secret|vault", "cryptography / secrets"),
    (r"settings|config|\.env|nginx|apache|docker|compose|k8s|helm|terraform|\.tf$|bicep", "configuration / infrastructure"),
    (r"migrat|schema|models?\.py|\.sql$|rls", "data model / database"),
    (r"requirements|package(-lock)?\.json|pyproject|poetry\.lock|composer\.(json|lock)|pubspec|\.csproj|gradle", "dependencies"),
    (r"\.github/workflows|\.gitlab-ci|azure-pipelines|jenkinsfile", "CI/CD pipeline"),
    (r"upload|file|import|export|csv|xml|serializ|pickle|yaml", "input parsing / files"),
    (r"admin|management/commands|cron|celery|task|job", "admin / background jobs"),
]


def git(args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, errors="replace")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    base = eng.get("base")
    if eng.get("mode") != "diff" or not base:
        raise SystemExit("Engagement is not in diff mode (run preflight with --mode diff --base <ref>).")
    target = Path(eng["targets"]["local"][0])
    r = git(["diff", "--name-status", f"{base}...HEAD"], target)
    rng = f"{base}...HEAD"
    if r.returncode != 0:
        r = git(["diff", "--name-status", f"{base}..HEAD"], target)
        rng = f"{base}..HEAD"
    if r.returncode != 0:
        raise SystemExit(f"git diff failed: {r.stderr.strip()}")
    files = [l.split("\t") for l in r.stdout.splitlines() if l.strip()]
    patch = git(["diff", "-U8", rng], target).stdout
    a_dir = ws / "assessment"
    (a_dir / "diff.patch").write_text(patch, encoding="utf-8")
    rows = []
    for parts in files:
        status, path = parts[0], parts[-1]
        tags = sorted({label for rx, label in SENSITIVE if re.search(rx, path, re.I)})
        rows.append((0 if tags else 1, path, status, ", ".join(tags) or "—"))
    rows.sort()
    stat = git(["diff", "--shortstat", rng], target).stdout.strip()
    lines = [f"# Diff scope: {rng}", "", f"Target: {target}", f"Change: {stat or 'no changes'}", "",
             "Review every changed file, then follow calls from changed code into unchanged code that it relies on "
             "(authorization helpers, serializers, queries). Security-sensitive files are listed first.", "",
             "| File | Change | Sensitive area |", "|---|---|---|"]
    lines += [f"| `{p}` | {s} | {t} |" for _, p, s, t in rows]
    (a_dir / "diff-scope.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    sens = sum(1 for r_ in rows if r_[0] == 0)
    print(f"{len(rows)} changed file(s), {sens} in security-sensitive areas. Wrote diff-scope.md and diff.patch.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
