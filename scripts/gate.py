#!/usr/bin/env python3
"""CI gate: fail the pipeline when open findings reach the threshold, and write a PR comment.

  python scripts/gate.py --workspace <dir> [--fail-on high] [--comment final/pr-comment.md]

Threshold default comes from engagement.json 'fail_on' (diff mode: high). Findings that are
Rejected, Fixed or Accepted-Risk never fail the gate. Exit 0 pass, 1 fail.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import PRIORITY_RANK, load_engagement, load_findings, sort_findings  # noqa: E402

THRESH = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
CLOSED = {"Rejected", "Fixed", "Accepted-Risk"}
ICON = {"Critical-Silent": "🟥", "Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟩", "Info": "⬜"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"])
    ap.add_argument("--comment", default="")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    fail_on = a.fail_on or eng.get("fail_on") or "high"
    findings = [f for f in sort_findings(load_findings(ws)) if f["meta"].get("status") not in CLOSED]
    limit = PRIORITY_RANK[THRESH[fail_on]] if fail_on != "none" else -1
    blocking = [f for f in findings if PRIORITY_RANK.get(f["meta"].get("priority"), 99) <= limit]
    passed = not blocking
    lines = [f"## vapt-squad security review {'✅ passed' if passed else '❌ blocked'}", "",
             f"Mode `{eng.get('mode')}`" + (f" against `{eng.get('base')}`" if eng.get("base") else "") +
             f" · profile `{eng.get('profile')}` · gate: fail on **{fail_on}** and above", ""]
    if findings:
        lines += ["| | ID | Finding | Priority | Status | Location |", "|---|---|---|---|---|---|"]
        for f in findings:
            m = f["meta"]
            loc = ", ".join(m.get("location") or []) if isinstance(m.get("location"), list) else (m.get("location") or m.get("component", ""))
            lines.append(f"| {ICON.get(m.get('priority'), '')} | {m.get('id')} | {m.get('title')} | {m.get('priority')} | {m.get('status')} | `{loc}` |")
        lines += ["", "Each finding's fix, workaround and retest are in the SARIF alerts and `assessment/final/`."]
    else:
        lines.append("No open findings for this change.")
    if blocking:
        lines += ["", f"**{len(blocking)} finding(s) at or above {fail_on} must be fixed, or accepted in writing, before merge.**"]
    out = Path(a.comment) if a.comment else ws / "assessment" / "final" / "pr-comment.md"
    if not out.is_absolute():
        out = ws / "assessment" / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
