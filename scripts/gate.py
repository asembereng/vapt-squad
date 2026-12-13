#!/usr/bin/env python3
"""CI gate: fail the pipeline when open findings reach the threshold, and write a PR comment.

  python scripts/gate.py --workspace <dir> [--fail-on high] [--comment final/pr-comment.md]

Threshold default comes from engagement.json 'fail_on' (diff mode: high). Findings that are
Rejected, Fixed or Accepted-Risk never fail the gate.

An incomplete assessment (coverage items undecided, open doubt tickets, findings not yet validated,
kill switch) is never reported as a pass: with --on-incomplete fail (default, except in diff mode) it
fails the gate; with warn it passes with a warning in the comment.

Exit 0 pass, 1 blocked by findings, 2 incomplete assessment.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import PRIORITY_RANK, assessment_state, load_engagement, load_findings, sort_findings  # noqa: E402

THRESH = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}
CLOSED = {"Rejected", "Fixed", "Accepted-Risk"}
ICON = {"Critical-Silent": "🟥", "Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟩", "Info": "⬜"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"])
    ap.add_argument("--comment", default="")
    ap.add_argument("--on-incomplete", choices=["fail", "warn"],
                    help="what an incomplete assessment does to the gate (default: fail; warn in diff mode)")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    fail_on = a.fail_on or eng.get("fail_on") or "high"
    findings = [f for f in sort_findings(load_findings(ws)) if f["meta"].get("status") not in CLOSED]
    limit = PRIORITY_RANK[THRESH[fail_on]] if fail_on != "none" else -1
    blocking = [f for f in findings if PRIORITY_RANK.get(f["meta"].get("priority"), 99) <= limit]
    state = assessment_state(ws)
    on_incomplete = a.on_incomplete or ("warn" if eng.get("mode") == "diff" else "fail")
    incomplete = not state["complete"]
    passed = not blocking and not (incomplete and on_incomplete == "fail")
    verdict = "❌ blocked" if blocking else ("⚠️ incomplete" if incomplete else "✅ passed")
    lines = [f"## vapt-squad security review {verdict}", "",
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
    if incomplete:
        lines += ["", "**The assessment is incomplete, so this is not a clean result:**"] + \
                 [f"- {r}" for r in state["incomplete_reasons"]] + \
                 [f"", f"Gate setting for incomplete runs: `{on_incomplete}`."]
    sb = eng.get("sandbox") or {}
    if sb.get("mode") == "none" and sb.get("unattended"):
        lines += ["", "⚠️ This run used no container, so scanners missing on the runner and build steps that execute the "
                  "code were skipped (coverage gaps). Install Docker or Podman on the runner and pull the vapt-squad toolbox "
                  "image for full coverage."]
    out = Path(a.comment) if a.comment else ws / "assessment" / "final" / "pr-comment.md"
    if not out.is_absolute():
        out = ws / "assessment" / out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    if blocking:
        return 1
    return 2 if not passed else 0


if __name__ == "__main__":
    sys.exit(main())
