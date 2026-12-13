#!/usr/bin/env python3
"""One snapshot of an engagement: completeness, coverage, doubts, findings, guardrail state.

  python scripts/status.py --workspace <dir>          # human summary
  python scripts/status.py --workspace <dir> --json   # machine-readable, for CI and dashboards

status is one of: complete (every coverage item decided, no open doubts, every finding validated),
incomplete (with the reasons), stopped (kill switch) or expired (past the engagement end date).
Exit 0 complete, 2 otherwise.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import assessment_state, load_engagement  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    st = assessment_state(ws)
    end = eng.get("end_date")
    expired = bool(end) and str(end) < dt.date.today().isoformat()
    status = "stopped" if st["kill_switch"] else "expired" if expired and not st["complete"] else \
        "complete" if st["complete"] else "incomplete"
    sbx = eng.get("sandbox") or {}
    snap = {"workspace": str(ws), "status": status, "mode": eng.get("mode"), "profile": eng.get("profile"),
            "sandbox": {"mode": sbx.get("mode", "none"), "build_steps": "allowed" if sbx.get("allow_builds") else "off"},
            "depth": eng.get("depth"), "stacks": eng.get("stacks", []), "end_date": end,
            "reports": sorted(p.name for p in (ws / "assessment" / "final").glob("*") if p.is_file())
            if (ws / "assessment" / "final").exists() else [], **st}
    if a.json:
        print(json.dumps(snap, indent=2, ensure_ascii=False))
    else:
        c = st["coverage"]
        print(f"Status: {status.upper()}   mode {snap['mode']} · profile {snap['profile']} · depth {snap['depth']}"
              f" · sandbox {snap['sandbox']['mode']}")
        print(f"Coverage: {c['Tested']} tested · {c['Gap']} gap · {c['N/A']} n/a · {c['Blank']} undecided (of {c['total']})")
        print(f"Findings: {st['findings']['total']} · by priority {st['findings']['by_priority']} · by status {st['findings']['by_status']}")
        for r in st["incomplete_reasons"]:
            print(f"  - {r}")
    return 0 if status == "complete" else 2


if __name__ == "__main__":
    sys.exit(main())
