#!/usr/bin/env python3
"""Check the coverage matrix: every item Tested (with evidence) / Gap (with reason) / N/A (with reason).

  python scripts/coverage_check.py --workspace <dir> [--allow-blank]

Writes assessment/final/coverage-summary.json for render_report.py.
Exit 1 if any row is blank or lacks its evidence/reason (unless --allow-blank, for progress checks).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

VALID = {"tested": "Tested", "gap": "Gap", "n/a": "N/A", "na": "N/A"}


def parse_matrix(path: Path) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.startswith("| C-"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        cells += [""] * (6 - len(cells))
        rows.append({"id": cells[0], "source": cells[1], "item": cells[2], "status": cells[3],
                     "owner": cells[4], "note": cells[5]})
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--allow-blank", action="store_true")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    path = ws / "assessment" / "coverage-matrix.md"
    if not path.exists():
        print(f"coverage matrix not found: {path}")
        return 1
    rows = parse_matrix(path)
    problems, counts = [], {"Tested": 0, "Gap": 0, "N/A": 0, "Blank": 0}
    for r in rows:
        st = VALID.get(r["status"].lower().strip("* "))
        if not st:
            counts["Blank"] += 1
            if r["status"]:
                problems.append(f"{r['id']}: unknown status '{r['status']}'")
            elif not a.allow_blank:
                problems.append(f"{r['id']}: status blank ({r['item'][:70]})")
            continue
        r["status"] = st
        counts[st] += 1
        if not r["note"]:
            need = "evidence reference" if st == "Tested" else "reason"
            problems.append(f"{r['id']}: {st} without {need}")
    total = len(rows)
    done = counts["Tested"] + counts["Gap"] + counts["N/A"]
    summary = {"total": total, "counts": counts,
               "percent_tested": round(100 * counts["Tested"] / total, 1) if total else 0.0,
               "gaps": [r for r in rows if r["status"] == "Gap"],
               "na": [r for r in rows if r["status"] == "N/A"],
               "blank": [r for r in rows if r["status"] not in ("Tested", "Gap", "N/A")]}
    out = ws / "assessment" / "final" / "coverage-summary.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Coverage: {done}/{total} decided · Tested {counts['Tested']} · Gap {counts['Gap']} · "
          f"N/A {counts['N/A']} · Blank {counts['Blank']}")
    for p in problems:
        print(f"PROBLEM {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
