#!/usr/bin/env python3
"""Variant analysis: find every other place a validated flaw pattern occurs.

  python scripts/variant_scan.py --workspace <dir> [--finding F-301]

For each validated finding, A04 writes a Semgrep rule that captures the flaw pattern in
assessment/rules/F-###.yml (rule ids must start with the finding id, e.g. 'F-301-self-approval').
This script runs those rules over every local target and writes:
  scans/variants.sarif        raw Semgrep output
  scans/variants.md           locations grouped by finding
Each location is a candidate instance: confirm it, then list it under the finding's
"Evidence and reproduction" as an additional instance (or raise a new finding if the impact differs).
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import load_engagement  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--finding", default="")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    rules_dir = ws / "assessment" / "rules"
    rules = sorted(rules_dir.glob(f"{a.finding or 'F-'}*.y*ml")) if rules_dir.exists() else []
    if not rules:
        print(f"No variant rules found in {rules_dir} (expected F-###.yml written by A04).")
        return 0
    if not shutil.which("semgrep"):
        print("semgrep is not installed: variant analysis is a coverage gap (pip install semgrep).")
        return 1
    out = ws / "assessment" / "scans"
    out.mkdir(parents=True, exist_ok=True)
    sarif = out / "variants.sarif"
    cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--sarif", "-o", str(sarif)]
    for r in rules:
        cmd += ["--config", str(r)]
    cmd += eng["targets"]["local"]
    p = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if not sarif.exists():
        print("semgrep failed:\n" + p.stderr[-1500:])
        return 1
    data = json.loads(sarif.read_text(encoding="utf-8"))
    by_finding: dict[str, list[str]] = {}
    for run in data.get("runs", []):
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            fid = (re.match(r"(F-\d{3,4})", rid.split(".")[-1]) or re.search(r"(F-\d{3,4})", rid))
            key = fid.group(1) if fid else rid
            for loc in res.get("locations", []):
                pl = loc.get("physicalLocation", {})
                uri = pl.get("artifactLocation", {}).get("uri", "?")
                line = pl.get("region", {}).get("startLine", "?")
                by_finding.setdefault(key, []).append(f"{uri}:{line}")
    lines = ["# Variant analysis", "", "Candidate instances of each validated flaw pattern. Confirm each before adding it to the finding.", ""]
    for fid in sorted(by_finding):
        locs = sorted(set(by_finding[fid]))
        lines += [f"## {fid} — {len(locs)} location(s)", ""] + [f"- `{l}`" for l in locs] + [""]
    if not by_finding:
        lines.append("No additional instances found by the rules.")
    (out / "variants.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    total = sum(len(set(v)) for v in by_finding.values())
    print(f"{len(rules)} rule file(s) → {total} candidate location(s) across {len(by_finding)} finding(s). See {out / 'variants.md'}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
