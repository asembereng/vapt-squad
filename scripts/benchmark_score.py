#!/usr/bin/env python3
"""Score an engagement against a known list of planted vulnerabilities (ground truth).

  python scripts/benchmark_score.py --workspace <dir> --truth assets/benchmarks/<target>.csv [--complete]

Ground-truth CSV columns: id, cwe, location_hint, severity, description
A finding matches a ground-truth item when its CWE is the same (or in the same crosswalk family)
AND its location, component or title contains the location_hint (case-insensitive).
Reports recall (planted issues found), precision (findings that match a planted issue; only
meaningful with --complete, i.e. the truth list is exhaustive), severity agreement, and the
misses. Writes assessment/final/benchmark.md and benchmark.json.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ASSETS, load_findings  # noqa: E402

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def family(cwe: str) -> str | None:
    data = json.loads((ASSETS / "data" / "cwe-crosswalk.json").read_text(encoding="utf-8"))
    e = data["cwe"].get(cwe.strip().upper())
    return e["family"] if e else None


def norm_sev(p: str) -> str:
    p = (p or "").lower()
    return "critical" if p.startswith("critical") else p


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--truth", required=True)
    ap.add_argument("--complete", action="store_true", help="the truth list is exhaustive (enables precision)")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    truth = list(csv.DictReader(open(a.truth, encoding="utf-8")))
    findings = [f for f in load_findings(ws) if f["meta"].get("status") not in ("Rejected",)]
    matched_truth, matched_findings, sev_agree = {}, set(), 0
    for t in truth:
        t_cwe, t_fam, hint = t["cwe"].strip().upper(), family(t["cwe"]), t["location_hint"].strip().lower()
        for f in findings:
            m = f["meta"]
            f_cwes = [c.upper() for c in str(m.get("cwe", "")).replace(",", " ").split() if c.upper().startswith("CWE-")]
            cwe_ok = t_cwe in f_cwes or (t_fam and any(family(c) == t_fam for c in f_cwes))
            hay = " ".join([str(m.get("location", "")), str(m.get("component", "")), str(m.get("title", ""))]).lower()
            if cwe_ok and hint in hay:
                matched_truth.setdefault(t["id"], []).append(m["id"])
                matched_findings.add(m["id"])
        if t["id"] in matched_truth:
            fid = matched_truth[t["id"]][0]
            fs = next(norm_sev(f["meta"].get("priority")) for f in findings if f["meta"]["id"] == fid)
            if abs(SEV_ORDER.index(fs) - SEV_ORDER.index(t["severity"].lower())) <= 1 if fs in SEV_ORDER and t["severity"].lower() in SEV_ORDER else False:
                sev_agree += 1
    recall = len(matched_truth) / len(truth) if truth else 0.0
    fp = [f["meta"]["id"] for f in findings if f["meta"]["id"] not in matched_findings]
    precision = (len(matched_findings) / len(findings)) if (a.complete and findings) else None
    res = {"truth_items": len(truth), "found": len(matched_truth), "recall": round(recall, 3),
           "findings": len(findings), "precision": None if precision is None else round(precision, 3),
           "severity_agreement_within_one_band": f"{sev_agree}/{len(matched_truth)}",
           "missed": [t for t in truth if t["id"] not in matched_truth], "unmatched_findings": fp,
           "matches": matched_truth}
    out = ws / "assessment" / "final"
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    lines = [f"# Benchmark against {Path(a.truth).name}", "",
             f"- Recall: **{len(matched_truth)}/{len(truth)} ({recall:.0%})** planted issues found",
             f"- Precision: **{'n/a (truth list not exhaustive)' if precision is None else f'{precision:.0%}'}**",
             f"- Severity within one band of the reference: {sev_agree}/{len(matched_truth)}",
             f"- Findings not matching a planted issue: {len(fp)} " + ("(false positives)" if a.complete else "(review: may be real extra issues)"),
             "", "## Missed", ""] + ([f"- {t['id']} {t['cwe']} at `{t['location_hint']}`: {t['description']}" for t in res["missed"]] or ["- none"])
    (out / "benchmark.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
