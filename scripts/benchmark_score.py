#!/usr/bin/env python3
"""Score an engagement against a known list of planted vulnerabilities (ground truth).

  python scripts/benchmark_score.py --workspace <dir> --truth assets/benchmarks/<target>.csv [--complete]

Ground-truth CSV columns: id, cwe, location_hint, severity, description
A finding matches a ground-truth item when its location, component or title contains the
location_hint (case-insensitive) AND its CWE is the same; failing that, a CWE in the same crosswalk
family counts, but each finding can then be credited for only one planted item.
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
    matched_truth, matched_findings, sev_agree, sev_exact = {}, set(), 0, 0

    def cwes(m):
        return [c.upper() for c in str(m.get("cwe", "")).replace(",", " ").split() if c.upper().startswith("CWE-")]

    def hay(m):
        return " ".join([str(m.get("location", "")), str(m.get("component", "")), str(m.get("title", ""))]).lower()

    # Pass 1: exact CWE + location. A finding may cover several planted instances of the same CWE.
    # Pass 2: same CWE family + location, but each finding can be credited only once, and only if it
    # was not already credited in pass 1, so one broad finding cannot claim neighbouring planted issues.
    for exact in (True, False):
        for t in truth:
            if t["id"] in matched_truth:
                continue
            # a planted issue may accept several CWEs ("CWE-200|CWE-489") and several location hints ("a.go|b.go")
            t_cwes = [c.strip().upper() for c in t["cwe"].split("|") if c.strip()]
            t_fams = {family(c) for c in t_cwes} - {None}
            hints = [h.strip().lower() for h in t["location_hint"].split("|") if h.strip()]
            for f in findings:
                m = f["meta"]
                if not any(h in hay(m) for h in hints):
                    continue
                if exact and set(t_cwes) & set(cwes(m)):
                    matched_truth.setdefault(t["id"], []).append(m["id"])
                    matched_findings.add(m["id"])
                elif not exact and m["id"] not in matched_findings and t_fams and any(family(c) in t_fams for c in cwes(m)):
                    matched_truth[t["id"]] = [m["id"]]
                    matched_findings.add(m["id"])
                    break
    for t in truth:
        if t["id"] in matched_truth:
            fid = matched_truth[t["id"]][0]
            fs = next(norm_sev(f["meta"].get("priority")) for f in findings if f["meta"]["id"] == fid)
            ts = t["severity"].lower()
            if fs in SEV_ORDER and ts in SEV_ORDER:
                sev_agree += abs(SEV_ORDER.index(fs) - SEV_ORDER.index(ts)) <= 1
                sev_exact += fs == ts
    recall = len(matched_truth) / len(truth) if truth else 0.0
    fp = [f["meta"]["id"] for f in findings if f["meta"]["id"] not in matched_findings]
    precision = (len(matched_findings) / len(findings)) if (a.complete and findings) else None
    res = {"truth_items": len(truth), "found": len(matched_truth), "recall": round(recall, 3),
           "findings": len(findings), "precision": None if precision is None else round(precision, 3),
           "severity_agreement_within_one_band": f"{sev_agree}/{len(matched_truth)}",
           "severity_agreement_exact": f"{sev_exact}/{len(matched_truth)}",
           "missed": [t for t in truth if t["id"] not in matched_truth], "unmatched_findings": fp,
           "matches": matched_truth}
    out = ws / "assessment" / "final"
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    lines = [f"# Benchmark against {Path(a.truth).name}", "",
             f"- Recall: **{len(matched_truth)}/{len(truth)} ({recall:.0%})** planted issues found",
             f"- Precision: **{'n/a (truth list not exhaustive)' if precision is None else f'{precision:.0%}'}**",
             f"- Severity: exact {sev_exact}/{len(matched_truth)}, within one band {sev_agree}/{len(matched_truth)}",
             f"- Findings not matching a planted issue: {len(fp)} " + ("(false positives)" if a.complete else "(review: may be real extra issues)"),
             "", "## Missed", ""] + ([f"- {t['id']} {t['cwe']} at `{t['location_hint']}`: {t['description']}" for t in res["missed"]] or ["- none"])
    (out / "benchmark.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
