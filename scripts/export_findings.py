#!/usr/bin/env python3
"""Export findings as JSON (schema-validated) and SARIF 2.1.0.

  python scripts/export_findings.py --workspace <dir> [--include-draft] [--target-root PATH]

Writes assessment/final/findings.json and assessment/final/findings.sarif. SARIF can be uploaded
to GitHub code scanning (github/codeql-action/upload-sarif) or any SARIF viewer. Findings with
a 'location: [path:line, ...]' header get file locations; others are attached to the component.
Rejected findings are never exported; Draft ones only with --include-draft.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (SKILL_DIR, crosswalk, load_engagement, load_findings, score_float,  # noqa: E402
                     sort_findings, split_recommendation)

# security-severity floor per priority, so GitHub's ranking reflects mission impact, not CVSS alone
FLOOR = {"Critical-Silent": 10.0, "Critical": 9.0, "High": 7.0, "Medium": 4.0, "Low": 0.1, "Info": 0.0}
LEVEL = {"Critical-Silent": "error", "Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}



def skill_version() -> str:
    m = re.search(r'version:\s*"([^"]+)"', (Path(__file__).resolve().parent.parent / "SKILL.md").read_text(encoding="utf-8"))
    return m.group(1) if m else "unknown"


def to_record(f: dict) -> dict:
    m = dict(f["meta"])
    m["cvss_score"] = score_float(m.get("cvss_score"))
    for k in ("validators", "standards", "attack", "location", "checks"):
        if k in m and not isinstance(m[k], list):
            m[k] = [m[k]] if m[k] else []
    s = f["sections"]
    m["sections"] = {"summary": s.get("summary", ""), "impact": s.get("impact", ""), "evidence": s.get("evidence", ""),
                     "recommendation": split_recommendation(s.get("recommendation", "")), "validation": s.get("validation", "")}
    m["crosswalk"] = crosswalk(m.get("cwe"))
    return m


def validate(records: list[dict]) -> list[str]:
    try:
        import jsonschema  # type: ignore
    except ImportError:
        return ["(jsonschema not installed: schema validation skipped; pip install jsonschema)"]
    schema = json.loads((SKILL_DIR / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
    v = jsonschema.Draft202012Validator(schema)
    errs = []
    for r in records:
        for e in v.iter_errors(r):
            errs.append(f"{r.get('id')}: {'/'.join(map(str, e.path)) or '(root)'}: {e.message}")
    return errs


def to_sarif(records: list[dict], eng: dict, root: str) -> dict:
    rules, results = [], []
    for r in records:
        cw = r["crosswalk"]
        tags = ["security", r.get("cwe", ""), f"priority:{r.get('priority')}", f"impact:{r.get('impact')}"] + \
               [f"owasp:{x}" for x in cw["owasp2021"]] + [f"attack:{x.split()[0]}" for x in (r.get("attack") or cw["attack"])]
        rules.append({
            "id": r["id"], "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60] or r["id"],
            "shortDescription": {"text": r["title"][:200]},
            "fullDescription": {"text": r["sections"]["summary"][:1000]},
            "help": {"text": r["sections"]["recommendation"].get("fix", "")[:2000],
                     "markdown": "**Fix:** " + r["sections"]["recommendation"].get("fix", "") +
                                 "\n\n**Workaround:** " + (r["sections"]["recommendation"].get("workaround") or "—") +
                                 "\n\n**Verification:** " + (r["sections"]["recommendation"].get("verification") or "—")},
            "properties": {"security-severity": f"{max(r['cvss_score'], FLOOR.get(r.get('priority'), 0.0)):.1f}",
                           "cvss-base-score": f"{r['cvss_score']:.1f}", "tags": [t for t in tags if t],
                           "precision": {"confirmed": "very-high", "probable": "high", "suspected": "medium"}.get(r.get("confidence"), "medium")},
        })
        locs = []
        for loc in r.get("location") or []:
            mm = re.match(r"^(.*?)(?::(\d+)(?:-\d+)?)?(?:#\S+)?$", loc.strip())
            path, line = mm.group(1), int(mm.group(2) or 1)
            if root and path.startswith(root):
                path = path[len(root):].lstrip("/")
            locs.append({"physicalLocation": {"artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                                              "region": {"startLine": line}}})
        if not locs:
            locs = [{"logicalLocations": [{"name": r.get("component", "")[:200], "kind": "module"}]}]
        first = (r.get("location") or [r.get("component", "")])[0]
        fp_key = "|".join([str(r.get("cwe", "")).upper(), re.sub(r":\d+(-\d+)?", "", str(first)).strip(), r.get("stack") or ""])
        results.append({
            "ruleId": r["id"],
            # stable across runs and line shifts, so code scanning tracks the same issue instead of opening a new one
            "partialFingerprints": {"vaptSquadFinding/v1": hashlib.sha256(fp_key.encode()).hexdigest()[:32]}, "level": LEVEL.get(r.get("priority"), "warning"),
            "message": {"text": f"[{r.get('priority')}/{r.get('impact')}] {r['title']}"},
            "locations": locs,
            "properties": {"status": r.get("status"), "nature": r.get("nature"), "owner": r.get("owner"),
                           "proof_level": r.get("proof_level"),
                           "window": r.get("window"), "cvss_vector": r.get("cvss_vector")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vapt-squad", "informationUri": "https://github.com/asembereng/vapt-squad",
                                "version": skill_version(), "rules": rules}},
            "results": results,
            "properties": {"profile": eng.get("profile"), "depth": eng.get("depth"), "mode": eng.get("mode")},
        }],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--include-draft", action="store_true")
    ap.add_argument("--target-root", default="", help="prefix to strip from locations (default: first local target)")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    fs = [f for f in sort_findings(load_findings(ws)) if f["meta"].get("status") != "Rejected"
          and (a.include_draft or f["meta"].get("status") != "Draft")]
    records = [to_record(f) for f in fs]
    errs = validate(records)
    final = ws / "assessment" / "final"
    final.mkdir(parents=True, exist_ok=True)
    (final / "findings.json").write_text(json.dumps({"engagement": {k: eng.get(k) for k in
                                                     ("client", "profile", "annex", "depth", "mode", "created_utc")},
                                                     "findings": records}, indent=2, ensure_ascii=False), encoding="utf-8")
    root = a.target_root or (eng["targets"]["local"][0] if eng["targets"]["local"] else "")
    (final / "findings.sarif").write_text(json.dumps(to_sarif(records, eng, root), indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Exported {len(records)} finding(s) to findings.json and findings.sarif")
    real = [e for e in errs if not e.startswith("(")]
    for e in errs:
        print(("SCHEMA " if not e.startswith("(") else "") + e)
    return 1 if real else 0


if __name__ == "__main__":
    sys.exit(main())
