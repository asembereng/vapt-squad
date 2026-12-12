#!/usr/bin/env python3
"""Check every finding against the schema and the severity rules.

  python scripts/validate_findings.py --workspace <dir> [--phase 4]

Exit 0 if no errors (warnings allowed), 1 if errors. Use --phase 4 or later to
enforce that no High/Critical finding is still in Draft.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import (CONFIDENCES, DETECTED, EFFORTS, IMPACTS, NATURES, PRIORITIES,  # noqa: E402
                     PRIORITY_RANK, REQUIRED_KEYS, STATUSES, WINDOWS, cvss_band, expected_priority,
                     load_engagement, load_findings, scan_secrets, score_float)

SEVERE = {"Critical-Silent", "Critical", "High"}


def check_cvss(vector: str, score: float) -> list[str]:
    msgs = []
    if not re.match(r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]", vector or ""):
        msgs.append(f"cvss_vector is not a valid CVSS 4.0 base vector: {vector!r}")
        return msgs
    try:
        from cvss import CVSS4  # type: ignore
        calc = float(CVSS4(vector).base_score)
        if abs(calc - score) > 0.05:
            msgs.append(f"cvss_score {score} does not match vector (computed {calc})")
    except ImportError:
        pass
    except Exception as e:  # noqa: BLE001
        msgs.append(f"cvss library could not parse vector: {e}")
    return msgs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--phase", type=int, default=3)
    a = ap.parse_args()

    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    strict = eng.get("validation") == "strict"
    findings = load_findings(ws)
    dpath = ws / "assessment" / "decisions.md"
    decisions_text = dpath.read_text(encoding="utf-8") if dpath.exists() else ""
    errors, warnings = [], []
    seen_ids = {}
    try:
        import cvss  # noqa: F401
        have_cvss = True
    except ImportError:
        have_cvss = False

    for f in findings:
        fid = f["path"].name
        E = lambda m: errors.append(f"{fid}: {m}")  # noqa: E731
        W = lambda m: warnings.append(f"{fid}: {m}")  # noqa: E731
        for e in f["errors"]:
            E(e)
        m = f["meta"]
        for k in REQUIRED_KEYS:
            if k not in m or m[k] in ("", None):
                if k == "validators" and isinstance(m.get(k), list):
                    continue
                E(f"missing '{k}'")
        if m.get("id") and f"{m['id']}.md" != f["path"].name:
            E(f"id '{m['id']}' does not match file name")
        if m.get("id") in seen_ids:
            E(f"duplicate id with {seen_ids[m['id']]}")
        seen_ids[m.get("id")] = fid

        def enum(key, allowed):
            if key in m and m[key] not in allowed:
                E(f"{key} '{m[key]}' not in {allowed}")
        enum("status", STATUSES); enum("nature", NATURES); enum("confidence", CONFIDENCES)
        enum("impact", IMPACTS); enum("priority", PRIORITIES); enum("detected", DETECTED)
        enum("effort", EFFORTS); enum("window", WINDOWS)

        validators = m.get("validators") if isinstance(m.get("validators"), list) else []
        reporter = m.get("reporter", "")
        if not re.match(r"^A\d{2}$", str(reporter)):
            E(f"reporter '{reporter}' is not an agent id like A03")
        if reporter in validators:
            E("reporter cannot validate their own finding")

        score = score_float(m.get("cvss_score"))
        if score < 0 or score > 10:
            E(f"cvss_score '{m.get('cvss_score')}' not a number 0–10")
        else:
            for msg in check_cvss(str(m.get("cvss_vector", "")), score):
                E(msg)
            impact, prio = m.get("impact"), m.get("priority")
            if impact in IMPACTS and prio in PRIORITIES:
                exp = expected_priority(score, impact)
                if prio == "Critical-Silent":
                    if impact != "MI4" or m.get("detected") != "no":
                        E("Critical-Silent requires impact MI4 and detected: no")
                elif PRIORITY_RANK[prio] > PRIORITY_RANK[exp]:
                    if m.get("priority_override") and m.get("id", "~") in decisions_text \
                            and PRIORITY_RANK[prio] - PRIORITY_RANK[exp] == 1:
                        W(f"priority lowered from {exp} to {prio} by documented override")
                    else:
                        E(f"priority {prio} is lower than required {exp} (CVSS band {cvss_band(score)}, {impact}); "
                          "lowering by one band needs 'priority_override: <reason>' and a decisions.md entry naming the id")
                if impact == "MI4" and m.get("detected") == "no" and prio != "Critical-Silent":
                    W("MI4 and not detected: consider priority Critical-Silent")

        status = m.get("status")
        prio = m.get("priority")
        if status == "Validated":
            if not validators:
                E("Validated with no validators")
            if prio in SEVERE and "A13" not in validators:
                E(f"{prio} finding Validated without A13")
            if strict and "A13" not in validators:
                E("strict validation: A13 must validate every finding")
        if m.get("nature") == "exploitation":
            if not {"A08", "A13"} <= set(validators):
                E("evidence of exploitation needs A08 and A13 as validators")
            if m.get("confidence") != "confirmed":
                E("evidence of exploitation must have confidence 'confirmed'")
        if a.phase >= 4 and prio in SEVERE and status == "Draft":
            E(f"{prio} finding still Draft at phase {a.phase}")

        for key in ["summary", "impact", "evidence", "recommendation"]:
            if not f["sections"].get(key, "").strip():
                E(f"section '{key}' missing or empty")
        rec = f["sections"].get("recommendation", "")
        for label in ["fix", "workaround", "verification"]:
            if rec and not re.search(label, rec, re.I) and not re.search(
                    {"fix": "correction", "workaround": "palliative", "verification": "vérification"}[label], rec, re.I):
                W(f"recommendation has no '{label}' part")
        for phrase in ["follow best practice", "implement proper", "consider using", "ensure proper"]:
            if phrase in rec.lower():
                W(f"recommendation contains vague phrase '{phrase}': make it specific to the stack")
        for hit in scan_secrets(f["raw"]):
            E(f"possible secret in finding: {hit}")

    # translations
    for lang in eng.get("lang", []):
        if lang == "en":
            continue
        tdir = ws / "assessment" / "findings" / lang
        missing = [f["path"].name for f in findings if not (tdir / f["path"].name).exists()]
        if missing and a.phase >= 7:
            warnings.append(f"{len(missing)} finding(s) not yet translated to '{lang}': {', '.join(missing[:10])}")

    print(f"Checked {len(findings)} finding(s). Errors: {len(errors)}. Warnings: {len(warnings)}.")
    if not have_cvss:
        print("Note: 'cvss' package not installed; CVSS scores were checked for format only (pip install cvss).")
    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARNING {w}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
