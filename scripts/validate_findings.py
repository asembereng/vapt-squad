#!/usr/bin/env python3
"""Check every finding against the schema and the severity rules.

  python scripts/validate_findings.py --workspace <dir> [--phase 4]

Exit 0 if no errors (warnings allowed), 1 if errors. Use --phase 4 or later to
enforce that no High/Critical finding is still in Draft.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authlib  # noqa: E402
import sandboxlib  # noqa: E402
from _common import (CHECK_OUTCOMES, CHECKS, PROOF_LEVELS, CONFIDENCES, DETECTED, EFFORTS, IMPACTS, NATURES, PRIORITIES,  # noqa: E402
                     PRIORITY_RANK, REQUIRED_KEYS, STATUSES, WINDOWS, cvss_band, expected_priority,
                     load_engagement, load_findings, scan_secrets, score_float)

SEVERE = {"Critical-Silent", "Critical", "High"}


VECTOR_RX = r"^CVSS:4\.0/AV:[NALP]/AC:[LH]/AT:[NP]/PR:[NLH]/UI:[NPA]/VC:[HLN]/VI:[HLN]/VA:[HLN]/SC:[HLN]/SI:[HLN]/SA:[HLN]"


def scores_in_toolbox(ws: Path, eng: dict, vectors: list[str]) -> dict:
    """Compute CVSS 4.0 base scores with the toolbox's cvss package when it is not installed here."""
    if (eng.get("sandbox") or {}).get("mode") not in sandboxlib.CONTAINER_MODES or not vectors or sandboxlib.in_toolbox():
        return {}
    rt = sandboxlib.find_runtime()
    labels = sandboxlib.image_labels(rt, sandboxlib.image_ref((eng.get("sandbox") or {}).get("variant", "slim")))
    if not rt.get("ok") or labels is None:
        return {}
    code = ("import json,sys\nfrom cvss import CVSS4\nout={}\nfor v in json.loads(sys.argv[1]):\n"
            "    try: out[v]=float(CVSS4(v).base_score)\n    except Exception as e: out[v]=str(e)\nprint(json.dumps(out))")
    argv = sandboxlib.run_args(rt, ws, eng, ["python3", "-c", code, json.dumps(vectors)], offline=True)
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        return json.loads(p.stdout.strip().splitlines()[-1]) if p.returncode == 0 else {}
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return {}


def check_cvss(vector: str, score: float, computed: dict | None = None) -> list[str]:
    msgs = []
    if not re.match(VECTOR_RX, vector or ""):
        msgs.append(f"cvss_vector is not a valid CVSS 4.0 base vector: {vector!r}")
        return msgs
    if computed and vector in computed:
        calc = computed[vector]
        if isinstance(calc, str):
            msgs.append(f"cvss library could not parse vector: {calc}")
        elif abs(calc - score) > 0.05:
            msgs.append(f"cvss_score {score} does not match vector (computed {calc}, in the toolbox)")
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


HEDGE = re.compile(r"\b(potential(ly)?|possibl[ey]|may|might|could|theoretical(ly)?|likely|suspected)\b", re.I)
HEDGE_BODY = re.compile(r"\b(theoretical(ly)?|potentially|could potentially|might possibly|in theory)\b", re.I)
IMPACT_LED = re.compile(r"^(complete|full|total|critical|massive)\b|\b(leads? to|allows? (an )?attackers?|enables? (an )?attackers?|resulting in)\b", re.I)
LOC = re.compile(r"^(?P<path>[^\s:#]+?)(?::(?P<line>\d+)(?:-(?P<end>\d+))?)?(?:#(?P<sym>[\w.$:<>-]+))?$")


def parse_checks(value) -> tuple[dict, list]:
    items = value if isinstance(value, list) else ([] if value in (None, "", "none") else [value])
    out, bad = {}, []
    for raw in items:
        name, _, outcome = str(raw).partition("=")
        name, outcome = name.strip().lower(), outcome.strip().upper().replace("NA", "N/A").replace("N//A", "N/A")
        if name not in CHECKS or outcome not in CHECK_OUTCOMES:
            bad.append(str(raw))
        else:
            out[name] = outcome
    return out, bad


def check_locations(value, targets: list) -> list:
    """Return (message, is_error) for each cited location that cannot be found in a local target."""
    items = value if isinstance(value, list) else ([] if not value or value == "none" else [value])
    roots = [t.resolve() for t in targets if t.exists()]
    roots = [r.parent if r.is_file() else r for r in roots]
    msgs = []
    if not roots:
        return msgs
    for raw in items:
        loc = str(raw).strip()
        if not loc or "://" in loc or " " in loc or loc.startswith("/api") or loc.upper().startswith(("GET", "POST", "PUT", "DELETE", "PATCH")):
            continue  # an endpoint or URL, not a file
        mt = LOC.match(loc)
        if not mt:
            continue
        rel = mt.group("path").lstrip("./")
        found = None
        for r in roots:
            cand = (r / rel).resolve()
            if (cand == r or r in cand.parents) and cand.is_file():
                found = cand
                break
        if not found:
            msgs.append((f"location '{loc}': file not found in the target (check the path; invented locations are rejected)", True))
            continue
        if not mt.group("line"):
            msgs.append((f"location '{loc}': add the line number (path:line) so it can be checked", False))
            continue
        lines = found.read_text(encoding="utf-8", errors="ignore").splitlines()
        line = int(mt.group("line"))
        end = int(mt.group("end") or line)
        if line < 1 or end > len(lines) or end < line:
            msgs.append((f"location '{loc}': line out of range (file has {len(lines)} lines)", True))
            continue
        sym = mt.group("sym")
        if sym:
            window = "\n".join(lines[max(0, line - 16):end + 15])
            if sym not in window:
                msgs.append((f"location '{loc}': symbol '{sym}' not found within 15 lines of line {line}", True))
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
    computed = {} if have_cvss else scores_in_toolbox(
        ws, eng, sorted({str(f["meta"].get("cvss_vector", "")) for f in findings if re.match(VECTOR_RX, str(f["meta"].get("cvss_vector", "")))}))

    targets = [Path(x) for x in (eng.get("targets") or {}).get("local", [])]
    cred_terms = authlib.secret_terms(eng.get("auth") or {})
    lab_canaries = set((eng.get("lab") or {}).get("canaries") or [])
    lab_secrets = ws / "assessment" / "lab" / "accounts.json"
    if lab_secrets.exists():  # synthetic lab passwords, sessions and tokens must not appear in findings either
        for acc in json.loads(lab_secrets.read_text(encoding="utf-8")).get("accounts", []):
            for field in ("password", "session", "token"):
                if acc.get(field) and len(acc[field]) >= 8:
                    cred_terms[acc[field]] = f"$VAPT_LAB_{acc.get('key', 'ROLE')}_{field.upper()}"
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
            for msg in check_cvss(str(m.get("cvss_vector", "")), score, computed):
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

        # validator checklist
        checks, bad_tokens = parse_checks(m.get("checks"))
        for tok in bad_tokens:
            E(f"checks entry '{tok}' is not rule=OUTCOME with a known rule and outcome {CHECK_OUTCOMES}")
        if any(v == "FAIL" for v in checks.values()) and status != "Rejected":
            failed = [k for k, v in checks.items() if v == "FAIL"]
            E(f"check(s) {', '.join(failed)} FAIL: a finding that fails a check must be Rejected")
        if any(v == "UNKNOWN" for v in checks.values()) and status not in ("Draft", "Disputed"):
            E("checks still UNKNOWN: resolve them (PASS or N/A) before the finding leaves Draft/Disputed")
        if status in ("Validated", "Accepted-Risk", "Fixed"):
            missing = [k for k in CHECKS if k not in checks]
            if missing:
                E(f"{status} without the validator checklist: missing {', '.join(missing)} "
                  "(header 'checks: [code-exists=PASS, ...]', see finding-schema.md)")
        validation_text = f["sections"].get("validation", "").lower()
        for k, v in checks.items():
            if v == "N/A" and k not in validation_text:
                W(f"check {k} is N/A without a reason naming it in the Validation section")

        # proof level
        pl = str(m.get("proof_level", "") or "").upper()
        if pl and pl not in PROOF_LEVELS:
            E(f"proof_level '{pl}' not in {list(PROOF_LEVELS)}")
        elif status in ("Validated", "Accepted-Risk", "Fixed") and m.get("nature") != "exploitation" and not pl:
            E(f"{status} without proof_level (P0–P4, see finding-schema.md)")
        if pl == "P0" and status in ("Validated", "Accepted-Risk", "Fixed"):
            E("proof_level P0 (scanner or pattern only) cannot be Validated: trace it (P1) or reject it")
        if pl == "P0" and m.get("confidence") != "suspected":
            E("proof_level P0 means confidence 'suspected'")
        if m.get("confidence") == "confirmed" and pl in ("", "P0") and m.get("nature") != "exploitation":
            E("confidence 'confirmed' needs proof_level P1 or higher")
        if m.get("proof_blocked") and pl in ("P3", "P4"):
            E("proof_blocked is for findings stopped before impact could be shown; P3/P4 were reached")
        if lab_canaries and pl in ("P3", "P4"):
            named = set(re.findall(r"CANARY-[A-Z0-9-]*[A-Z0-9]", f["raw"]))
            if not named & lab_canaries:
                W(f"{pl} with a lab running: name the canary record that was read or changed "
                  f"({', '.join(sorted(lab_canaries)[:4])}…), so the proof shows nothing else was touched")
            elif named - lab_canaries:
                W(f"unknown canary id(s) {', '.join(sorted(named - lab_canaries))}: use the ids in assessment/lab/lab.md")
        if m.get("proof_blocked") and "block" not in f["sections"].get("evidence", "").lower():
            W("proof_blocked set: say in Evidence what external constraint stopped the proof (not a security control)")

        # test-account credentials must never appear (write $username, $password, $totp, $token)
        for val, ph in cred_terms.items():
            if val in f["raw"]:
                E(f"contains the value of a test credential: replace it with {ph}")

        # every cited code location must exist (anti-hallucination)
        for msg, is_error in check_locations(m.get("location"), targets):
            (E if is_error else W)(msg)

        # writing rules: name the defect and where it is; no hedging; no impact-led titles
        title = str(m.get("title", ""))
        if HEDGE.search(title):
            W(f"title hedges ('{HEDGE.search(title).group(0)}'): settle the finding or drop it")
        if IMPACT_LED.search(title):
            W("title leads with impact: name the defect and where it is; impact belongs in priority and Impact")
        for sec in ("summary", "impact"):
            h = HEDGE_BODY.search(f["sections"].get(sec, ""))
            if h and status == "Validated":
                W(f"{sec} hedges ('{h.group(0)}'): claim only what was observed")

    # same weakness, very different scores: ask for a reason (consistency of CVSS vectors)
    by_cwe = {}
    for f in findings:
        m = f["meta"]
        if m.get("status") in ("Rejected",):
            continue
        for c in str(m.get("cwe", "")).replace(",", " ").split():
            if c.upper().startswith("CWE-"):
                by_cwe.setdefault(c.upper(), []).append((score_float(m.get("cvss_score")), m.get("id")))
    for c, items in by_cwe.items():
        items = [x for x in items if 0 <= x[0] <= 10]
        if len(items) > 1 and max(items)[0] - min(items)[0] > 2.0:
            warnings.append(f"{c}: CVSS scores range from {min(items)[0]} ({min(items)[1]}) to {max(items)[0]} ({max(items)[1]}); "
                            "if the difference is real (role, data, reach), say why in each finding")

    # translations
    for lang in eng.get("lang", []):
        if lang == "en":
            continue
        tdir = ws / "assessment" / "findings" / lang
        missing = [f["path"].name for f in findings if not (tdir / f["path"].name).exists()]
        if missing and a.phase >= 7:
            warnings.append(f"{len(missing)} finding(s) not yet translated to '{lang}': {', '.join(missing[:10])}")

    print(f"Checked {len(findings)} finding(s). Errors: {len(errors)}. Warnings: {len(warnings)}.")
    if not have_cvss and computed:
        print("Note: CVSS scores were computed in the toolbox ('cvss' package not installed here).")
    elif not have_cvss:
        print("Note: 'cvss' package not installed; CVSS scores were checked for format only "
              "(pip install cvss, or use --sandbox toolbox, which includes it).")
    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARNING {w}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
