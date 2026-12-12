"""Shared helpers for vapt-squad scripts. Standard library only."""
from __future__ import annotations

import json
import re
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
REFS = SKILL_DIR / "references"
ASSETS = SKILL_DIR / "assets"

PROFILES = ["gov-critical", "gov-finance", "fintech", "health", "ngo-donor",
            "enterprise", "saas", "web-commerce", "generic"]
STACKS = ["django", "odoo", "m365-azure", "flutter-android", "laravel", "dotnet",
          "node", "generic-web"]
DEPTHS = ["quick", "standard", "deep", "assurance"]

PRIORITIES = ["Critical-Silent", "Critical", "High", "Medium", "Low", "Info"]
PRIORITY_RANK = {p: i for i, p in enumerate(PRIORITIES)}  # lower = more severe
STATUSES = ["Draft", "Validated", "Disputed", "Rejected", "Accepted-Risk", "Fixed"]
NATURES = ["vulnerability", "exploitation"]
CONFIDENCES = ["confirmed", "probable", "suspected"]
IMPACTS = ["MI0", "MI1", "MI2", "MI3", "MI4"]
EFFORTS = ["S", "M", "L"]
WINDOWS = ["0-7", "0-30", "30-90", "90+", "next-release"]
DETECTED = ["yes", "no", "partial"]

MI_BAND = {"MI4": "Critical", "MI3": "High", "MI2": "Medium", "MI1": "Low", "MI0": "Info"}

REQUIRED_KEYS = ["id", "title", "status", "reporter", "validators", "component", "category",
                 "cwe", "nature", "confidence", "cvss_vector", "cvss_score", "impact",
                 "priority", "detected", "effort", "owner", "window", "standards"]

BODY_SECTIONS = {
    "summary": ["Summary", "Résumé"],
    "impact": ["Impact"],
    "evidence": ["Evidence and reproduction", "Evidence", "Preuves et reproduction", "Preuves"],
    "recommendation": ["Recommendation", "Recommendations", "Recommandation", "Recommandations"],
}

SECRET_PATTERNS = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("password assignment", re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?(?!\*+|<|\[|redacted|REDACTED|xxx|\$\{|\{\{|os\.environ|env\()[^\s'\"]{8,}")),
]


def cvss_band(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Info"


def more_severe(a: str, b: str) -> str:
    return a if PRIORITY_RANK.get(a, 99) <= PRIORITY_RANK.get(b, 99) else b


def expected_priority(score: float, impact: str) -> str:
    return more_severe(cvss_band(score), MI_BAND.get(impact, "Info"))


def _parse_value(raw: str):
    v = raw.strip()
    # strip inline comments (only when preceded by whitespace)
    v = re.split(r"\s+#\s", v, maxsplit=1)[0].strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        return [x.strip().strip("'\"") for x in inner.split(",") if x.strip()] if inner else []
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    return v


def parse_finding(path: Path) -> dict:
    """Return {'meta': dict, 'sections': dict, 'raw': str, 'path': Path, 'errors': [...]}."""
    text = path.read_text(encoding="utf-8")
    out = {"meta": {}, "sections": {}, "raw": text, "path": path, "errors": []}
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text, re.S)
    if not m:
        out["errors"].append("missing header block between '---' lines")
        body = text
    else:
        for line in m.group(1).splitlines():
            if not line.strip() or line.strip().startswith("#"):
                continue
            if ":" not in line:
                out["errors"].append(f"header line not 'key: value': {line!r}")
                continue
            k, v = line.split(":", 1)
            out["meta"][k.strip()] = _parse_value(v)
        body = m.group(2)
    # sections
    parts = re.split(r"^##\s+(.+?)\s*$", body, flags=re.M)
    for i in range(1, len(parts), 2):
        heading = parts[i].strip()
        content = parts[i + 1].strip() if i + 1 < len(parts) else ""
        for key, names in BODY_SECTIONS.items():
            if any(heading.lower() == n.lower() for n in names):
                out["sections"][key] = content
        if heading.lower() == "validation":
            out["sections"]["validation"] = content
    return out


def load_findings(ws: Path) -> list[dict]:
    fdir = ws / "assessment" / "findings"
    if not fdir.exists():
        return []
    files = sorted(p for p in fdir.glob("F-*.md"))
    return [parse_finding(p) for p in files]


def load_engagement(ws: Path) -> dict:
    p = ws / "assessment" / "engagement.json"
    if not p.exists():
        raise SystemExit(f"engagement.json not found at {p}. Run preflight.py first.")
    return json.loads(p.read_text(encoding="utf-8"))


def mandatory_items(md_path: Path) -> list[str]:
    """Extract '- [ ] item' lines under a '## Mandatory coverage' heading."""
    if not md_path.exists():
        return []
    text = md_path.read_text(encoding="utf-8")
    m = re.search(r"^##\s+(?:Additional\s+)?mandatory coverage.*?$(.*?)(?=^##\s|\Z)", text, re.S | re.M | re.I)
    if not m:
        return []
    return [re.sub(r"^\s*-\s*\[\s*\]\s*", "", l).strip()
            for l in m.group(1).splitlines() if re.match(r"^\s*-\s*\[\s*\]", l)]


def score_float(v) -> float:
    try:
        return float(str(v).replace(",", "."))
    except (TypeError, ValueError):
        return -1.0


def scan_secrets(text: str) -> list[str]:
    hits = []
    for name, rx in SECRET_PATTERNS:
        for mm in rx.finditer(text):
            hits.append(f"{name}: '{mm.group(0)[:12]}…'")
    return hits


REC_LABELS = {
    "fix": r"fix|correction",
    "workaround": r"short[- ]term workaround|workaround|mesure palliative(?: à court terme)?",
    "verification": r"verification|vérification|retest|contre-test",
}


def split_recommendation(text: str) -> dict:
    """Split a recommendation into fix / workaround / verification using **Label:** markers."""
    out = {"fix": "", "workaround": "", "verification": ""}
    pattern = re.compile(r"\*\*\s*(" + "|".join(REC_LABELS.values()) + r")\s*:?\s*\*\*\s*:?", re.I)
    marks = list(pattern.finditer(text))
    if not marks:
        out["fix"] = text.strip()
        return out
    for i, mk in enumerate(marks):
        label = mk.group(1).lower()
        key = next(k for k, rx in REC_LABELS.items() if re.fullmatch(rx, label, re.I))
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        out[key] = text[mk.end():end].strip()
    return out


def sort_findings(findings: list[dict]) -> list[dict]:
    def key(f):
        m = f["meta"]
        return (PRIORITY_RANK.get(m.get("priority"), 99), -score_float(m.get("cvss_score")), m.get("id", ""))
    return sorted(findings, key=key)
