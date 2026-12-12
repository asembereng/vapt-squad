#!/usr/bin/env python3
"""Create the assessment workspace from engagement.json.

  python scripts/init_workspace.py --workspace <dir>

<dir> must contain assessment/engagement.json (written by preflight.py).
Existing files are never overwritten, so it is safe to run again (e.g. with --resume).
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import ASSETS, REFS, load_engagement, mandatory_items  # noqa: E402

ROLE_NAMES = {
    "A00": "Engagement Lead", "A01": "Domain & Business-Logic Analyst", "A02": "Threat Modelling Lead",
    "A03": "Web & API Tester", "A04": "Secure Code Reviewer", "A05": "Cryptography & Identity",
    "A06": "Mobile & Device", "A07": "Cloud, Infrastructure & Network", "A08": "Data Integrity & Forensics",
    "A09": "Resilience & Security Operations", "A10": "Supply Chain & DevSecOps", "A11": "Privacy & Compliance",
    "A12": "External Surface & Brand Integrity", "A13": "Independent Validator",
}

# Default coverage owner by keyword (first match wins)
OWNER_HINTS = [
    ("mobile", "A06"), ("device", "A06"), ("masvs", "A06"), ("apk", "A06"),
    ("tenant", "A03"), ("authorization", "A03"), ("endpoint", "A03"), ("csrf", "A03"), ("cors", "A03"),
    ("injection", "A03"), ("upload", "A03"), ("price", "A01"), ("payment", "A01"), ("maker", "A01"),
    ("two-person", "A01"), ("segregation", "A01"), ("workflow", "A01"), ("legal", "A01"), ("claims", "A01"),
    ("reconcil", "A08"), ("recomput", "A08"), ("audit trail", "A08"), ("ledger", "A08"), ("statistic", "A08"),
    ("crypto", "A05"), ("tls", "A05"), ("key", "A05"), ("mfa", "A05"), ("token", "A05"), ("signing", "A05"),
    ("dependenc", "A10"), ("ci/cd", "A10"), ("supply", "A10"), ("provenance", "A10"), ("sbom", "A10"),
    ("vendor", "A10"), ("secret", "A04"), ("sql", "A04"), ("sudo", "A04"), ("serializer", "A04"),
    ("personal data", "A11"), ("privacy", "A11"), ("retention", "A11"), ("vulnerable", "A11"),
    ("backup", "A09"), ("restore", "A09"), ("fallback", "A09"), ("outage", "A09"), ("ransomware", "A09"),
    ("logging", "A09"), ("portal", "A12"), ("domain", "A12"), ("spf", "A12"), ("defacement", "A12"),
    ("container", "A07"), ("database", "A07"), ("storage", "A07"), ("network", "A07"), ("ssh", "A07"),
    ("tenant admin", "A07"), ("conditional access", "A07"), ("nsg", "A07"),
]


def guess_owner(item: str, roster: list[str]) -> str:
    low = item.lower()
    for kw, role in OWNER_HINTS:
        if kw in low:
            return role if role in roster else "A00"
    return "A04" if "A04" in roster else "A00"


def write_if_absent(path: Path, content: str) -> bool:
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    a = ap.parse_args()

    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    base = ws / "assessment"
    for d in ["threat-model", "inventory", "findings", "evidence", "agent-reports", "sessions",
              "00-sealed", "final", "redacted", "scans", "rules", "patches", "fix-reviews"]:
        (base / d).mkdir(parents=True, exist_ok=True)

    created = []
    tpl = ASSETS / "templates"
    fills = {
        "{{CLIENT}}": eng.get("client") or "—", "{{PROFILE}}": eng["profile"], "{{DEPTH}}": eng["depth"],
        "{{ENGINE}}": eng["engine"], "{{ROSTER}}": ", ".join(f"{r} {ROLE_NAMES[r]}" for r in eng["roster"]),
    }

    def fill(text: str) -> str:
        for k, v in fills.items():
            text = text.replace(k, v)
        return text

    for name in ["board.md", "decisions.md", "doubts.md"]:
        if write_if_absent(base / name, fill((tpl / name).read_text(encoding="utf-8"))):
            created.append(name)

    # coverage matrix
    sources = [("core", REFS / "core-coverage.md"), (f"profile:{eng['profile']}", REFS / "profiles" / f"{eng['profile']}.md")]
    if eng.get("annex"):
        sources.append((f"annex:{eng['annex']}", REFS / "profiles" / f"annex-{eng['annex']}.md"))
    for s in eng.get("stacks", []):
        sources.append((f"stack:{s}", REFS / "stacks" / f"{s}.md"))
    rows, n = [], 0
    for src, path in sources:
        for item in mandatory_items(path):
            n += 1
            rows.append(f"| C-{n:03d} | {src} | {item} |  | {guess_owner(item, eng['roster'])} |  |")
    cov = ["# Coverage matrix", "",
           "Status: **Tested** (evidence ref required) · **Gap** (reason required) · **N/A** (reason required).",
           "No cell in the Status column may stay blank at Phase 4. Run `scripts/coverage_check.py`.", "",
           "| ID | Source | Item | Status | Owner | Evidence / reason |", "|---|---|---|---|---|---|"] + rows
    if write_if_absent(base / "coverage-matrix.md", "\n".join(cov) + "\n"):
        created.append(f"coverage-matrix.md ({n} items)")

    # agent reports
    for r in eng["roster"]:
        if write_if_absent(base / "agent-reports" / f"{r}.md",
                           f"# {r} — {ROLE_NAMES[r]}\n\n## Cards worked\n\n## Tested and passed (with evidence)\n\n"
                           f"## Findings raised\n\n## Doubts raised\n\n## Coverage gaps\n\n## Proposed new cards\n"):
            created.append(f"agent-reports/{r}.md")

    # inventories
    for inv in ["endpoints.md", "assets.md", "roles.md", "secrets-locations.md", "data-flows.md"]:
        write_if_absent(base / "inventory" / inv, f"# {inv[:-3].replace('-', ' ').title()}\n\n")

    # narratives per language
    for lang in eng.get("lang", ["en"]):
        for kind in ["exec", "technical"]:
            src = tpl / f"{kind}.{lang}.md"
            if src.exists() and write_if_absent(base / "final" / f"{kind}.{lang}.md", src.read_text(encoding="utf-8")):
                created.append(f"final/{kind}.{lang}.md")
        if lang != "en":
            (base / "findings" / lang).mkdir(exist_ok=True)

    write_if_absent(base / "redact-terms.txt",
                    "# One term per line: client names, hostnames, people, project code names to replace when redacting.\n")

    # prior findings → sealed
    prior = eng.get("prior")
    if prior:
        p = Path(prior).expanduser()
        if p.exists():
            dest = base / "00-sealed" / p.name
            if not dest.exists():
                (shutil.copytree if p.is_dir() else shutil.copy2)(p, dest)
                created.append(f"00-sealed/{p.name}")
        else:
            print(f"WARNING: --prior path not found: {prior}")

    # tool gaps → decisions log notice
    missing = [t for t, v in eng.get("tools", {}).items() if not v]
    if missing and "decisions.md" in created:
        with open(base / "decisions.md", "a", encoding="utf-8") as fh:
            fh.write(f"| {eng['created_utc']} | Tools missing at preflight: {', '.join(missing)} | preflight.py | A00 | |\n")

    print(f"Workspace ready at {base}")
    for c in created:
        print(f"  created {c}")
    if eng.get("dry_run"):
        print("Dry run: stop after presenting the plan (roster, task cards, coverage matrix, tool gaps).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
