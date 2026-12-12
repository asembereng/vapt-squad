#!/usr/bin/env python3
"""Build the findings register from findings/F-*.md.

  python scripts/build_register.py --workspace <dir>

Writes assessment/final/register.csv, and register.xlsx when openpyxl is installed.
Excludes findings with status Rejected unless --include-rejected.
"""
from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import crosswalk, load_findings, sort_findings, split_recommendation  # noqa: E402

COLUMNS = ["ID", "Title", "Priority", "Impact", "CVSS", "CVSS vector", "Status", "Nature", "Confidence",
           "Detected", "Component", "Category", "CWE", "Owner", "Effort", "Window", "Standards",
           "Reporter", "Validators", "Stack", "Prior", "Fix", "Workaround", "Retest criteria",
           "OWASP 2021*", "ASVS*", "ISO 27001:2022*", "PCI DSS 4.0*", "MITRE ATT&CK*"]

FILL = {"Critical-Silent": "7A0000", "Critical": "C00000", "High": "E36C09", "Medium": "F2C200",
        "Low": "6AA84F", "Info": "A6A6A6"}


def one_line(s: str, n: int = 600) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def rows_for(findings):
    rows = []
    for f in findings:
        m = f["meta"]
        rec = split_recommendation(f["sections"].get("recommendation", ""))
        cw = crosswalk(m.get("cwe"))
        rows.append([
            m.get("id", ""), m.get("title", ""), m.get("priority", ""), m.get("impact", ""), m.get("cvss_score", ""),
            m.get("cvss_vector", ""), m.get("status", ""), m.get("nature", ""), m.get("confidence", ""),
            m.get("detected", ""), m.get("component", ""), m.get("category", ""), m.get("cwe", ""),
            m.get("owner", ""), m.get("effort", ""), m.get("window", ""), "; ".join(m.get("standards") or []),
            m.get("reporter", ""), ", ".join(m.get("validators") or []), m.get("stack", ""), m.get("prior", ""),
            one_line(rec["fix"]), one_line(rec["workaround"]), one_line(rec["verification"]),
            "; ".join(cw["owasp2021"]), "; ".join(cw["asvs"]), "; ".join(cw["iso27001_2022"]),
            "; ".join(cw["pci_dss_4"]), "; ".join(m.get("attack") or cw["attack"]),
        ])
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--include-rejected", action="store_true")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    findings = [f for f in load_findings(ws) if a.include_rejected or f["meta"].get("status") != "Rejected"]
    findings = sort_findings(findings)
    rows = rows_for(findings)
    out = ws / "assessment" / "final"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "register.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        w.writerows(rows)
    print(f"register.csv: {len(rows)} finding(s) (* columns: indicative mapping from CWE, see assets/data/cwe-crosswalk.json)")
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        print("openpyxl not installed: skipped register.xlsx (pip install openpyxl)")
        return 0
    wb = Workbook()
    ws_ = wb.active
    ws_.title = "Findings"
    ws_.append(COLUMNS)
    for r in rows:
        ws_.append(r)
    hdr = PatternFill("solid", fgColor="0D0D0D")
    for c in ws_[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = hdr
        c.alignment = Alignment(vertical="center", wrap_text=True)
    widths = {"ID": 9, "Title": 48, "Priority": 14, "Impact": 8, "CVSS": 7, "CVSS vector": 30, "Status": 12,
              "Component": 30, "Category": 28, "Fix": 60, "Workaround": 45, "Retest criteria": 45, "Standards": 30}
    for i, col in enumerate(COLUMNS, 1):
        ws_.column_dimensions[get_column_letter(i)].width = widths.get(col, 13)
    pcol = COLUMNS.index("Priority") + 1
    for row in ws_.iter_rows(min_row=2):
        for c in row:
            c.alignment = Alignment(vertical="top", wrap_text=True)
        p = row[pcol - 1].value
        if p in FILL:
            row[pcol - 1].fill = PatternFill("solid", fgColor=FILL[p])
            row[pcol - 1].font = Font(bold=True, color="FFFFFF" if p not in ("Medium",) else "000000")
    ws_.freeze_panes = "C2"
    ws_.auto_filter.ref = ws_.dimensions
    # summary sheet
    s = wb.create_sheet("Summary")
    s.append(["Priority", "Open", "Total"])
    for p in FILL:
        tot = sum(1 for r in rows if r[2] == p)
        open_ = sum(1 for r in rows if r[2] == p and r[6] not in ("Fixed", "Accepted-Risk"))
        s.append([p, open_, tot])
    for c in s[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = hdr
    s.column_dimensions["A"].width = 18
    wb.save(out / "register.xlsx")
    print("register.xlsx written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
