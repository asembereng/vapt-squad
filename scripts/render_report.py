#!/usr/bin/env python3
"""Render the executive and technical reports (and the retest plan) in every requested language.

  python scripts/render_report.py --workspace <dir> [--format md,docx,pdf] [--brand neutral|noir-gold|client|<file.json>]

Reads the A00 narratives assessment/final/{exec,technical}.<lang>.md, fills the
{{PLACEHOLDERS}} from findings, coverage and engagement data, and writes
  final/<kind>.<lang>.report.md  (+ .docx with python-docx, + .pdf with LibreOffice)
  final/retest-plan.<lang>.md
For French, findings are taken from findings/fr/F-###.md when present.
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
from _common import (IMPACTS, crosswalk, PRIORITIES, load_engagement, load_findings, parse_finding,  # noqa: E402
                     sort_findings, split_recommendation)

L = {
    "en": {
        "classification": "CONFIDENTIAL – {client} – Restricted distribution",
        "engagement": "Engagement", "client": "Client", "targets": "Targets", "profile": "Profile",
        "depth": "Depth", "mode": "Mode", "engine": "Engine and models", "validation": "Validation",
        "date": "Date", "standards": "Standards", "prepared": "Prepared by",
        "priority": "Priority", "open": "Open", "closed": "Closed / accepted", "total": "Total",
        "id": "ID", "title": "Title", "impact": "Impact", "status": "Status", "owner": "Owner",
        "window": "Window", "effort": "Effort", "findings": "Findings", "control": "Control",
        "failing": "Findings", "none": "None.", "item": "Item", "source": "Source", "reason": "Reason",
        "coverage_line": "{tested} of {total} coverage items tested ({pct}%), {gap} gaps, {na} not applicable.",
        "gaps": "Gaps (not tested)", "na": "Not applicable", "blank": "Not yet decided",
        "quick_win": "quick win", "no_prior": "No prior findings were supplied for comparison.",
        "prior_col": "Prior finding", "window_names": {"0-7": "Within 7 days / before go-live", "0-30": "Within 30 days",
                                                      "30-90": "30 to 90 days", "90+": "After 90 days",
                                                      "next-release": "Next planned release"},
        "component": "Component", "nature": "Nature", "confidence": "Confidence", "cvss": "CVSS 4.0",
        "detected": "Detected by monitoring", "validators": "Validated by", "fix": "Fix",
        "workaround": "Short-term workaround", "verification": "Verification",
        "summary": "Summary", "impact_h": "Impact", "evidence": "Evidence and reproduction",
        "recommendation": "Recommendation", "untranslated": "",
        "retest_title": "Retest plan", "retest_intro": "Retest every Critical and High finding, and any other finding marked fixed, using the criteria below.",
        "criteria": "Retest criteria", "result": "Result (pass/fail, date, tester)",
        "nature_v": {"vulnerability": "Vulnerability (could be exploited)", "exploitation": "Evidence of exploitation"},
        "heat_note": "Rows: priority. Columns: mission impact (MI4 = core outcome integrity).",
        "framework": "Framework", "declared": "Controls cited by the assessors",
        "indicative": "Indicative mapping from each finding's CWE",
        "indicative_note": "Derived automatically from a fixed CWE crosswalk at control-family level. It orients audit work; it does not certify compliance.",
    },
    "fr": {
        "classification": "CONFIDENTIEL – {client} – Diffusion restreinte",
        "engagement": "Mission", "client": "Client", "targets": "Cibles", "profile": "Profil",
        "depth": "Profondeur", "mode": "Mode", "engine": "Moteur et modèles", "validation": "Validation",
        "date": "Date", "standards": "Référentiels", "prepared": "Préparé par",
        "priority": "Priorité", "open": "Ouverts", "closed": "Clos / acceptés", "total": "Total",
        "id": "ID", "title": "Intitulé", "impact": "Impact", "status": "Statut", "owner": "Responsable",
        "window": "Délai", "effort": "Effort", "findings": "Constats", "control": "Exigence",
        "failing": "Constats", "none": "Aucun.", "item": "Point", "source": "Source", "reason": "Motif",
        "coverage_line": "{tested} points de couverture testés sur {total} ({pct} %), {gap} lacune(s), {na} non applicable(s).",
        "gaps": "Lacunes (non testé)", "na": "Non applicable", "blank": "Non encore statué",
        "quick_win": "gain rapide", "no_prior": "Aucun constat antérieur n'a été fourni pour comparaison.",
        "prior_col": "Constat antérieur", "window_names": {"0-7": "Sous 7 jours / avant mise en production", "0-30": "Sous 30 jours",
                                                         "30-90": "De 30 à 90 jours", "90+": "Au-delà de 90 jours",
                                                         "next-release": "Prochaine version planifiée"},
        "component": "Composant", "nature": "Nature", "confidence": "Niveau de confiance", "cvss": "CVSS 4.0",
        "detected": "Détecté par la supervision", "validators": "Validé par", "fix": "Correction",
        "workaround": "Mesure palliative à court terme", "verification": "Vérification",
        "summary": "Résumé", "impact_h": "Impact", "evidence": "Preuves et reproduction",
        "recommendation": "Recommandation", "untranslated": "*(Constat non encore traduit ; texte original en anglais.)*",
        "retest_title": "Plan de contre-test", "retest_intro": "Contre-tester chaque constat Critique et Élevé, ainsi que tout constat déclaré corrigé, selon les critères ci-dessous.",
        "criteria": "Critères de contre-test", "result": "Résultat (conforme/non conforme, date, testeur)",
        "nature_v": {"vulnerability": "Vulnérabilité (exploitation possible)", "exploitation": "Preuve d'exploitation (avérée)"},
        "heat_note": "Lignes : priorité. Colonnes : impact sur la mission (MI4 = intégrité du résultat principal).",
        "framework": "Référentiel", "declared": "Exigences citées par les évaluateurs",
        "indicative": "Correspondance indicative à partir du CWE de chaque constat",
        "indicative_note": "Établie automatiquement à partir d'une table de correspondance CWE au niveau des familles de contrôles. Elle oriente le travail d'audit ; elle ne vaut pas certification de conformité.",
    },
}
PRIO_FR = {"Critical-Silent": "Critique – Silencieuse", "Critical": "Critique", "High": "Élevée", "Medium": "Moyenne",
           "Low": "Faible", "Info": "Information"}
STATUS_FR = {"Draft": "Brouillon", "Validated": "Validé", "Disputed": "Contesté", "Rejected": "Rejeté",
             "Accepted-Risk": "Risque accepté", "Fixed": "Corrigé"}
BRAND_DIR = Path(__file__).resolve().parent.parent / "assets" / "brands"


def load_brand(name: str, ws: Path) -> dict:
    """neutral | noir-gold | client (assessment/final/brand.json) | path to a brand JSON file."""
    cand = [ws / "assessment" / "final" / "brand.json"] if name == "client" else [Path(name), BRAND_DIR / f"{name}.json"]
    for p in cand:
        if p.suffix == ".json" and p.exists():
            b = json.loads(p.read_text(encoding="utf-8"))
            break
    else:
        b = json.loads((BRAND_DIR / "neutral.json").read_text(encoding="utf-8"))
    return {"primary": str(b.get("primary", "#222222")).lstrip("#"), "accent": str(b.get("accent", "#777777")).lstrip("#"),
            "font": b.get("font", "Calibri"), "fallback": b.get("fallback", "Arial"), "by": b.get("by", "")}
CLOSED = {"Fixed", "Accepted-Risk", "Rejected"}


def tp(lang, prio):
    return PRIO_FR.get(prio, prio) if lang == "fr" else prio


def ts(lang, st):
    return STATUS_FR.get(st, st) if lang == "fr" else st


def localized(ws: Path, f: dict, lang: str) -> tuple[str, dict, bool]:
    """Return (title, sections, translated) for a finding in the given language."""
    if lang != "en":
        tr = ws / "assessment" / "findings" / lang / f["path"].name
        if tr.exists():
            t = parse_finding(tr)
            return t["meta"].get("title") or f["meta"].get("title"), t["sections"], True
        return f["meta"].get("title"), f["sections"], False
    return f["meta"].get("title"), f["sections"], True


def num(lang, x):
    return str(x).replace(".", ",") if lang == "fr" else str(x)


def table(headers, rows):
    if not rows:
        return ""
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    for r in rows:
        out.append("| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in r) + " |")
    return "\n".join(out)


def build_placeholders(ws: Path, eng: dict, findings: list[dict], lang: str, brand_by: str = "") -> dict:
    t = L[lang]
    sep = " :" if lang == "fr" else ":"
    title_of = lambda f: localized(ws, f, lang)[0]  # noqa: E731
    client = eng.get("client") or "—"
    targets = ", ".join(eng["targets"]["local"] + eng["targets"]["urls"]) or "—"
    src = eng.get("source") or {}
    if src.get("commit"):
        targets = f"{src['url']} @ {src['commit'][:12]}" + (f", {', '.join(eng['targets']['urls'])}" if eng["targets"]["urls"] else "")
    models = ", ".join([eng.get("model") or "unknown"] + (eng.get("cross_model") or []))
    ph = {}
    ph["CLASSIFICATION"] = t["classification"].format(client=client)
    ph["ENGAGEMENT"] = table([t["engagement"], ""], [
        [t["client"], client], [t["targets"], targets],
        [t["profile"], eng["profile"] + (f" + {eng['annex']}" if eng.get("annex") else "")],
        [t["depth"], eng["depth"]], [t["mode"], eng["mode"]],
        [t["engine"], f"{eng['engine']} — {models}"], [t["validation"], eng["validation"]],
        [t["standards"], ", ".join(eng.get("standards", []))], [t["date"], eng.get("created_utc", "")[:10]],
    ] + ([[t["prepared"], brand_by]] if brand_by else []))

    # stats
    rows = []
    for p in PRIORITIES:
        fs = [f for f in findings if f["meta"].get("priority") == p]
        if not fs:
            continue
        op = sum(1 for f in fs if f["meta"].get("status") not in CLOSED)
        rows.append([tp(lang, p), op, len(fs) - op, len(fs)])
    ph["STATS"] = table([t["priority"], t["open"], t["closed"], t["total"]], rows) or t["none"]

    # heatmap
    hm = []
    for p in PRIORITIES:
        counts = [sum(1 for f in findings if f["meta"].get("priority") == p and f["meta"].get("impact") == i)
                  for i in reversed(IMPACTS)]
        if sum(counts):
            hm.append([tp(lang, p)] + [c or "·" for c in counts])
    ph["HEATMAP"] = (table([t["priority"]] + list(reversed(IMPACTS)), hm) + f"\n\n*{t['heat_note']}*") if hm else ""

    # top findings
    top = [f for f in findings if f["meta"].get("status") not in CLOSED][:5]
    ph["TOP_FINDINGS"] = "\n".join(
        f"- **{f['meta'].get('id')} ({tp(lang, f['meta'].get('priority'))}, {f['meta'].get('impact')})** — "
        f"{title_of(f)} · {t['owner']}{sep} {f['meta'].get('owner')} · {t['window']}{sep} "
        f"{t['window_names'].get(f['meta'].get('window'), f['meta'].get('window'))}"
        for f in top) or t["none"]

    # findings table
    ph["FINDINGS_TABLE"] = table([t["id"], t["title"], t["priority"], t["impact"], "CVSS", t["status"], t["owner"], t["window"]],
                                 [[f["meta"].get("id"), title_of(f), tp(lang, f["meta"].get("priority")),
                                   f["meta"].get("impact"), num(lang, f["meta"].get("cvss_score")), ts(lang, f["meta"].get("status")),
                                   f["meta"].get("owner"), f["meta"].get("window")] for f in findings]) or t["none"]

    # findings detail
    details = []
    for f in findings:
        m = f["meta"]
        title, s, translated = localized(ws, f, lang)
        note = "" if translated else t["untranslated"]
        rec = split_recommendation(s.get("recommendation", ""))
        block = [f"### {m.get('id')} — {title}", ""]
        if note:
            block += [note, ""]
        block.append(table(["", ""], [
            [t["priority"], tp(lang, m.get("priority"))], [t["impact"], m.get("impact")],
            [t["cvss"], f"{num(lang, m.get('cvss_score'))} `{m.get('cvss_vector')}`"],
            [t["nature"], t["nature_v"].get(m.get("nature"), m.get("nature"))],
            [t["confidence"], m.get("confidence")], [t["detected"], m.get("detected")],
            [t["component"], m.get("component")], ["CWE / OWASP", f"{m.get('cwe')} · {m.get('category')}"],
            [t["standards"], "; ".join(m.get("standards") or [])], [t["owner"], m.get("owner")],
            [t["effort"], m.get("effort")], [t["window"], t["window_names"].get(m.get("window"), m.get("window"))],
            [t["status"], ts(lang, m.get("status"))], [t["validators"], ", ".join(m.get("validators") or [])],
        ]))
        block += ["", f"#### {t['summary']}", "", s.get("summary", ""), "",
                  f"#### {t['impact_h']}", "", s.get("impact", ""), "",
                  f"#### {t['evidence']}", "", s.get("evidence", ""), "",
                  f"#### {t['recommendation']}", "",
                  f"**{t['fix']}{sep}** {rec['fix']}", "",
                  f"**{t['workaround']}{sep}** {rec['workaround'] or '—'}", "",
                  f"**{t['verification']}{sep}** {rec['verification'] or '—'}", ""]
        details.append("\n".join(block))
    ph["FINDINGS_DETAIL"] = "\n\n".join(details) or t["none"]

    # roadmap
    order = ["0-7", "0-30", "30-90", "90+", "next-release"]
    eff = {"S": 0, "M": 1, "L": 2}
    rm = []
    for w in order:
        fs = [f for f in findings if f["meta"].get("window") == w and f["meta"].get("status") not in CLOSED]
        if not fs:
            continue
        fs.sort(key=lambda f: (eff.get(f["meta"].get("effort"), 3), PRIORITIES.index(f["meta"].get("priority"))
                               if f["meta"].get("priority") in PRIORITIES else 9))
        rm.append(f"**{t['window_names'][w]}**\n")
        rm.append(table([t["id"], t["title"], t["priority"], t["effort"], t["owner"]],
                        [[f["meta"].get("id"), title_of(f) + (f" *({t['quick_win']})*" if f["meta"].get("effort") == "S"
                          and f["meta"].get("priority") in ("Critical-Silent", "Critical", "High") else ""),
                          tp(lang, f["meta"].get("priority")), f["meta"].get("effort"), f["meta"].get("owner")] for f in fs]))
        rm.append("")
    ph["ROADMAP"] = "\n".join(rm) or t["none"]

    # compliance map
    comp = {}
    for f in findings:
        if f["meta"].get("status") in ("Rejected",):
            continue
        for s in f["meta"].get("standards") or []:
            comp.setdefault(s, []).append(f["meta"].get("id"))
    declared = table([t["control"], t["failing"]], [[k, ", ".join(v)] for k, v in sorted(comp.items())]) or t["none"]
    xw = {}
    for f in findings:
        if f["meta"].get("status") == "Rejected":
            continue
        cw = crosswalk(f["meta"].get("cwe"))
        if f["meta"].get("attack"):
            cw["attack"] = f["meta"]["attack"] if isinstance(f["meta"]["attack"], list) else [f["meta"]["attack"]]
        for fw, label in (("owasp2021", "OWASP Top 10 2021"), ("asvs", "ASVS 4.0.3"), ("iso27001_2022", "ISO/IEC 27001:2022"),
                          ("pci_dss_4", "PCI DSS 4.0"), ("attack", "MITRE ATT&CK")):
            for ctl in cw[fw]:
                xw.setdefault((label, ctl), []).append(f["meta"].get("id"))
    ind = table([t["framework"], t["control"], t["failing"]], [[k[0], k[1], ", ".join(v)] for k, v in sorted(xw.items())])
    ph["COMPLIANCE_MAP"] = f"**{t['declared']}**\n\n{declared}" + (f"\n\n**{t['indicative']}**\n\n{ind}\n\n*{t['indicative_note']}*" if ind else "")

    # coverage
    cs_path = ws / "assessment" / "final" / "coverage-summary.json"
    if cs_path.exists():
        cs = json.loads(cs_path.read_text(encoding="utf-8"))
        c = cs["counts"]
        parts = [t["coverage_line"].format(tested=c["Tested"], total=cs["total"], pct=num(lang, cs["percent_tested"]),
                                           gap=c["Gap"], na=c["N/A"])]
        if cs["gaps"]:
            parts += ["", f"**{t['gaps']}**", "", table([t["id"], t["item"], t["reason"]],
                                                         [[g["id"], g["item"], g["note"]] for g in cs["gaps"]])]
        if cs.get("blank"):
            parts += ["", f"**{t['blank']}**: {len(cs['blank'])}"]
        ph["COVERAGE"] = "\n".join(parts)
    else:
        ph["COVERAGE"] = "*(run scripts/coverage_check.py)*"

    # prior
    pc = ws / "assessment" / "final" / f"prior-comparison.{lang}.md"
    pc_en = ws / "assessment" / "final" / "prior-comparison.md"
    repeats = [f for f in findings if f["meta"].get("prior") not in (None, "", "none")]
    if pc.exists() or pc_en.exists():
        ph["PRIOR"] = (pc if pc.exists() else pc_en).read_text(encoding="utf-8")
    elif repeats:
        ph["PRIOR"] = table([t["id"], t["title"], t["prior_col"]], [[f["meta"]["id"], title_of(f), f["meta"]["prior"]] for f in repeats])
    else:
        ph["PRIOR"] = t["no_prior"]
    return ph


def fill(text: str, ph: dict) -> str:
    for k, v in ph.items():
        text = text.replace("{{" + k + "}}", v)
    return text


def strip_comments(text: str) -> tuple[str, int]:
    n = len(re.findall(r"<!--.*?-->", text, re.S))
    return re.sub(r"\n?<!--.*?-->\n?", "\n", text, flags=re.S), n


# ---------------------------------------------------------------- DOCX
def md_to_docx(md: str, path: Path, brand: dict, classification: str, title: str):
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor

    doc = Document()
    primary = RGBColor.from_string(brand["primary"])
    accent = RGBColor.from_string(brand["accent"])
    st = doc.styles["Normal"]
    st.font.name = brand["font"]
    st.font.size = Pt(10.5)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), brand["fallback"])
    for i, size in [(1, 18), (2, 14), (3, 12), (4, 11)]:
        h = doc.styles[f"Heading {i}"]
        h.font.name = brand["font"]
        h.font.size = Pt(size)
        h.font.color.rgb = primary if i != 2 else accent
        h.font.bold = True
    sec = doc.sections[0]
    footer = f"{brand['by']}   ·   {classification}" if brand.get("by") else classification
    for part, text in [(sec.header, classification), (sec.footer, footer)]:
        p = part.paragraphs[0]
        p.text = text
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for r in p.runs:
            r.font.size = Pt(8)
            r.font.color.rgb = RGBColor(0x66, 0x66, 0x66)

    def shade(cell, hex_):
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"), hex_)
        tcPr.append(shd)

    def add_inline(par, text):
        for tok in re.split(r"(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)", text):
            if not tok:
                continue
            if tok.startswith("**") and tok.endswith("**"):
                r = par.add_run(tok[2:-2]); r.bold = True
            elif tok.startswith("`") and tok.endswith("`"):
                r = par.add_run(tok[1:-1]); r.font.name = "Consolas"; r.font.size = Pt(9)
            elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
                r = par.add_run(tok[1:-1]); r.italic = True
            else:
                par.add_run(tok)

    lines = md.splitlines()
    i = 0
    first_h1 = True
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i]); i += 1
            p = doc.add_paragraph()
            r = p.add_run("\n".join(buf)); r.font.name = "Consolas"; r.font.size = Pt(8.5)
            i += 1
            continue
        if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|\s*-", lines[i + 1].replace(":", "")):
            hdr = [c.strip() for c in line.strip().strip("|").split("|")]
            i += 2
            body = []
            while i < len(lines) and lines[i].startswith("|"):
                body.append([c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", lines[i].strip().strip("|"))]); i += 1
            tbl = doc.add_table(rows=1, cols=len(hdr))
            tbl.style = "Table Grid"
            for j, h in enumerate(hdr):
                c = tbl.rows[0].cells[j]
                c.text = ""
                add_inline(c.paragraphs[0], h)
                for r in c.paragraphs[0].runs:
                    r.bold = True; r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF); r.font.size = Pt(9)
                shade(c, brand["primary"])
            for row in body:
                cells = tbl.add_row().cells
                for j in range(len(hdr)):
                    cells[j].text = ""
                    add_inline(cells[j].paragraphs[0], row[j] if j < len(row) else "")
                    for r in cells[j].paragraphs[0].runs:
                        r.font.size = Pt(9)
            doc.add_paragraph()
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            lvl = len(m.group(1))
            if lvl == 1 and first_h1:
                p = doc.add_paragraph()
                r = p.add_run(m.group(2)); r.bold = True; r.font.size = Pt(24); r.font.color.rgb = primary
                bar = doc.add_paragraph(); br = bar.add_run("▬" * 12); br.font.color.rgb = accent
                first_h1 = False
            else:
                doc.add_heading(m.group(2), level=min(lvl, 4))
            i += 1
            continue
        if re.match(r"^\s*[-*]\s+", line):
            p = doc.add_paragraph(style="List Bullet")
            add_inline(p, re.sub(r"^\s*[-*]\s+", "", line))
            i += 1
            continue
        if re.match(r"^\s*\d+\.\s+", line):
            p = doc.add_paragraph(style="List Number")
            add_inline(p, re.sub(r"^\s*\d+\.\s+", "", line))
            i += 1
            continue
        if not line.strip():
            i += 1
            continue
        buf = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not re.match(r"^(#|\||```|\s*[-*]\s|\s*\d+\.\s)", lines[i]):
            buf.append(lines[i]); i += 1
        add_inline(doc.add_paragraph(), " ".join(b.strip() for b in buf))
    doc.core_properties.title = title
    doc.save(path)


def to_pdf(docx_path: Path) -> bool:
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice:
        return False
    r = subprocess.run([soffice, "--headless", "--convert-to", "pdf", "--outdir", str(docx_path.parent), str(docx_path)],
                       capture_output=True, timeout=180)
    return r.returncode == 0


DISCLOSURE = {
    "en": {
        "title": "Responsible disclosure", "draft": "Disclosure draft",
        "intro": "This assessment covers {url} at commit `{commit}`, a local copy of an open-source project. The "
                 "maintainers have not seen these findings yet.",
        "rules": ["Report privately to the maintainers first. Do not open public issues, pull requests or discussions "
                  "about these findings, and do not publish them, until a fix is released or the deadline below passes.",
                  "Send the findings that matter: say what is affected (this commit and, if you checked, the latest "
                  "release), how to reproduce it on a local copy, and the impact. Leave out anything about your own "
                  "systems or clients.",
                  "Offer a deadline, usually 90 days from your first report, and agree a date for publication with "
                  "the maintainers. If the project uses CVEs, they or GitHub can request one.",
                  "Never test the project's websites, demos or other people's deployments to confirm a finding."],
        "where": "Where to report", "policy": "The project's security policy: `{file}` in the repository.",
        "channel": "Private reporting: {channel}.",
        "none": "No security policy was found. Look for a security contact in the README or the maintainers' profiles, "
                "or ask in a public channel for a private contact without giving details.",
        "findings": "Findings to report", "subject": "Subject",
        "subject_text": "Security report: {n} issue(s) in {repo} at {commit}",
        "note": "Review this draft before sending; it lists open findings only and includes no proof details.",
    },
    "fr": {
        "title": "Divulgation responsable", "draft": "Brouillon de signalement",
        "intro": "Cette évaluation porte sur {url} au commit `{commit}`, une copie locale d'un projet open source. "
                 "Les mainteneurs n'ont pas encore vu ces constats.",
        "rules": ["Signalez d'abord en privé aux mainteneurs. N'ouvrez pas d'issue, de pull request ou de discussion "
                  "publique sur ces constats, et ne les publiez pas, avant la sortie d'un correctif ou l'échéance ci-dessous.",
                  "Envoyez les constats utiles : ce qui est affecté (ce commit et, si vous l'avez vérifié, la dernière "
                  "version), comment le reproduire sur une copie locale, et l'impact. N'incluez rien sur vos propres "
                  "systèmes ou clients.",
                  "Proposez une échéance, en général 90 jours après le premier signalement, et convenez d'une date de "
                  "publication avec les mainteneurs. Si le projet utilise des CVE, eux ou GitHub peuvent en demander une.",
                  "Ne testez jamais les sites, démos ou déploiements d'autres personnes pour confirmer un constat."],
        "where": "Où signaler", "policy": "La politique de sécurité du projet : `{file}` dans le dépôt.",
        "channel": "Signalement privé : {channel}.",
        "none": "Aucune politique de sécurité trouvée. Cherchez un contact sécurité dans le README ou les profils des "
                "mainteneurs, ou demandez publiquement un contact privé sans donner de détails.",
        "findings": "Constats à signaler", "subject": "Objet",
        "subject_text": "Rapport de sécurité : {n} problème(s) dans {repo} au commit {commit}",
        "note": "Relisez ce brouillon avant l'envoi ; il ne liste que les constats ouverts, sans détails de preuve.",
    },
}


def disclosure(eng: dict, findings: list, lang: str, ws: Path, draft: bool) -> str:
    """Responsible-disclosure section (technical report) or draft (final/disclosure.<lang>.md) for open-source code."""
    src = eng.get("source") or {}
    if not src.get("commit"):
        return ""
    d = DISCLOSURE.get(lang, DISCLOSURE["en"])
    commit = src["commit"][:12]
    lines = [f"# {d['draft']}" if draft else f"## {d['title']}", "",
             d["intro"].format(url=src["url"], commit=commit), ""]
    lines += [f"- {r}" for r in d["rules"]] + ["", f"### {d['where']}", ""]
    if src.get("security_policy"):
        lines.append(f"- {d['policy'].format(file=src['security_policy'])}")
    if src.get("report_channel"):
        lines.append(f"- {d['channel'].format(channel=src['report_channel'])}")
    if not (src.get("security_policy") or src.get("report_channel")):
        lines.append(f"- {d['none']}")
    if draft:
        open_ = [f for f in findings if f["meta"].get("status") not in CLOSED]
        lines += ["", f"### {d['findings']}", "",
                  f"**{d['subject']}:** {d['subject_text'].format(n=len(open_), repo=src.get('repo') or src['url'], commit=commit)}",
                  ""]
        lines += [f"- {f['meta'].get('id')} · {tp(lang, f['meta'].get('priority'))} · CVSS "
                  f"{num(lang, f['meta'].get('cvss_score'))} · {localized(ws, f, lang)[0]}" for f in open_] or ["- —"]
        lines += ["", f"*{d['note']}*"]
    return "\n".join(lines) + "\n"


def retest_plan(ws, findings, lang) -> str:
    t = L[lang]
    rows = []
    for f in findings:
        m = f["meta"]
        if m.get("priority") in ("Critical-Silent", "Critical", "High") or m.get("status") == "Fixed":
            title, secs, _ = localized(ws, f, lang)
            rec = split_recommendation(secs.get("recommendation", ""))
            rows.append([m.get("id"), title, tp(lang, m.get("priority")), rec["verification"] or "—", ""])
    return f"# {t['retest_title']}\n\n{t['retest_intro']}\n\n" + (
        table([t["id"], t["title"], t["priority"], t["criteria"], t["result"]], rows) or t["none"]) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--format")
    ap.add_argument("--brand")
    ap.add_argument("--lang")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    formats = [x.strip() for x in (a.format or ",".join(eng.get("format", ["md"]))).split(",") if x.strip()]
    langs = [x.strip() for x in (a.lang or ",".join(eng.get("lang", ["en"]))).split(",") if x.strip()]
    brand = load_brand(a.brand or eng.get("brand", "neutral"), ws)
    findings = [f for f in sort_findings(load_findings(ws)) if f["meta"].get("status") != "Rejected"]
    if not (ws / "assessment" / "final" / "coverage-summary.json").exists():
        subprocess.run([sys.executable, str(Path(__file__).parent / "coverage_check.py"), "--workspace", str(ws),
                        "--allow-blank"], capture_output=True)
    final = ws / "assessment" / "final"
    reports = [k for k in ("exec", "technical") if k in eng.get("report", ["exec", "technical"])] or ["exec", "technical"]
    have_docx = True
    try:
        import docx  # noqa: F401
    except ImportError:
        have_docx = False
    for lang in langs:
        if lang not in L:
            print(f"Skipping unsupported language '{lang}'")
            continue
        ph = build_placeholders(ws, eng, findings, lang, brand.get("by", ""))
        for kind in reports:
            narr = final / f"{kind}.{lang}.md"
            if not narr.exists():
                print(f"Missing narrative {narr.name}; run init_workspace.py")
                continue
            text, n_comments = strip_comments(fill(narr.read_text(encoding="utf-8"), ph))
            if kind == "technical":
                text = text.rstrip() + "\n\n" + disclosure(eng, findings, lang, ws, draft=False) if \
                    (eng.get("source") or {}).get("commit") else text
            text = re.sub(r"\n{3,}", "\n\n", text)
            empty = [h for h, body in re.findall(r"^## (.+?)\n(.*?)(?=^## |\Z)", text, re.S | re.M) if not body.strip()]
            out_md = final / f"{kind}.{lang}.report.md"
            out_md.write_text(text, encoding="utf-8")
            msg = f"{out_md.name}"
            if empty:
                msg += f"  (WARNING: empty sections for A00 to write: {', '.join(empty)})"
            if "docx" in formats or "pdf" in formats:
                if have_docx:
                    out_docx = final / f"{kind}.{lang}.report.docx"
                    title = text.splitlines()[0].lstrip("# ").strip() if text else kind
                    md_to_docx(text, out_docx, brand, ph["CLASSIFICATION"], title)
                    msg += f", {out_docx.name}"
                    if "pdf" in formats:
                        msg += ", pdf" if to_pdf(out_docx) else " (PDF needs LibreOffice: export manually)"
                else:
                    msg += " (python-docx not installed: pip install python-docx)"
            print(msg)
        if (eng.get("source") or {}).get("commit"):
            (final / f"disclosure.{lang}.md").write_text(disclosure(eng, findings, lang, ws, draft=True), encoding="utf-8")
            print(f"disclosure.{lang}.md")
        if "retest" in eng.get("report", ["retest"]):
            (final / f"retest-plan.{lang}.md").write_text(retest_plan(ws, findings, lang), encoding="utf-8")
            print(f"retest-plan.{lang}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
