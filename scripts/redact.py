#!/usr/bin/env python3
"""Produce anonymised copies of findings or reports for --data-residency redact.

  python scripts/redact.py --workspace <dir> [paths...]

Default input: assessment/findings/*.md. Output: assessment/redacted/<same name>.
Replaces fenced code blocks, inline code, secrets, emails, IPs, URLs/hostnames,
and every term listed in assessment/redact-terms.txt. A mapping file
(assessment/redacted/.map.json) stays local so A00 can restore names after the
cloud model's reply. Never send the mapping file to a cloud service.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import SECRET_PATTERNS  # noqa: E402

EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
URL = re.compile(r"\bhttps?://[^\s)>\]]+", re.I)
HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:gm|sn|com|net|org|gov|io|cloud|local|internal|int|co|uk|fr)\b", re.I)
FENCE = re.compile(r"```.*?```", re.S)
INLINE = re.compile(r"`[^`\n]+`")
# Code written without backticks: dotted identifiers (obj.attr, module.func()), snake_case calls,
# comparisons between identifiers. Common abbreviations (e.g., i.e.) are excluded by length rules.
DOTTED = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+(?:\([^()\n]{0,80}\))?")
SNAKE_CALL = re.compile(r"\b[a-z][a-z0-9]*_[a-z0-9_]+\([^()\n]{0,80}\)")
ABBREV = {"e.g", "i.e", "etc", "vs", "a.m", "p.m"}


class Redactor:
    def __init__(self, terms: list[str]):
        self.map: dict[str, str] = {}
        self.counts: dict[str, int] = {}
        self.terms = sorted({t for t in terms if t.strip()}, key=len, reverse=True)

    def token(self, kind: str, original: str) -> str:
        if original in self.map:
            return self.map[original]
        self.counts[kind] = self.counts.get(kind, 0) + 1
        tok = f"[{kind}-{self.counts[kind]}]"
        self.map[original] = tok
        return tok

    def run(self, text: str) -> str:
        text = FENCE.sub(lambda m: self.token("CODE", m.group(0)), text)
        for name, rx in SECRET_PATTERNS:
            text = rx.sub(lambda m: self.token("SECRET", m.group(0)), text)
        text = INLINE.sub(lambda m: self.token("CODE", m.group(0)), text)
        text = EMAIL.sub(lambda m: self.token("EMAIL", m.group(0)), text)
        text = URL.sub(lambda m: self.token("URL", m.group(0)), text)
        text = IPV4.sub(lambda m: self.token("IP", m.group(0)), text)
        text = HOST.sub(lambda m: self.token("HOST", m.group(0)), text)
        text = SNAKE_CALL.sub(lambda m: self.token("CODE", m.group(0)), text)
        text = DOTTED.sub(lambda m: m.group(0) if m.group(0).lower().rstrip(".") in ABBREV or len(m.group(0)) < 5
                          else self.token("CODE", m.group(0)), text)
        for t in self.terms:
            text = re.sub(re.escape(t), lambda m: self.token("NAME", m.group(0)), text, flags=re.I)
        return text


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve() / "assessment"
    terms_file = ws / "redact-terms.txt"
    terms = [l.strip() for l in terms_file.read_text(encoding="utf-8").splitlines()
             if l.strip() and not l.startswith("#")] if terms_file.exists() else []
    paths = [Path(p) for p in a.paths] or sorted((ws / "findings").glob("F-*.md"))
    out = ws / "redacted"
    out.mkdir(parents=True, exist_ok=True)
    mp = out / ".map.json"
    old = json.loads(mp.read_text(encoding="utf-8")) if mp.exists() else {}
    r = Redactor(terms)
    for tok, orig in old.items():  # keep tokens stable across runs
        r.map[orig] = tok
        kind, num = tok.strip("[]").rsplit("-", 1)
        r.counts[kind] = max(r.counts.get(kind, 0), int(num))
    for p in paths:
        (out / p.name).write_text(r.run(p.read_text(encoding="utf-8")), encoding="utf-8")
    mp.write_text(json.dumps({v: k for k, v in r.map.items()}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Redacted {len(paths)} file(s) into {out}. Replacements: {r.counts or 'none'}.")
    print("Only files in that folder (not .map.json) may be sent to a cloud model.")
    if not terms:
        print("Note: redact-terms.txt is empty; add client, people and host names to hide them too.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
