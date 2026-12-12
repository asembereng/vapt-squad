#!/usr/bin/env python3
"""Create or verify SHA-256 manifests for evidence.

  python scripts/hash_manifest.py --workspace <dir> create
  python scripts/hash_manifest.py --workspace <dir> verify

'create' writes evidence/<F-###>/SHA256SUMS for each folder (adding new files, keeping
existing entries) and assessment/final/evidence-manifest.txt covering all evidence.
'verify' recomputes every hash and reports changed, missing and unlisted files.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import sys
from pathlib import Path


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_sums(path: Path) -> dict:
    out = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.startswith("#"):
                digest, name = line.split(None, 1)
                out[name.strip().lstrip("*")] = digest
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("action", choices=["create", "verify"])
    a = ap.parse_args()
    ev = Path(a.workspace).expanduser().resolve() / "assessment" / "evidence"
    if not ev.exists():
        print("No evidence folder.")
        return 1
    problems, all_lines = [], []
    for d in sorted(p for p in ev.iterdir() if p.is_dir()):
        sums_path = d / "SHA256SUMS"
        existing = read_sums(sums_path)
        files = sorted(p for p in d.rglob("*") if p.is_file() and p.name != "SHA256SUMS")
        if a.action == "create":
            lines = []
            for f in files:
                rel = f.relative_to(d).as_posix()
                digest = existing.get(rel) or sha256(f)
                if rel in existing and sha256(f) != existing[rel]:
                    problems.append(f"{d.name}/{rel}: content changed since first hashed (kept original hash; investigate)")
                lines.append(f"{digest}  {rel}")
                all_lines.append(f"{digest}  {d.name}/{rel}")
            sums_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        else:
            listed = set(existing)
            for f in files:
                rel = f.relative_to(d).as_posix()
                if rel not in existing:
                    problems.append(f"{d.name}/{rel}: not in SHA256SUMS")
                elif sha256(f) != existing[rel]:
                    problems.append(f"{d.name}/{rel}: HASH MISMATCH")
                listed.discard(rel)
            for gone in listed:
                problems.append(f"{d.name}/{gone}: listed but missing")
    if a.action == "create":
        out = ev.parent / "final" / "evidence-manifest.txt"
        out.parent.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        out.write_text(f"# vapt-squad evidence manifest, generated {stamp}\n" + "\n".join(all_lines) + "\n",
                       encoding="utf-8")
        print(f"Hashed {len(all_lines)} evidence file(s); manifest at {out}")
    for p in problems:
        print(f"PROBLEM {p}")
    if a.action == "verify" and not problems:
        print("All evidence hashes verified.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
