#!/usr/bin/env python3
"""Benchmark vapt-squad against its deliberately vulnerable sample apps, one per technology pack.

  python benchmarks/run.py list                          # packs, planted issues per app
  python benchmarks/run.py check                         # integrity check (used by the test suite)
  python benchmarks/run.py prepare go [--dest DIR]       # copy the go app to a fresh folder outside the repo
  python benchmarks/run.py score go --workspace DIR      # score an engagement on that copy
  python benchmarks/run.py record go --workspace DIR --model claude-opus-5-5 --engine native \
      [--depth standard] [--minutes 95] [--cost-usd 12.40]   # append the scored run to benchmarks/results/results.csv

The sample apps live in benchmarks/fixtures/<pack>/ and the planted issues in benchmarks/truth/<pack>.csv.
Neither is shipped in the installed skill. Always assess a prepared copy, never the fixture inside this
repository: the agents must not be able to read the truth list.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIX = HERE / "fixtures"
TRUTH = HERE / "truth"
sys.path.insert(0, str(ROOT / "scripts"))


def packs() -> list[str]:
    return sorted(p.stem for p in TRUTH.glob("*.csv"))


def truth_rows(pack: str) -> list[dict]:
    with open(TRUTH / f"{pack}.csv", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def check() -> list[str]:
    from _common import STACKS
    from preflight import detect_stacks
    crosswalk = json.loads((ROOT / "assets" / "data" / "cwe-crosswalk.json").read_text(encoding="utf-8"))["cwe"]
    problems = []
    for stack in STACKS:
        if not (TRUTH / f"{stack}.csv").exists() or not (FIX / stack).is_dir():
            problems.append(f"{stack}: no sample app or truth list")
    for pack in packs():
        rows = truth_rows(pack)
        files = [str(p.relative_to(FIX / pack)) for p in (FIX / pack).rglob("*") if p.is_file()]
        if len(rows) < 5:
            problems.append(f"{pack}: fewer than 5 planted issues")
        if {r["id"] for r in rows} != {f"GT-{i:02d}" for i in range(1, len(rows) + 1)}:
            problems.append(f"{pack}: ids must be GT-01..GT-{len(rows):02d}")
        for r in rows:
            for c in r["cwe"].split("|"):
                if c not in crosswalk:
                    problems.append(f"{pack} {r['id']}: {c} missing from the CWE crosswalk")
            if not all(any(h in f for f in files) for h in r["location_hint"].split("|")):
                problems.append(f"{pack} {r['id']}: location hint '{r['location_hint']}' matches no file")
            if r["severity"].lower() not in ("low", "medium", "high", "critical"):
                problems.append(f"{pack} {r['id']}: severity '{r['severity']}'")
            if r.get("cvss_vector"):
                try:
                    from cvss import CVSS4
                    s = float(CVSS4(r["cvss_vector"]).base_score)
                    band = "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"
                    if band != r["severity"].lower():
                        problems.append(f"{pack} {r['id']}: severity '{r['severity']}' but the reference vector scores {s} ({band})")
                except ImportError:
                    pass
                except Exception as e:  # noqa: BLE001
                    problems.append(f"{pack} {r['id']}: bad cvss_vector ({e})")
        detected, _ = detect_stacks([FIX / pack])
        if pack not in detected:
            problems.append(f"{pack}: preflight does not detect the pack in its own sample app (got {detected})")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    sub.add_parser("check")
    p = sub.add_parser("prepare")
    p.add_argument("pack")
    p.add_argument("--dest")
    s = sub.add_parser("score")
    s.add_argument("pack")
    s.add_argument("--workspace", required=True)
    r = sub.add_parser("record")
    r.add_argument("pack")
    r.add_argument("--workspace", required=True)
    r.add_argument("--model", required=True)
    r.add_argument("--engine", required=True, choices=["native", "multi-session", "single"])
    r.add_argument("--depth", default="standard")
    r.add_argument("--cross-model", default="")
    r.add_argument("--minutes", type=float)
    r.add_argument("--cost-usd", type=float)
    a = ap.parse_args()

    if a.cmd == "list":
        total = 0
        for pack in packs():
            n = len(truth_rows(pack))
            total += n
            print(f"{pack:16} {n:3} planted issues")
        print(f"{'total':16} {total:3}")
        return 0
    if a.cmd == "check":
        problems = check()
        for pr in problems:
            print(f"PROBLEM {pr}")
        print("OK" if not problems else f"{len(problems)} problem(s)")
        return 1 if problems else 0
    if a.pack not in packs():
        raise SystemExit(f"unknown pack '{a.pack}'; choose from: {', '.join(packs())}")
    if a.cmd == "prepare":
        dest = Path(a.dest).expanduser().resolve() if a.dest else Path(tempfile.mkdtemp(prefix=f"vapt-bench-{a.pack}-"))
        if ROOT in dest.parents or dest == ROOT:
            raise SystemExit("prepare the copy outside this repository, so agents cannot reach the truth list")
        target = dest / a.pack
        if target.exists():
            raise SystemExit(f"{target} already exists")
        shutil.copytree(FIX / a.pack, target)
        if shutil.which("git"):
            for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                        ["git", "-c", "user.name=bench", "-c", "user.email=bench@example.invalid", "commit", "-qm", "sample app"]):
                subprocess.run(cmd, cwd=target, check=False, capture_output=True)
        print(f"Sample app copied to {target}\n\nNext:\n"
              f"  python {ROOT / 'scripts' / 'preflight.py'} --target {target} --out {dest / 'ws' / 'assessment'} "
              f"--depth standard --profile generic\n"
              f"  ... run the squad on that workspace as usual ...\n"
              f"  python {HERE / 'run.py'} score {a.pack} --workspace {dest / 'ws'}")
        return 0
    if a.cmd == "record":
        res_path = Path(a.workspace).expanduser().resolve() / "assessment" / "final" / "benchmark.json"
        if not res_path.exists():
            raise SystemExit(f"score the run first: python benchmarks/run.py score {a.pack} --workspace {a.workspace}")
        res = json.loads(res_path.read_text(encoding="utf-8"))
        version = re.search(r'version:\s*"([^"]+)"', (ROOT / "SKILL.md").read_text(encoding="utf-8")).group(1)
        out = HERE / "results" / "results.csv"
        out.parent.mkdir(exist_ok=True)
        new = not out.exists()
        with open(out, "a", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            if new:
                w.writerow(["date", "vapt_squad", "pack", "depth", "engine", "model", "cross_model", "planted", "found",
                            "recall", "severity_exact", "severity_within_one", "unmatched_findings", "minutes", "cost_usd"])
            w.writerow([dt.date.today().isoformat(), version, a.pack, a.depth, a.engine, a.model, a.cross_model,
                        res["truth_items"], res["found"], res["recall"], res.get("severity_agreement_exact", ""),
                        res["severity_agreement_within_one_band"], len(res["unmatched_findings"]),
                        a.minutes if a.minutes is not None else "", a.cost_usd if a.cost_usd is not None else ""])
        print(f"Recorded in {out}")
        return 0
    return subprocess.call([sys.executable, str(ROOT / "scripts" / "benchmark_score.py"),
                            "--workspace", a.workspace, "--truth", str(TRUTH / f"{a.pack}.csv")])


if __name__ == "__main__":
    sys.exit(main())
