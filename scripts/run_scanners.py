#!/usr/bin/env python3
"""Run every available security scanner for the detected stacks and normalise the results.

  python scripts/run_scanners.py --workspace <dir> [--only semgrep,codeql] [--skip codeql] [--timeout 1800]

Outputs go to assessment/scans/: one raw file per tool (SARIF where the tool supports it),
plus scans/index.md and scans/summary.json. Tools that are missing or fail are recorded as
coverage gaps, never silently skipped. Agents triage scanner output; a scanner hit is not a
finding until an agent reproduces or confirms it (see references/scanners.md).
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _common import load_engagement  # noqa: E402

SEMGREP_PACKS = {
    "django": ["p/django", "p/python"], "odoo": ["p/python"], "node": ["p/javascript", "p/typescript", "p/nodejs"],
    "laravel": ["p/php", "p/laravel"], "dotnet": ["p/csharp"], "flutter-android": ["p/kotlin", "p/java"],
    "go": ["p/golang"], "rust": ["p/rust"], "java-spring": ["p/java", "p/findsecbugs"], "python-web": ["p/python", "p/flask"],
    "containers-iac": ["p/dockerfile", "p/kubernetes", "p/terraform", "p/github-actions"], "wordpress": ["p/php"],
    "m365-azure": ["p/terraform"],
}
CODEQL_LANGS = {"django": "python", "odoo": "python", "python-web": "python", "node": "javascript-typescript",
                "dotnet": "csharp", "flutter-android": "java-kotlin", "java-spring": "java-kotlin", "go": "go", "rust": "rust"}
# compiled languages CodeQL must build (autobuild); Rust and Java also support build-mode=none, but a real build is
# more accurate for Java/Kotlin, so only Rust is analysed without a build
COMPILED = {"csharp", "java-kotlin", "go"}


def dirs_with(target: Path, filename: str, limit: int = 10) -> list[Path]:
    skip = {"node_modules", "vendor", "target", ".git", ".venv", "venv"}
    return [p.parent for p in sorted(target.rglob(filename)) if not skip & set(p.relative_to(target).parts)][:limit]


def run(cmd: list[str] | str, cwd: Path, timeout: int, shell=False) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout, shell=shell)
        return p.returncode, (p.stdout + p.stderr)[-4000:]
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except FileNotFoundError as e:
        return 127, str(e)


def sarif_count(path: Path) -> int:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return sum(len(r.get("results", [])) for r in d.get("runs", []))
    except Exception:  # noqa: BLE001
        return -1


def json_count(path: Path, kind: str) -> int:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return -1
    if kind == "bandit":
        return len(d.get("results", []))
    if kind == "gitleaks":
        return len(d) if isinstance(d, list) else -1
    if kind == "pip-audit":
        deps = d.get("dependencies", d if isinstance(d, list) else [])
        return sum(len(x.get("vulns", [])) for x in deps)
    if kind == "osv":
        return sum(len(p.get("vulnerabilities", [])) for r in d.get("results", []) for p in r.get("packages", []))
    if kind == "npm":
        return int(d.get("metadata", {}).get("vulnerabilities", {}).get("total", 0))
    if kind == "cargo-audit":
        return int(d.get("vulnerabilities", {}).get("count", 0))
    if kind == "hadolint":
        return len(d) if isinstance(d, list) else -1
    return -1


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--only", default="")
    ap.add_argument("--skip", default="")
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--semgrep-config", default="", help="comma-separated local rule files/dirs to use instead of registry packs (offline)")
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    out = ws / "assessment" / "scans"
    out.mkdir(parents=True, exist_ok=True)
    only = {x for x in a.only.split(",") if x}
    skip = {x for x in a.skip.split(",") if x}
    stacks = eng.get("stacks", [])
    targets = [Path(t) for t in eng["targets"]["local"]]
    results = []

    def want(tool):
        return (not only or tool in only) and tool not in skip

    def record(tool, status, file="", count=None, note=""):
        results.append({"tool": tool, "status": status, "file": file, "count": count, "note": note})
        print(f"{tool:14} {status:8} {count if count is not None else '':>5}  {file} {note}")

    for ti, target in enumerate(targets):
        sfx = f"-{ti}" if len(targets) > 1 else ""
        is_git = (target / ".git").exists() or any((p / ".git").exists() for p in target.parents)

        if want("semgrep"):
            if shutil.which("semgrep"):
                packs = [x for x in a.semgrep_config.split(",") if x] or \
                    (["p/default", "p/secrets"] + [p for s in stacks for p in SEMGREP_PACKS.get(s, [])])
                custom = ws / "assessment" / "rules"
                if custom.exists() and any(custom.glob("*.y*ml")):
                    packs.append(str(custom))
                f = out / f"semgrep{sfx}.sarif"
                cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--sarif", "-o", str(f)] + \
                      [x for p in dict.fromkeys(packs) for x in ("--config", p)] + [str(target)]
                code, log = run(cmd, ws, a.timeout)
                record("semgrep", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       "" if f.exists() else log[-200:])
            else:
                record("semgrep", "missing")

        if want("codeql"):
            langs = sorted({CODEQL_LANGS[s] for s in stacks if s in CODEQL_LANGS})
            if not langs:
                record("codeql", "n/a", note="no CodeQL-supported language detected")
            elif not shutil.which("codeql"):
                record("codeql", "missing")
            for lang in langs if shutil.which("codeql") else []:
                db = out / f"codeql-db-{lang}{sfx}"
                f = out / f"codeql-{lang}{sfx}.sarif"
                bm = ["--build-mode=autobuild"] if lang in COMPILED else ["--build-mode=none"]
                code, log = run(["codeql", "database", "create", str(db), f"--language={lang}", f"--source-root={target}",
                                 "--overwrite"] + bm, ws, a.timeout)
                if code != 0:
                    record(f"codeql:{lang}", "failed", note=("build failed; do not accept build-mode=none for compiled code. " if lang in COMPILED else "") + log[-160:])
                    continue
                base = lang.split("-")[0]
                code, log = run(["codeql", "database", "analyze", str(db), "--format=sarif-latest", f"--output={f}",
                                 "--download", f"codeql/{base}-queries:codeql-suites/{base}-security-extended.qls"], ws, a.timeout)
                record(f"codeql:{lang}", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       "" if f.exists() else log[-200:])

        if want("bandit") and any(s in stacks for s in ("django", "odoo", "python-web")):
            if shutil.which("bandit"):
                f = out / f"bandit{sfx}.json"
                run(["bandit", "-r", str(target), "-f", "json", "-o", str(f), "-q", "-x", ".venv,venv,node_modules,tests"], ws, a.timeout)
                record("bandit", "ok" if f.exists() else "failed", f.name, json_count(f, "bandit") if f.exists() else None)
            else:
                record("bandit", "missing")

        if want("gitleaks"):
            if shutil.which("gitleaks"):
                f = out / f"gitleaks{sfx}.json"
                cmd = ["gitleaks", "detect", "--source", str(target), "--report-format", "json", "--report-path", str(f),
                       "--redact", "--exit-code", "0"] + ([] if is_git else ["--no-git"])
                run(cmd, ws, a.timeout)
                record("gitleaks", "ok" if f.exists() else "failed", f.name, json_count(f, "gitleaks") if f.exists() else None,
                       "full git history" if is_git else "working tree only (not a git repo)")
            else:
                record("gitleaks", "missing")

        if want("trivy"):
            if shutil.which("trivy"):
                f = out / f"trivy{sfx}.sarif"
                run(["trivy", "fs", "--scanners", "vuln,secret,misconfig", "--format", "sarif", "-o", str(f), str(target)], ws, a.timeout)
                record("trivy", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None)
            else:
                record("trivy", "missing")

        if want("osv-scanner"):
            if shutil.which("osv-scanner"):
                f = out / f"osv{sfx}.json"
                code, log = run(["osv-scanner", "scan", "source", "-r", "--format", "json", "--output", str(f), str(target)], ws, a.timeout)
                if not f.exists():
                    run(["osv-scanner", "-r", "--format", "json", "--output", str(f), str(target)], ws, a.timeout)
                record("osv-scanner", "ok" if f.exists() else "failed", f.name, json_count(f, "osv") if f.exists() else None)
            else:
                record("osv-scanner", "missing")

        if want("pip-audit") and any(s in stacks for s in ("django", "odoo", "python-web")):
            reqs = [p for p in target.rglob("requirements*.txt") if "node_modules" not in p.parts][:5]
            if not shutil.which("pip-audit"):
                record("pip-audit", "missing")
            for i, r in enumerate(reqs if shutil.which("pip-audit") else []):
                f = out / f"pip-audit{sfx}-{i}.json"
                run(["pip-audit", "-r", str(r), "-f", "json", "-o", str(f), "--progress-spinner", "off"], ws, a.timeout)
                record("pip-audit", "ok" if f.exists() else "failed", f.name, json_count(f, "pip-audit") if f.exists() else None, str(r.relative_to(target)))

        if want("npm-audit") and "node" in stacks:
            locks = [p.parent for p in target.rglob("package-lock.json") if "node_modules" not in p.parts][:5]
            if not shutil.which("npm"):
                record("npm-audit", "missing")
            for i, d in enumerate(locks if shutil.which("npm") else []):
                f = out / f"npm-audit{sfx}-{i}.json"
                code, _ = run(f"npm audit --json > {json.dumps(str(f))}", d, a.timeout, shell=True)
                record("npm-audit", "ok" if f.exists() and f.stat().st_size else "failed", f.name,
                       json_count(f, "npm") if f.exists() else None, str(d.relative_to(target)) or ".")

        if want("composer-audit") and "laravel" in stacks:
            if shutil.which("composer"):
                f = out / f"composer-audit{sfx}.json"
                run(f"composer audit --format=json > {json.dumps(str(f))}", target, a.timeout, shell=True)
                record("composer-audit", "ok" if f.exists() else "failed", f.name)
            else:
                record("composer-audit", "missing")

        if want("dotnet") and "dotnet" in stacks:
            if shutil.which("dotnet"):
                f = out / f"dotnet-vulnerable{sfx}.json"
                run(f"dotnet list package --vulnerable --include-transitive --format json > {json.dumps(str(f))}", target, a.timeout, shell=True)
                record("dotnet", "ok" if f.exists() else "failed", f.name)
            else:
                record("dotnet", "missing")

        if want("checkov") and any(s in stacks for s in ("containers-iac", "m365-azure")):
            if shutil.which("checkov"):
                d = out / f"checkov{sfx}"
                run(["checkov", "-d", str(target), "-o", "sarif", "--output-file-path", str(d), "--quiet", "--compact"], ws, a.timeout)
                f = d / "results_sarif.sarif"
                record("checkov", "ok" if f.exists() else "failed", str(f.relative_to(out)), sarif_count(f) if f.exists() else None)
            else:
                record("checkov", "missing")

        if want("hadolint") and "containers-iac" in stacks:
            files = [p for p in target.rglob("Dockerfile*") if "node_modules" not in p.parts][:10]
            if not shutil.which("hadolint"):
                record("hadolint", "missing")
            elif files:
                f = out / f"hadolint{sfx}.json"
                run(f"hadolint -f json {' '.join(json.dumps(str(x)) for x in files)} > {json.dumps(str(f))}", ws, a.timeout, shell=True)
                record("hadolint", "ok" if f.exists() else "failed", f.name, json_count(f, "hadolint") if f.exists() else None)

        if want("gosec") and "go" in stacks:
            mods = dirs_with(target, "go.mod")
            if not shutil.which("gosec"):
                record("gosec", "missing")
            for i, d in enumerate(mods if shutil.which("gosec") else []):
                f = out / f"gosec{sfx}-{i}.sarif"
                run(["gosec", "-quiet", "-no-fail", "-fmt", "sarif", "-out", str(f), "./..."], d, a.timeout)
                record("gosec", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       str(d.relative_to(target)) or ".")

        if want("govulncheck") and "go" in stacks:
            mods = dirs_with(target, "go.mod")
            if not shutil.which("govulncheck"):
                record("govulncheck", "missing")
            for i, d in enumerate(mods if shutil.which("govulncheck") else []):
                f = out / f"govulncheck{sfx}-{i}.sarif"
                run(f"govulncheck -format sarif ./... > {json.dumps(str(f))}", d, a.timeout, shell=True)
                ok = f.exists() and f.stat().st_size > 0
                record("govulncheck", "ok" if ok else "failed", f.name, sarif_count(f) if ok else None,
                       (str(d.relative_to(target)) or ".") + "; needs the Go vulnerability database (network or GOVULNDB mirror)")

        if want("cargo-audit") and "rust" in stacks:
            locks = dirs_with(target, "Cargo.lock")
            if not shutil.which("cargo-audit"):
                record("cargo-audit", "missing")
            elif not locks:
                record("cargo-audit", "failed", note="no Cargo.lock: commit one (applications) or run `cargo generate-lockfile` on a copy")
            for i, d in enumerate(locks if shutil.which("cargo-audit") else []):
                f = out / f"cargo-audit{sfx}-{i}.json"
                run(f"cargo-audit audit --json > {json.dumps(str(f))}", d, a.timeout, shell=True)
                ok = f.exists() and f.stat().st_size > 0
                record("cargo-audit", "ok" if ok else "failed", f.name, json_count(f, "cargo-audit") if ok else None,
                       str(d.relative_to(target)) or ".")

        if want("cargo-deny") and "rust" in stacks:
            crates = dirs_with(target, "Cargo.toml", limit=3)
            if not shutil.which("cargo-deny"):
                record("cargo-deny", "missing")
            for i, d in enumerate(crates if shutil.which("cargo-deny") else []):
                f = out / f"cargo-deny{sfx}-{i}.json"
                run(f"cargo-deny --format json check advisories bans sources 2> {json.dumps(str(f))}", d, a.timeout, shell=True)
                record("cargo-deny", "ok" if f.exists() else "failed", f.name, None, str(d.relative_to(target)) or ".")

        if want("dependency-check") and "java-spring" in stacks:
            if shutil.which("dependency-check") or shutil.which("dependency-check.sh"):
                exe = shutil.which("dependency-check") or shutil.which("dependency-check.sh")
                d = out / f"dependency-check{sfx}"
                run([exe, "--scan", str(target), "--format", "SARIF", "--out", str(d), "--project", "vapt-squad"], ws, a.timeout)
                f = d / "dependency-check-report.sarif"
                record("dependency-check", "ok" if f.exists() else "failed", str(f.relative_to(out)), sarif_count(f) if f.exists() else None)
            else:
                record("dependency-check", "missing")

        if want("trivy-config") and "containers-iac" in stacks:
            if shutil.which("trivy"):
                f = out / f"trivy-config{sfx}.sarif"
                run(["trivy", "config", "--format", "sarif", "-o", str(f), str(target)], ws, a.timeout)
                record("trivy-config", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None)
            else:
                record("trivy-config", "missing")

        if want("phpcs") and "wordpress" in stacks:
            if shutil.which("phpcs"):
                f = out / f"phpcs{sfx}.json"
                run(f"phpcs --standard=WordPress --sniffs=WordPress.Security.EscapeOutput,WordPress.Security.NonceVerification,"
                    f"WordPress.Security.ValidatedSanitizedInput,WordPress.DB.PreparedSQL --report=json "
                    f"--ignore=*/vendor/*,*/node_modules/* {json.dumps(str(target))} > {json.dumps(str(f))}", ws, a.timeout, shell=True)
                ok = f.exists() and f.stat().st_size > 0
                note = "" if ok else "needs the WordPress Coding Standards (composer global require wp-coding-standards/wpcs)"
                record("phpcs", "ok" if ok else "failed", f.name, None, note)
            else:
                record("phpcs", "missing")

    summary = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": results}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = ["# Scanner results", "", "Scanner hits are leads, not findings: an agent must reproduce or confirm each one.",
             "Missing or failed tools are coverage gaps (record them in coverage-matrix.md).", "",
             "| Tool | Status | Results | File | Note |", "|---|---|---|---|---|"]
    lines += [f"| {r['tool']} | {r['status']} | {'' if r['count'] is None else r['count']} | {r['file']} | {r['note']} |" for r in results]
    (out / "index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    gaps = [r["tool"] for r in results if r["status"] in ("missing", "failed")]
    print(f"\nWrote {out / 'index.md'}." + (f" Coverage gaps: {', '.join(gaps)}." if gaps else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
