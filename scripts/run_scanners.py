#!/usr/bin/env python3
"""Run every available security scanner for the detected stacks and normalise the results.

  python scripts/run_scanners.py --workspace <dir> [--only semgrep,codeql] [--skip codeql] [--timeout 1800]

Outputs go to assessment/scans/: one raw file per tool (SARIF where the tool supports it),
plus scans/index.md and scans/summary.json. Tools that are missing or fail are recorded as
coverage gaps, never silently skipped. Agents triage scanner output; a scanner hit is not a
finding until an agent reproduces or confirms it (see references/scanners.md).

Sandbox (engagement.json 'sandbox', set by preflight --sandbox):
  toolbox  every tool runs in the toolbox container; tools not in the image are coverage gaps
  none     tools run here; steps that execute the target's own code (CodeQL builds of compiled
           languages, `dotnet list package`) are skipped unless preflight --allow-builds was given,
           and readers are hardened (no Composer plugins or scripts, no pip installs, no cgo,
           no Go toolchain downloads, npm audit always asks the public registry)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandboxlib  # noqa: E402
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
# repository files that change what a scanner reports (suppressions, extra rules); listed so a reviewer checks them
SCANNER_CONFIGS = [".gitleaks.toml", "gitleaks.toml", "osv-scanner.toml", ".trivyignore", "trivy.yaml", ".semgrepignore",
                   ".bandit", ".checkov.yaml", ".checkov.yml", ".hadolint.yaml", ".cargo/audit.toml", ".snyk", "phpcs.xml",
                   "phpcs.xml.dist", ".npmrc", "composer.json"]


def dirs_with(target: Path, filename: str, limit: int = 10) -> list[Path]:
    skip = {"node_modules", "vendor", "target", ".git", ".venv", "venv"}
    return [p.parent for p in sorted(target.rglob(filename)) if not skip & set(p.relative_to(target).parts)][:limit]


class Runner:
    """Runs a tool on this machine or in the toolbox, according to the engagement's sandbox mode."""

    def __init__(self, ws: Path, eng: dict, offline: bool = False):
        self.ws, self.eng = ws, eng
        # the sealed container has no internet at all: tools use only what is cached (toolbox.py update-db beforehand)
        self.offline = offline or bool((eng.get("sandbox") or {}).get("offline")) or os.environ.get("VAPT_SEALED") == "1"
        sb = eng.get("sandbox") or {}
        self.mode = sb.get("mode", "none")
        # inside the sealed container the tools are installed right here: run them directly (no nested containers)
        self.box = self.mode in sandboxlib.CONTAINER_MODES and not sandboxlib.in_toolbox()
        self.builds = bool(sb.get("allow_builds", False))
        self.variant = sb.get("variant", "slim")
        self.rt = sandboxlib.find_runtime() if self.box else {}
        self.problem = ""
        if self.box:
            ref = sandboxlib.image_ref(self.variant)
            labels = sandboxlib.image_labels(self.rt, ref)
            if not self.rt.get("ok"):
                self.problem = f"sandbox is '{self.mode}' but no container runtime works: {self.rt.get('error', '')}"
            elif labels is None:
                self.problem = f"toolbox image {ref} is not on this machine: run python scripts/toolbox.py pull (or build)"
            elif str(labels.get(sandboxlib.PROTOCOL_LABEL, "")) != sandboxlib.PROTOCOL:
                self.problem = f"toolbox image {ref} does not match this skill version: pull or rebuild it"
        self.tools = sandboxlib.TOOLBOX_TOOLS.get(self.variant, set())

    def have(self, *names: str) -> str | None:
        for n in names:
            if self.box and n in self.tools:
                return n
            if not self.box and shutil.which(n):
                return shutil.which(n)
        return None

    def where(self) -> str:
        return f"not in the toolbox ({self.variant})" if self.box else ""

    def __call__(self, cmd, cwd: Path, timeout: int, shell=False, build=False) -> tuple[int, str]:
        if self.box:
            argv = sandboxlib.run_args(self.rt, self.ws, self.eng, cmd if shell else list(cmd), cwd=cwd, builds=build,
                                       offline=self.offline)
            return run(argv, self.ws, timeout)
        return run(cmd, cwd, timeout, shell=shell, env=sandboxlib.host_tool_env(self.builds))


def run(cmd: list[str] | str, cwd: Path, timeout: int, shell=False, env=None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout, shell=shell, env=env)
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
    ap.add_argument("--offline", action="store_true",
                    help="no network for the tools: in the toolbox the container gets no network; tools that need to download "
                         "rules or vulnerability databases use the cache or become coverage gaps (also: sandbox_offline: true)")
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
    R = Runner(ws, eng, offline=a.offline)
    if R.problem:
        print(f"Cannot run scanners: {R.problem}.\nOr rerun preflight with --sandbox none to use tools installed here.", file=sys.stderr)
        return 2
    print(f"sandbox: {R.mode} · build steps {'allowed' if R.builds else 'off'}" + (" · offline" if R.offline else ""))
    if R.offline and not a.semgrep_config:
        print("offline: Semgrep registry packs cannot be fetched; give local rules with --semgrep-config, or Semgrep is a gap.")
    configs_seen = []

    def want(tool):
        return (not only or tool in only) and tool not in skip

    def rec(tool, status, file="", count=None, note=""):
        if status == "missing" and R.box:
            note = note or R.where()
        return record(tool, status, file, count, note)

    def record(tool, status, file="", count=None, note=""):
        results.append({"tool": tool, "status": status, "file": file, "count": count, "note": note})
        print(f"{tool:14} {status:8} {count if count is not None else '':>5}  {file} {note}")

    for ti, target in enumerate(targets):
        sfx = f"-{ti}" if len(targets) > 1 else ""
        is_git = (target / ".git").exists() or any((p / ".git").exists() for p in target.parents)
        configs_seen += [f"{target.name}/{c}" for c in SCANNER_CONFIGS if (target / c).exists()]

        if want("semgrep"):
            if R.have("semgrep"):
                packs = [x for x in a.semgrep_config.split(",") if x] or \
                    ([] if R.offline else ["p/default", "p/secrets"] + [p for s in stacks for p in SEMGREP_PACKS.get(s, [])])
                custom = ws / "assessment" / "rules"
                if custom.exists() and any(custom.glob("*.y*ml")):
                    packs.append(str(custom))
            if R.have("semgrep") and not packs:
                rec("semgrep", "skipped", note="offline: registry rule packs cannot be fetched and no local rules were given "
                    "(--semgrep-config or assessment/rules/)")
            elif R.have("semgrep"):
                f = out / f"semgrep{sfx}.sarif"
                cmd = ["semgrep", "scan", "--metrics=off", "--disable-version-check", "--sarif", "-o", str(f)] + \
                      [x for p in dict.fromkeys(packs) for x in ("--config", p)] + [str(target)]
                code, log = R(cmd, ws, a.timeout)
                rec("semgrep", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       "" if f.exists() else log[-200:])
            else:
                rec("semgrep", "missing")

        if want("codeql"):
            langs = sorted({CODEQL_LANGS[s] for s in stacks if s in CODEQL_LANGS})
            if not langs:
                rec("codeql", "n/a", note="no CodeQL-supported language detected")
            elif not R.have("codeql"):
                rec("codeql", "missing")
            codeql_ok = bool(R.have("codeql"))
            if langs and codeql_ok and (R.box or sandboxlib.in_toolbox()) and R.variant == "full" \
                    and os.environ.get("VAPT_ENABLE_CODEQL") != "1":
                codeql_ok = False
                rec("codeql", "skipped", note="the CodeQL bundled in the full toolbox is free only for open-source code and "
                    "academic research; set VAPT_ENABLE_CODEQL=1 if your use is covered (open source, or a GitHub Code "
                    "Security licence)")
            for lang in langs if codeql_ok else []:
                db = out / f"codeql-db-{lang}{sfx}"
                f = out / f"codeql-{lang}{sfx}.sarif"
                bm = ["--build-mode=autobuild"] if lang in COMPILED else ["--build-mode=none"]
                if lang in COMPILED and not R.builds:
                    rec(f"codeql:{lang}", "skipped", note="needs a build, which runs the target's own code: build steps are off "
                        "(run in the toolbox, or preflight --allow-builds)")
                    continue
                if lang in COMPILED and R.box:
                    src = "/ws/assessment/.build/src"
                    code, log = R(sandboxlib.build_copy_prefix(dst=src) + " ".join(
                        ["codeql", "database", "create", str(db), f"--language={lang}", f"--source-root={src}", "--overwrite"] + bm),
                        ws, a.timeout, shell=True, build=True)
                else:
                    code, log = R(["codeql", "database", "create", str(db), f"--language={lang}", f"--source-root={target}",
                                   "--overwrite"] + bm, ws, a.timeout, build=lang in COMPILED)
                if code != 0:
                    rec(f"codeql:{lang}", "failed", note=("build failed; do not accept build-mode=none for compiled code. " if lang in COMPILED else "") + log[-160:])
                    continue
                base = lang.split("-")[0]
                code, log = R(["codeql", "database", "analyze", str(db), "--format=sarif-latest", f"--output={f}",
                                 "--download", f"codeql/{base}-queries:codeql-suites/{base}-security-extended.qls"], ws, a.timeout)
                rec(f"codeql:{lang}", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       "" if f.exists() else log[-200:])

        if want("bandit") and any(s in stacks for s in ("django", "odoo", "python-web")):
            if R.have("bandit"):
                f = out / f"bandit{sfx}.json"
                R(["bandit", "-r", str(target), "-f", "json", "-o", str(f), "-q", "-x", ".venv,venv,node_modules,tests"], ws, a.timeout)
                rec("bandit", "ok" if f.exists() else "failed", f.name, json_count(f, "bandit") if f.exists() else None)
            else:
                rec("bandit", "missing")

        if want("gitleaks"):
            if R.have("gitleaks"):
                f = out / f"gitleaks{sfx}.json"
                cmd = ["gitleaks", "detect", "--source", str(target), "--report-format", "json", "--report-path", str(f),
                       "--redact", "--exit-code", "0"] + ([] if is_git else ["--no-git"])
                R(cmd, ws, a.timeout)
                rec("gitleaks", "ok" if f.exists() else "failed", f.name, json_count(f, "gitleaks") if f.exists() else None,
                       "full git history" if is_git else "working tree only (not a git repo)")
            else:
                rec("gitleaks", "missing")

        if want("trivy"):
            if R.have("trivy"):
                f = out / f"trivy{sfx}.sarif"
                code, log = R(["trivy", "fs", "--timeout", f"{max(a.timeout // 60, 10)}m", "--scanners", "vuln,secret,misconfig",
                               "--format", "sarif", "-o", str(f), str(target)], ws, a.timeout)
                ok = code == 0 and f.exists()
                rec("trivy", "ok" if ok else "failed", f.name, sarif_count(f) if ok else None,
                    "" if ok else (log.strip().splitlines() or [""])[-1][-200:] +
                    (" (first run downloads a vulnerability database of about 150 MB)" if "DB" in log else ""))
            else:
                rec("trivy", "missing")

        if want("osv-scanner"):
            if R.have("osv-scanner"):
                f = out / f"osv{sfx}.json"
                code, log = R(["osv-scanner", "scan", "source", "-r", "--format", "json", "--output", str(f), str(target)], ws, a.timeout)
                if not f.exists():
                    R(["osv-scanner", "-r", "--format", "json", "--output", str(f), str(target)], ws, a.timeout)
                rec("osv-scanner", "ok" if f.exists() else "failed", f.name, json_count(f, "osv") if f.exists() else None)
            else:
                rec("osv-scanner", "missing")

        if want("pip-audit") and any(s in stacks for s in ("django", "odoo", "python-web")):
            reqs = [p for p in target.rglob("requirements*.txt") if "node_modules" not in p.parts][:5]
            if not R.have("pip-audit"):
                rec("pip-audit", "missing")
            for i, r in enumerate(reqs if R.have("pip-audit") else []):
                f = out / f"pip-audit{sfx}-{i}.json"
                safe = [] if R.builds else ["--disable-pip", "--no-deps"]  # no pip install of the target's requirements
                code, log = R(["pip-audit", "-r", str(r), "-f", "json", "-o", str(f), "--progress-spinner", "off"] + safe, ws, a.timeout,
                              build=R.builds)
                note = str(r.relative_to(target))
                if not f.exists() and safe:
                    note += "; build steps are off, so only exactly pinned requirements (==) can be audited"
                rec("pip-audit", "ok" if f.exists() else "failed", f.name, json_count(f, "pip-audit") if f.exists() else None, note)

        if want("npm-audit") and "node" in stacks:
            locks = [p.parent for p in target.rglob("package-lock.json") if "node_modules" not in p.parts][:5]
            if not R.have("npm"):
                rec("npm-audit", "missing")
            for i, d in enumerate(locks if R.have("npm") else []):
                f = out / f"npm-audit{sfx}-{i}.json"
                code, _ = R(f"npm audit --json > {json.dumps(str(f))}", d, a.timeout, shell=True)
                rec("npm-audit", "ok" if f.exists() and f.stat().st_size else "failed", f.name,
                       json_count(f, "npm") if f.exists() else None, str(d.relative_to(target)) or ".")

        if want("composer-audit") and "laravel" in stacks:
            if R.have("composer"):
                f = out / f"composer-audit{sfx}.json"
                R(f"composer audit --no-plugins --no-scripts --no-interaction --format=json > {json.dumps(str(f))}", target, a.timeout, shell=True)
                rec("composer-audit", "ok" if f.exists() else "failed", f.name)
            else:
                rec("composer-audit", "missing")

        if want("dotnet") and "dotnet" in stacks:
            if not R.builds:
                rec("dotnet", "skipped", note="`dotnet list package` restores the project, which evaluates its MSBuild files: build steps are off")
            elif R.have("dotnet"):
                f = out / f"dotnet-vulnerable{sfx}.json"
                R(f"dotnet list package --vulnerable --include-transitive --format json > {json.dumps(str(f))}", target, a.timeout, shell=True,
                  build=True)
                rec("dotnet", "ok" if f.exists() else "failed", f.name)
            else:
                rec("dotnet", "missing")

        if want("dependency-check") and "java-spring" in stacks and (R.box or sandboxlib.in_toolbox()) \
                and R.have("dependency-check"):
            f = out / f"dependency-check{sfx}.json"
            dc = ["dependency-check", "--scan", str(target), "--format", "JSON", "--out", str(f), "--data",
                  "/cache/dependency-check", "--disableAssembly", "--prettyPrint"]
            if R.offline or not os.environ.get("NVD_API_KEY"):
                dc.append("--noupdate")  # without an NVD API key the first download takes hours; use the cached data
            code, log = R(dc, ws, a.timeout)
            rec("dependency-check", "ok" if f.exists() else "failed", f.name,
                note="" if f.exists() else ("no NVD data cached yet: set NVD_API_KEY and run toolbox.py update-db --variant full"
                                            if "--noupdate" in dc else log[-200:]))

        if want("checkov") and any(s in stacks for s in ("containers-iac", "m365-azure")):
            ck = [c for c in (".checkov.yaml", ".checkov.yml") if (target / c).exists()
                  and re.search(r"external-checks|download-external", (target / c).read_text(errors="replace"))]
            if ck and not R.box and not R.builds:
                rec("checkov", "skipped", note=f"{ck[0]} in the target loads external checks (Python code): run in the toolbox")
            elif R.have("checkov"):
                d = out / f"checkov{sfx}"
                R(["checkov", "-d", str(target), "-o", "sarif", "--output-file-path", str(d), "--quiet", "--compact",
                   "--download-external-modules", "false"], ws, a.timeout)
                f = d / "results_sarif.sarif"
                rec("checkov", "ok" if f.exists() else "failed", str(f.relative_to(out)), sarif_count(f) if f.exists() else None)
            else:
                rec("checkov", "missing")

        if want("hadolint") and "containers-iac" in stacks:
            files = [p for p in target.rglob("Dockerfile*") if "node_modules" not in p.parts][:10]
            if not R.have("hadolint"):
                rec("hadolint", "missing")
            elif files:
                f = out / f"hadolint{sfx}.json"
                R(f"hadolint -f json {' '.join(json.dumps(str(x)) for x in files)} > {json.dumps(str(f))}", ws, a.timeout, shell=True)
                rec("hadolint", "ok" if f.exists() else "failed", f.name, json_count(f, "hadolint") if f.exists() else None)

        if want("gosec") and "go" in stacks:
            mods = dirs_with(target, "go.mod")
            if not R.have("gosec"):
                rec("gosec", "missing")
            for i, d in enumerate(mods if R.have("gosec") else []):
                f = out / f"gosec{sfx}-{i}.sarif"
                R(["gosec", "-quiet", "-no-fail", "-fmt", "sarif", "-out", str(f), "./..."], d, a.timeout)
                rec("gosec", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None,
                       str(d.relative_to(target)) or ".")

        if want("govulncheck") and "go" in stacks:
            mods = dirs_with(target, "go.mod")
            if not R.have("govulncheck"):
                rec("govulncheck", "missing")
            for i, d in enumerate(mods if R.have("govulncheck") else []):
                f = out / f"govulncheck{sfx}-{i}.sarif"
                code, log = R(f"govulncheck -format sarif ./... > {json.dumps(str(f))}", d, a.timeout, shell=True)
                ok = code == 0 and f.exists() and f.stat().st_size > 0
                note = str(d.relative_to(target)) or "."
                if not ok:  # source mode needs code that type-checks; fall back to the module requirements
                    code, log = R(f"govulncheck -scan module -format sarif > {json.dumps(str(f))}", d, a.timeout, shell=True)
                    ok = code == 0 and f.exists() and f.stat().st_size > 0
                    note += "; module mode (the code did not type-check, so reachability was not analysed)" if ok else \
                        "; needs code that builds and the Go vulnerability database (network or GOVULNDB mirror)"
                rec("govulncheck", "ok" if ok else "failed", f.name, sarif_count(f) if ok else None, note)

        if want("cargo-audit") and "rust" in stacks:
            locks = dirs_with(target, "Cargo.lock")
            if not R.have("cargo-audit"):
                rec("cargo-audit", "missing")
            elif not locks:
                rec("cargo-audit", "failed", note="no Cargo.lock: commit one (applications) or run `cargo generate-lockfile` on a copy")
            for i, d in enumerate(locks if R.have("cargo-audit") else []):
                f = out / f"cargo-audit{sfx}-{i}.json"
                R(f"cargo-audit audit --json > {json.dumps(str(f))}", d, a.timeout, shell=True)
                ok = f.exists() and f.stat().st_size > 0
                rec("cargo-audit", "ok" if ok else "failed", f.name, json_count(f, "cargo-audit") if ok else None,
                       str(d.relative_to(target)) or ".")

        if want("cargo-deny") and "rust" in stacks:
            crates = dirs_with(target, "Cargo.toml", limit=3)
            if not R.have("cargo-deny"):
                rec("cargo-deny", "missing")
            for i, d in enumerate(crates if R.have("cargo-deny") else []):
                f = out / f"cargo-deny{sfx}-{i}.json"
                R(f"cargo-deny --format json check advisories bans sources 2> {json.dumps(str(f))}", d, a.timeout, shell=True)
                rec("cargo-deny", "ok" if f.exists() else "failed", f.name, None, str(d.relative_to(target)) or ".")

        if want("dependency-check") and "java-spring" in stacks:
            if R.have("dependency-check", "dependency-check.sh"):
                exe = R.have("dependency-check", "dependency-check.sh")
                d = out / f"dependency-check{sfx}"
                R([exe, "--scan", str(target), "--format", "SARIF", "--out", str(d), "--project", "vapt-squad"], ws, a.timeout)
                f = d / "dependency-check-report.sarif"
                rec("dependency-check", "ok" if f.exists() else "failed", str(f.relative_to(out)), sarif_count(f) if f.exists() else None)
            else:
                rec("dependency-check", "missing")

        if want("trivy-config") and "containers-iac" in stacks:
            if R.have("trivy"):
                f = out / f"trivy-config{sfx}.sarif"
                R(["trivy", "config", "--timeout", f"{max(a.timeout // 60, 10)}m", "--format", "sarif", "-o", str(f), str(target)], ws, a.timeout)
                rec("trivy-config", "ok" if f.exists() else "failed", f.name, sarif_count(f) if f.exists() else None)
            else:
                rec("trivy-config", "missing")

        if want("phpcs") and "wordpress" in stacks:
            if R.have("phpcs"):
                f = out / f"phpcs{sfx}.json"
                R(f"phpcs --standard=WordPress --sniffs=WordPress.Security.EscapeOutput,WordPress.Security.NonceVerification,"
                    f"WordPress.Security.ValidatedSanitizedInput,WordPress.DB.PreparedSQL --report=json "
                    f"--ignore=*/vendor/*,*/node_modules/* {json.dumps(str(target))} > {json.dumps(str(f))}", ws, a.timeout, shell=True)
                ok = f.exists() and f.stat().st_size > 0
                note = "" if ok else "needs the WordPress Coding Standards (composer global require wp-coding-standards/wpcs)"
                rec("phpcs", "ok" if ok else "failed", f.name, None, note)
            else:
                rec("phpcs", "missing")

    summary = {"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "sandbox": R.mode,
               "build_steps": "allowed" if R.builds else "off", "scanner_configs": configs_seen, "results": results}
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = ["# Scanner results", "", "Scanner hits are leads, not findings: an agent must reproduce or confirm each one.",
             "Missing, failed or skipped tools are coverage gaps (record them in coverage-matrix.md).", "",
             f"Sandbox: **{R.mode}** · build steps {'allowed' if R.builds else 'off'}.", "",
             "| Tool | Status | Results | File | Note |", "|---|---|---|---|---|"]
    lines += [f"| {r['tool']} | {r['status']} | {'' if r['count'] is None else r['count']} | {r['file']} | {r['note']} |" for r in results]
    (out / "index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    if configs_seen:
        lines += ["", "Scanner settings found in the target (they can suppress results; review them as part of the assessment): " +
                  ", ".join(f"`{c}`" for c in configs_seen) + "."]
        (out / "index.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    gaps = [r["tool"] for r in results if r["status"] in ("missing", "failed", "skipped")]
    print(f"\nWrote {out / 'index.md'}." + (f" Coverage gaps: {', '.join(gaps)}." if gaps else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
