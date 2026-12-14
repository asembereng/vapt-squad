#!/usr/bin/env python3
"""vapt-squad preflight: resolve flags, detect stacks and tools, apply best-practice checks.

Writes <out>/engagement.json and <out>/preflight-report.md.
Exit codes: 0 = OK, 1 = warnings need user confirmation, 2 = STOP.

Example:
  python scripts/preflight.py --target ./repo --profile fintech --depth deep \
      --lang en,fr --model claude --data-residency cloud --out ./assessment
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authlib  # noqa: E402
import guardlib  # noqa: E402
import sandboxlib  # noqa: E402
import sourcelib  # noqa: E402
from _common import DEPTHS, PROFILES, STACKS  # noqa: E402

PROFILE_DEFAULTS = {
    "gov-critical": {"depth": "deep", "standards": ["asvs-l3", "api-top10", "masvs", "cis", "iso27001", "nist-csf"]},
    "gov-finance": {"depth": "deep", "standards": ["asvs-l2", "asvs-l3-payments", "api-top10", "iso27001", "coso-sod"]},
    "fintech": {"depth": "deep", "standards": ["asvs-l3", "api-top10", "masvs-l2", "pci-dss-4", "iso27001", "swift-cscf"]},
    "health": {"depth": "standard", "standards": ["asvs-l2", "asvs-l3-clinical", "api-top10", "masvs", "fhir-security", "iso27799"]},
    "ngo-donor": {"depth": "standard", "standards": ["asvs-l2", "api-top10", "masvs", "iso27001", "donor-dp-policy"]},
    "enterprise": {"depth": "standard", "standards": ["asvs-l2", "api-top10", "cis", "m365-secure-score", "iso27001"]},
    "saas": {"depth": "standard", "standards": ["asvs-l2", "asvs-l3-tenancy", "api-top10", "samm", "cis", "soc2", "iso27001"]},
    "web-commerce": {"depth": "standard", "standards": ["asvs-l2", "owasp-top10", "pci-dss-4"]},
    "generic": {"depth": "standard", "standards": ["asvs-l2", "owasp-top10", "api-top10", "cis"]},
}
CRITICAL_PROFILES = {"gov-critical", "gov-finance", "fintech", "health"}

ROSTER = {
    "quick": ["A00", "A04", "A10", "A13"],
    "standard": ["A00", "A01", "A03", "A04", "A05", "A10", "A11", "A13"],
    "deep": ["A00", "A01", "A02", "A03", "A04", "A05", "A07", "A08", "A09", "A10", "A11", "A12", "A13"],
    "assurance": ["A00", "A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10", "A11", "A12", "A13"],
}

CORE_TOOLS = ["semgrep", "gitleaks", "trivy", "osv-scanner"]
STACK_TOOLS = {
    "django": ["bandit", "pip-audit"],
    "odoo": ["bandit", "pip-audit"],
    "node": ["npm"],
    "laravel": ["composer", "phpstan"],
    "dotnet": ["dotnet"],
    "flutter-android": ["flutter", "jadx", "apktool", "adb"],
    "go": ["go", "gosec", "govulncheck"],
    "rust": ["cargo", "cargo-audit", "cargo-deny"],
    "java-spring": ["java", "dependency-check"],
    "python-web": ["bandit", "pip-audit"],
    "containers-iac": ["hadolint", "checkov"],
    "wordpress": ["php", "phpcs"],
    "generic-web": [],
    "m365-azure": ["az", "pwsh", "prowler"],
}
HOSTED_TOOLS = ["nmap", "nuclei", "testssl.sh"]

CLOUD_MODEL_HINTS = ("claude", "codex", "gpt", "openai", "gemini", "anthropic", "copilot", "cursor")
LOCAL_MODEL_HINTS = ("ollama", "lmstudio", "lm-studio", "vllm", "llama.cpp", "local", "tgi")

KEYWORDS = [
    ("gov-critical", r"election|ballot|polling|returning.officer|voter|civil.?regist|national.?id|birth.?regist", 3),
    ("gov-finance", r"payroll|payslip|salary|pension|ifmis|treasury|revenue.?authority|tax.?assess|establishment", 2),
    ("fintech", r"ledger|wallet|remit|money.?transfer|fx.?rate|settlement|swift|iban|mobile.?money|kyc|aml", 2),
    ("health", r"patient|clinical|fhir|hl7|dhis2|openimis|claim.?adjudicat|prescription|insuree", 2),
    ("ngo-donor", r"grant|donor|beneficiar|scholarship|disbursement|kobo|odk", 2),
    ("saas", r"tenant|multi.?tenant|subscription.?plan|organisation_id|organization_id", 2),
    ("web-commerce", r"cart|checkout|coupon|woocommerce|magento|shopify", 1),
]


def load_config(path: str | None) -> dict:
    if not path:
        return {}
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit("PyYAML not installed: use a .json config or `pip install pyyaml`.")
        return yaml.safe_load(text) or {}
    return json.loads(text)


def split_list(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        return [str(x).strip() for x in v if str(x).strip()]
    return [x.strip() for x in str(v).split(",") if x.strip()]


def fetch_source(repo: dict, ref: str, dest: Path, full_history: bool, stops: list, notices: list) -> dict:
    """Clone a repository link into the engagement folder (pinned to one commit) and describe it."""
    print(f"Cloning {repo['url']}{' at ' + (ref or repo['ref']) if (ref or repo['ref']) else ''} into {dest} …", file=sys.stderr)
    r = sourcelib.clone(repo, dest, ref, full_history=full_history)
    if not r["ok"]:
        stops.append(("S6", f"Could not clone {repo['url']}: {r['error']}",
                      "Check the link, the ref and your network (private repositories need git credentials set up "
                      "for this machine), or clone it yourself and pass the folder."))
        return {"url": repo["url"], "error": r["error"]}
    root = Path(r["path"])
    src = {"url": repo["url"], "host": repo["host"], "repo": repo["path"], "ref": r["ref"], "commit": r["commit"],
           "path": str(root), "licence": sourcelib.detect_licence(root), "security_policy": sourcelib.security_policy(root),
           "report_channel": sourcelib.report_channel(repo), "full_history": full_history}
    notices.append(f"Cloned {repo['url']} at {r['commit'][:12]} into {root}. The assessment covers this commit; "
                   "the repository host is where the code came from, not a target.")
    if (root / ".gitmodules").exists():
        notices.append("The repository has submodules; they were not fetched (their code is not assessed).")
    return src


def is_url(t: str) -> bool:
    return bool(re.match(r"^[a-z][a-z0-9+.-]*://", t, re.I))


def iter_files(root: Path, limit: int = 20000):
    skip = {".git", "node_modules", ".venv", "venv", "__pycache__", "build", "dist", ".dart_tool", "vendor", "bin", "obj",
            "target", ".terraform", ".gradle"}
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for f in filenames:
            yield Path(dirpath) / f
            n += 1
            if n >= limit:
                return


COMPOSE_FILES = ("docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml")
JAVA_SERVER_RX = r"(?i)spring-boot|springframework|jakarta\.|javax\.servlet|io\.quarkus|io\.micronaut|dropwizard|vertx"
PY_WEB_RX = r"(?im)^\s*[\"']?(fastapi|flask|starlette|litestar|aiohttp|quart|sanic|tornado|falcon|bottle)\b"
K8S_RX = r"(?m)^apiVersion:\s*\S+[\s\S]{0,400}?^kind:\s*(Deployment|StatefulSet|DaemonSet|Pod|Service|Ingress|Role|ClusterRole|RoleBinding|ClusterRoleBinding|CronJob|Job|NetworkPolicy|Secret|ConfigMap)\b"


def detect_stacks(paths: list[Path]) -> tuple[list[str], dict]:
    found, evidence = set(), {}

    def mark(stack, why):
        found.add(stack)
        evidence.setdefault(stack, why)

    for root in paths:
        if root.is_file():
            root = root.parent
        for f in iter_files(root):
            name = f.name
            low = name.lower()
            if name == "manage.py" or (name in ("requirements.txt", "pyproject.toml") and _contains(f, r"(?i)\bdjango\b")):
                mark("django", str(f))
            if name == "__manifest__.py" or name == "odoo-bin" or low.endswith("odoo.conf"):
                mark("odoo", str(f))
            if name == "pubspec.yaml" or name == "AndroidManifest.xml":
                mark("flutter-android", str(f))
            if name == "artisan" or (name == "composer.json" and _contains(f, r"laravel/framework")):
                mark("laravel", str(f))
            if low.endswith((".csproj", ".sln")):
                mark("dotnet", str(f))
            if name == "package.json" and "node_modules" not in f.parts:
                mark("node", str(f))
            if low.endswith((".bicep",)) or name == "azure-pipelines.yml" or (low.endswith(".tf") and _contains(f, r"azurerm")):
                mark("m365-azure", str(f))
            if name == "go.mod":
                mark("go", str(f))
            if name == "Cargo.toml":
                mark("rust", str(f))
            if name in ("pom.xml", "build.gradle", "build.gradle.kts") and _contains(f, JAVA_SERVER_RX):
                mark("java-spring", str(f))
            if name in ("pyproject.toml", "Pipfile", "setup.py", "setup.cfg") or (low.startswith("requirements") and low.endswith((".txt", ".in"))):
                if _contains(f, PY_WEB_RX):
                    mark("python-web", str(f))
            if (name.startswith("Dockerfile") or low.endswith(".dockerfile") or name in COMPOSE_FILES
                    or name in ("Chart.yaml", "kustomization.yaml", "kustomization.yml", ".terraform.lock.hcl")
                    or low.endswith((".tf", ".tofu"))
                    or (low.endswith((".yaml", ".yml")) and _contains(f, K8S_RX, 20_000))
                    or (f.parent.name == "workflows" and f.parent.parent.name == ".github" and low.endswith((".yml", ".yaml")))
                    or name == ".gitlab-ci.yml"):
                mark("containers-iac", str(f))
            if name in ("wp-config.php", "wp-config-sample.php", "wp-settings.php") or (name == "style.css" and _contains(f, r"(?m)^\s*Theme Name:", 4000)) \
                    or (low.endswith(".php") and _contains(f, r"(?m)^\s*\*?\s*Plugin Name:", 4000)):
                mark("wordpress", str(f))
    if found and "generic-web" not in found:
        found.add("generic-web")
        evidence.setdefault("generic-web", "added by default for web/infra checks")
    return sorted(found), evidence


def _contains(f: Path, pattern: str, max_bytes: int = 200_000) -> bool:
    try:
        return re.search(pattern, f.read_text(encoding="utf-8", errors="ignore")[:max_bytes]) is not None
    except OSError:
        return False


def suggest_profile(paths: list[Path], stacks: list[str]) -> tuple[str, dict, str | None]:
    scores = {p: 0 for p in PROFILES}
    annex = None
    rx = [(p, re.compile(r, re.I), w) for p, r, w in KEYWORDS]
    for root in paths:
        if root.is_file():
            root = root.parent
        for f in iter_files(root, limit=6000):
            if f.suffix.lower() not in {".py", ".md", ".js", ".ts", ".php", ".cs", ".dart", ".xml", ".yml", ".yaml", ".json", ".html",
                                        ".go", ".rs", ".java", ".kt", ".sql"}:
                continue
            try:
                text = (f.name + " " + f.read_text(encoding="utf-8", errors="ignore")[:20000]).lower()
            except OSError:
                continue
            for p, r, w in rx:
                hits = len(r.findall(text))
                if hits:
                    scores[p] += min(hits, 20) * w
            if re.search(r"election|ballot|polling.station|returning.officer", text):
                annex = "elections"
    if "odoo" in stacks or "dotnet" in stacks:
        scores["enterprise"] += 15
    best = max(scores, key=lambda k: scores[k])
    if scores[best] < 10:
        best = "generic"
    if best != "gov-critical":
        annex = None
    return best, scores, annex


def tool_available(name: str) -> str | None:
    return shutil.which(name)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config")
    ap.add_argument("--target", help="source folder(s), approved URLs, or a repository link (https://github.com/owner/repo, "
                                         "…/tree/<ref>, git@host:owner/repo.git): a repository is cloned into the "
                                         "engagement folder at one commit")
    ap.add_argument("--ref", help="branch, tag or commit to clone when --target is a repository link (default: its default branch)")
    ap.add_argument("--mode", choices=["local", "hosted", "hybrid", "diff"])
    ap.add_argument("--base", help="git ref to diff against in --mode diff (e.g. origin/main)")
    ap.add_argument("--end-date", help="last day of the authorised testing window, YYYY-MM-DD")
    ap.add_argument("--allowed-hosts", help="hosted targets in scope: hosts, *.domains or CIDRs")
    ap.add_argument("--prod-hosts", help="production hosts: never actively tested")
    ap.add_argument("--lab-networks", help="isolated lab CIDRs local testing may reach (default 127.0.0.0/8,::1/128,172.16.0.0/12)")
    ap.add_argument("--fix", action="store_true", help="let agents propose fix patches (local copy only)")
    ap.add_argument("--avoid-paths", help="files or globs no agent may read, search or change (vendored code, other clients' data)")
    ap.add_argument("--validate-auth", action="store_true", help="check the test logins, then stop before the assessment")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "none"], help="CI gate threshold")
    ap.add_argument("--auth-ref")
    ap.add_argument("--prod")
    ap.add_argument("--data-residency", choices=["cloud", "local-model", "redact"])
    ap.add_argument("--client")
    ap.add_argument("--owner", choices=["ours", "client", "third-party"])
    ap.add_argument("--out-of-scope")
    ap.add_argument("--profile", choices=PROFILES)
    ap.add_argument("--annex")
    ap.add_argument("--stack")
    ap.add_argument("--standards")
    ap.add_argument("--focus")
    ap.add_argument("--exclude")
    ap.add_argument("--depth", choices=DEPTHS)
    ap.add_argument("--engine", choices=["native", "multi-session", "single"])
    ap.add_argument("--model")
    ap.add_argument("--cross-model")
    ap.add_argument("--validation", choices=["two-key", "strict"])
    ap.add_argument("--prior")
    ap.add_argument("--retest")
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report")
    ap.add_argument("--format")
    ap.add_argument("--brand", help="neutral (default), noir-gold, client, or a path to a brand JSON file")
    ap.add_argument("--lang")
    ap.add_argument("--sandbox", choices=list(sandboxlib.MODES),
                    help="how the run is isolated: ask (default: explain options and let the person choose), none, toolbox, lab, sealed")
    ap.add_argument("--allow-builds", action="store_true",
                    help="allow steps that execute the target's own code (installs, builds, CodeQL builds) even without a container")
    ap.add_argument("--unattended", action="store_true", help="no person is present to choose (also detected from CI variables)")
    ap.add_argument("--out", default="assessment", help="assessment folder to write into")
    a = ap.parse_args()

    cfg = load_config(a.config)

    def get(key, default=None):
        v = getattr(a, key.replace("-", "_"), None)
        if v not in (None, False):
            return v
        return cfg.get(key.replace("-", "_"), cfg.get(key, default))

    stops, warns, notices = [], [], []

    targets = split_list(get("target"))
    mode = get("mode", "local")
    auth_ref = get("auth_ref")
    prod = str(get("prod", "none"))
    residency = get("data_residency")
    owner_given = get("owner") is not None
    owner = get("owner", "ours")
    model = str(get("model", "unknown")).lower()

    # --- targets
    local_paths, urls = [], []
    source = {}
    if not targets:
        stops.append(("S6", "No --target given.", "Pass the source folder (and/or approved URLs) to assess."))
    out_dir = Path(a.out).expanduser().resolve()
    for t in targets:
        repo = sourcelib.parse(t)
        if repo and not source:
            source = fetch_source(repo, get("ref") or "", out_dir.parent / "source" / repo["name"],
                                  full_history=(mode == "diff"), stops=stops, notices=notices)
            if source.get("commit"):
                local_paths.append(Path(source["path"]))
            continue
        if repo:
            stops.append(("S6", f"More than one repository link: {t}.", "Assess one repository per engagement."))
            continue
        if is_url(t):
            urls.append(t)
        else:
            p = Path(t).expanduser().resolve()
            if not p.exists():
                stops.append(("S6", f"Target path does not exist: {t}", "Check the path."))
            else:
                local_paths.append(p)

    # --- STOP rules
    if mode in ("hosted", "hybrid") and not auth_ref:
        stops.append(("S1", f"--mode {mode} without --auth-ref.",
                      "Get written approval from whoever controls the hosted systems and pass its reference with --auth-ref."))
    if prod not in ("none", "readonly"):
        stops.append(("S2", f"--prod {prod} is not allowed.", "Use --prod none (default) or --prod readonly."))
    if mode == "local" and urls:
        stops.append(("S3", f"URL target(s) {urls} while --mode local.",
                      "Remove the URLs, or use --mode hosted/hybrid with --auth-ref."))
    if source.get("commit"):
        if not owner_given:
            owner = "third-party"
            notices.append(f"Code from {source['url']} is treated as third-party (--owner third-party). Say --owner ours "
                           "if you or your organisation wrote it.")
        lic = source.get("licence") or {}
        if owner == "third-party" and not auth_ref and lic.get("open"):
            auth_ref = (f"open-source licence {lic['spdx']} ({lic['file']}): {source['url']} at "
                        f"{source['commit'][:12]}; local copy only, findings reported privately")
            warns.append(("W20", f"Consent is taken from the project's {lic['spdx']} licence, which lets anyone run and "
                          "study the code. That covers your local copy only: not the project's websites, demos or "
                          "services, and not its users' deployments.",
                          "Confirm you will test only the local copy and report findings privately to the maintainers "
                          "(the report adds a disclosure section and a draft, final/disclosure.<lang>.md), or pass your "
                          "own --auth-ref."))
        elif owner == "third-party" and not auth_ref:
            why = ("no licence file was found, so the code is all rights reserved" if not lic.get("spdx") else
                   f"its licence ({lic['spdx']}) is not a recognised open-source licence")
            stops.append(("S4", f"{source['url']}: {why}.",
                          "Get the copyright holder's permission and pass it with --auth-ref, or choose another project."))
    if owner in ("client", "third-party") and not auth_ref:
        stops.append(("S4", f"--owner {owner} without --auth-ref.",
                      "Record the code owner's consent reference with --auth-ref, even for local testing."))
    if residency == "local-model" and any(h in model for h in CLOUD_MODEL_HINTS) and not any(h in model for h in LOCAL_MODEL_HINTS):
        stops.append(("S5", f"--data-residency local-model but --model '{model}' looks like a cloud service.",
                      "Run on a self-hosted model (e.g. --model ollama:<name>) or change the residency decision with the client."))

    if mode == "diff":
        if not get("base"):
            stops.append(("S7", "--mode diff without --base.", "Give the git ref to compare with, e.g. --base origin/main."))
        elif local_paths and not (local_paths[0] / ".git").exists() and not any((p / ".git").exists() for p in local_paths[0].parents):
            stops.append(("S7", "--mode diff but the target is not a git repository.", "Point --target at a git checkout."))
        if urls:
            stops.append(("S3", "--mode diff with URL targets.", "Diff mode reviews code changes only; remove the URLs."))
    allowed_hosts = split_list(get("allowed_hosts"))
    if mode in ("hosted", "hybrid") and not (allowed_hosts or urls):
        warns.append(("W9", f"--mode {mode} but no --allowed-hosts and no URL targets.",
                      "The scope gate will block every remote host until you list the approved ones."))
    end_date = get("end_date")
    if end_date:
        try:
            if dt.date.fromisoformat(str(end_date)) < dt.date.today():
                stops.append(("S8", f"Engagement end date {end_date} is in the past.", "Renew the authorisation and set a new --end-date."))
        except ValueError:
            stops.append(("S8", f"--end-date '{end_date}' is not YYYY-MM-DD.", "Use the format 2027-01-31."))
    elif mode in ("hosted", "hybrid"):
        warns.append(("W10", "Hosted testing without --end-date.", "Set the last authorised day so the gate stops testing after it."))
    # --- authenticated testing
    auth = cfg.get("auth") or {}
    if auth:
        auth_errors, auth_warns = authlib.validate(auth)
        for p in authlib.literal_credentials(auth):
            stops.append(("S9", f"Credential written in the config ({p}).",
                          "Remove it, rotate it if the file was shared, and name an environment variable instead (password_env: VAPT_CLERK_PASS)."))
        for e in auth_errors:
            if "literal credential" not in e:
                warns.append(("W13", f"Auth block: {e}", "Fix the auth block, then run scripts/auth_check.py."))
        for w in auth_warns:
            warns.append(("W14", w, "Add test accounts, or accept that horizontal/vertical authorization tests become coverage gaps."))
        unset = [s for s in authlib.env_status(auth) if not s["set"]]
        if unset:
            warns.append(("W13", "Credential variables not set: " + ", ".join(f"{s['env']} ({s['role']})" for s in unset) + ".",
                          "Set them in the shell that runs the agent; never in a file inside the target or workspace."))
    elif get("validate_auth"):
        stops.append(("S10", "--validate-auth without an auth block in the config.", "Add an auth block (see assets/templates/engagement.example.yaml)."))
    avoid_paths = split_list(get("avoid_paths"))
    if avoid_paths and local_paths:
        for pat in avoid_paths:
            if not any(guardlib._avoid_match(str(f.relative_to(root)), [pat]) for root in local_paths
                       for f in iter_files(root, limit=20000)):
                warns.append(("W15", f"avoid_paths entry '{pat}' matches no file in the target.",
                              "Check the spelling: a rule that matches nothing protects nothing."))
    if get("lab_networks"):
        warns.append(("W12", f"--lab-networks {get('lab_networks')}.",
                      "Confirm these ranges are an isolated lab, not an office or client network."))
    if get("fix") and owner != "ours":
        warns.append(("W11", "--fix on code you do not own.", "Patches stay in the local copy; confirm the client wants proposed patches."))

    # --- stacks and profile
    if get("stack") and str(get("stack")) != "auto":
        stacks = [s for s in split_list(get("stack")) if s in STACKS]
        stack_evidence = {s: "set by user" for s in stacks}
    else:
        stacks, stack_evidence = detect_stacks(local_paths) if local_paths else ([], {})
    suggested, scores, suggested_annex = suggest_profile(local_paths, stacks) if local_paths else ("generic", {}, None)
    profile = get("profile") or suggested
    annex = get("annex") or (suggested_annex if profile == "gov-critical" else None)
    if get("profile") and get("profile") != suggested and local_paths:
        warns.append(("W8", f"Profile '{profile}' differs from the suggestion '{suggested}' based on the code.",
                      "Confirm the profile is intentional; it sets how severely findings are rated."))
    if not get("profile"):
        notices.append(f"Profile not given: suggested '{suggested}' from code signals. Confirm with the user before Phase 1.")

    depth = get("depth") or ("quick" if mode == "diff" else PROFILE_DEFAULTS[profile]["depth"])
    validation = get("validation") or ("strict" if depth == "assurance" else "two-key")
    engine = get("engine") or "native"
    cross = split_list(get("cross_model"))
    standards = split_list(get("standards")) or PROFILE_DEFAULTS[profile]["standards"]
    langs = [l for l in split_list(get("lang") or "en") if l in ("en", "fr")] or ["en"]

    # --- WARN rules
    if depth == "quick" and profile in CRITICAL_PROFILES and mode != "diff":
        warns.append(("W1", f"--depth quick on profile {profile}.",
                      "Business-logic and authorization depth will be skipped; use standard or deeper for these systems."))
    if engine == "single" and not cross:
        warns.append(("W2", "Single engine without --cross-model.",
                      "Validator independence is weaker; the report will state this."))
    if not residency and owner != "ours":
        warns.append(("W3", "No --data-residency decision for code you do not own.",
                      "Agree with the client whether cloud models may process it: cloud, local-model or redact."))
    if not residency and owner == "ours":
        notices.append("--data-residency not set; defaulting to 'cloud' for code owned by us.")
        residency = "cloud"
    if prod == "readonly":
        warns.append(("W4", "--prod readonly.", "Every production action must be approved, logged and hashed (rules 5–6)."))
    if depth == "assurance" and not cross:
        warns.append(("W5", "Assurance depth without --cross-model.", "Add at least one other model for the validator."))
    if depth == "assurance" and validation == "two-key":
        warns.append(("W7", "Assurance depth with two-key validation.", "Assurance normally uses --validation strict."))

    # --- sandbox (how the run is isolated: the person's choice)
    ab = get("allow_builds")
    sandbox = sandboxlib.assess(
        owner, local_paths, requested=str(get("sandbox", "ask")), stacks=stacks,
        allow_builds=bool(ab) if ab not in (None, "") else None,
        unattended=sandboxlib.is_unattended(bool(get("unattended"))),
        pull_allowed=bool(cfg.get("sandbox_pull")), variant=str(cfg.get("sandbox_variant", "slim")),
        probe=os.environ.get("VAPT_SANDBOX_PROBE", "1") != "0", offline=bool(cfg.get("sandbox_offline")),
        agent=str(cfg.get("sandbox_agent", "claude")), oci_runtime=str(cfg.get("sandbox_runtime", "") or ""))
    stops += [tuple(x) for x in sandbox["stop"]]
    warns += [tuple(x) for x in sandbox["warn"]]
    if sandbox["decision"]:
        notices.append(sandbox["decision"])
    in_toolbox = sandbox["mode"] in sandboxlib.CONTAINER_MODES
    if sandbox["mode"] == "lab":
        notices.append("Lab mode: after preflight, start the lab with python scripts/lab.py up (builds the app image the first "
                       "time), and run proof commands with toolbox.py run --lab. See references/labs.md.")
    if sandbox["mode"] == "sealed" and not sandbox.get("inside"):
        notices.append("Sealed mode: start the lab first if you want one (python scripts/lab.py up), then start the agent "
                       "inside the sealed container with python scripts/toolbox.py seal --workspace <this folder>. The AI key "
                       "stays in the proxy container. See references/sandbox.md section 7.")
    if sandbox.get("inside"):
        notices.append("Running inside the sealed container: tools run here directly; lab start/stop happens on the host.")
    if not sandbox["allow_builds"]:
        notices.append("Build steps are off: package installs, Gradle/Maven/MSBuild and CodeQL builds of compiled code are skipped "
                       "and recorded as coverage gaps (allow them with --allow-builds, or run in the toolbox).")

    # --- tools
    tools = {}
    needed = list(CORE_TOOLS)
    for s in stacks:
        needed += STACK_TOOLS.get(s, [])
    if mode in ("hosted", "hybrid"):
        needed += HOSTED_TOOLS
    box = sandboxlib.TOOLBOX_TOOLS.get(sandbox["variant"], set()) if in_toolbox else set()
    for t in dict.fromkeys(needed):
        tools[t] = ("toolbox" if t in box else None) or tool_available(t)
    missing = [t for t, p in tools.items() if not p]
    if missing:
        warns.append(("W6", f"Security tools missing: {', '.join(missing)}.",
                      "Install them, or accept that their checks become coverage gaps."))

    # --- roster
    roster = list(ROSTER[depth])
    if "flutter-android" in stacks and "A06" not in roster:
        roster.append("A06")
        notices.append("A06 (mobile) added because a mobile app was detected.")
    if any(s in stacks for s in ("containers-iac", "m365-azure")) and "A07" not in roster:
        roster.append("A07")
        notices.append("A07 (infrastructure) added because containers/IaC/cloud config were detected.")
    if mode in ("hosted", "hybrid") and "A12" not in roster:
        roster.append("A12")
        notices.append("A12 (external surface) added for hosted targets.")
    roster = sorted(set(roster), key=lambda r: int(r[1:]))

    notices.append(f"Standards applied: {', '.join(standards)}.")
    notices.append(f"Report languages: {', '.join(langs)}.")
    if annex:
        notices.append(f"Annex '{annex}' loaded on top of profile {profile}.")

    engagement = {
        "created_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "client": get("client") or "",
        "targets": {"local": [str(p) for p in local_paths], "urls": urls},
        "source": source,
        "mode": mode, "base": get("base") or "", "auth_ref": auth_ref or "", "prod": prod,
        "end_date": str(end_date) if end_date else "", "allowed_hosts": allowed_hosts,
        "prod_hosts": split_list(get("prod_hosts")), "fix": bool(get("fix")),
        "lab_networks": split_list(get("lab_networks")) or ["127.0.0.0/8", "::1/128", "172.16.0.0/12"],
        "fail_on": get("fail_on") or ("high" if mode == "diff" else "none"),
        "data_residency": residency, "owner": owner,
        "out_of_scope": split_list(get("out_of_scope")),
        "avoid_paths": avoid_paths, "validate_auth_only": bool(get("validate_auth")),
        "auth": auth,
        "profile": profile, "profile_suggested": suggested, "annex": annex,
        "stacks": stacks, "stack_evidence": stack_evidence,
        "standards": standards,
        "focus": split_list(get("focus")), "exclude": split_list(get("exclude")),
        "depth": depth, "roster": roster,
        "engine": engine, "model": model, "cross_model": cross, "validation": validation,
        "prior": get("prior") or "", "retest": get("retest") or "",
        "dry_run": bool(get("dry_run")), "resume": bool(get("resume")),
        "report": split_list(get("report")) or ["exec", "technical", "register", "roadmap", "compliance", "retest"],
        "format": split_list(get("format")) or ["md", "docx", "xlsx"],
        "brand": get("brand") or "neutral", "lang": langs,
        "tools": {k: (v or None) for k, v in tools.items()},
        "sandbox": sandbox,
        "checks": {"stop": [list(s) for s in stops], "warn": [list(w) for w in warns], "notice": notices},
    }

    out = Path(a.out).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "engagement.json").write_text(json.dumps(engagement, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = ["# Preflight report", "", f"Generated {engagement['created_utc']}", ""]
    lines += ["| Setting | Value |", "|---|---|"]
    for k in ["client", "mode", "base", "owner", "data_residency", "profile", "annex", "depth", "engine", "model",
              "validation", "end_date", "fix", "fail_on", "brand"]:
        lines.append(f"| {k} | {engagement[k] if engagement[k] not in (None, '') else '—'} |")
    lines.append(f"| targets | {', '.join(engagement['targets']['local'] + urls) or '—'} |")
    if source.get("commit"):
        lines.append(f"| source | {source['url']} at `{source['commit'][:12]}` ({source.get('ref')}); licence "
                     f"{(source.get('licence') or {}).get('spdx') or 'none found'}; security policy "
                     f"{source.get('security_policy') or 'none found'} |")
    lines.append(f"| allowed hosts | {', '.join(allowed_hosts) or '—'} |")
    lines.append(f"| production hosts | {', '.join(engagement['prod_hosts']) or '—'} |")
    lines.append(f"| stacks | {', '.join(stacks) or '—'} |")
    lines.append(f"| roster | {', '.join(roster)} |")
    lines.append(f"| languages | {', '.join(langs)} |")
    lines += ["", "## STOP", ""] + ([f"- **{c}** {m} → {fix}" for c, m, fix in stops] or ["- none"])
    lines += ["", "## WARN (needs confirmation)", ""] + ([f"- **{c}** {m} → {fix}" for c, m, fix in warns] or ["- none"])
    lines += ["", "## NOTICE", ""] + [f"- {n}" for n in notices]
    sb = sandbox
    lines += ["", "## Sandbox", "",
              f"Mode: **{sb['mode']}** (requested {sb['requested']}; recommended {sb['recommended']}; ideal for this code {sb['ideal']}) · "
              f"build steps {'allowed' if sb['allow_builds'] else 'off'} · " + (
                  "running inside the vapt-squad container" if sb.get("inside") else
                  f"image `{sb['sealed']['ref']}` {'present' if sb['sealed']['ready'] else 'not on this machine'}"
                  if sb["mode"] == "sealed" else
                  f"image `{sb['image']['ref']}` {'present' if sb['image']['present'] else 'not downloaded'}")
              + (f" · OCI runtime {sb['oci_runtime']}" if sb.get("oci_runtime") else ""), "",
              "| Option | Available | Note |", "|---|---|---|"] + \
             [f"| {o['mode']} | {'yes' if o['available'] else 'no'} | {o['reason']} |" for o in sb["options"]]
    if sb["mode"] == "ask":
        lines += ["", "### Show this to the person, then rerun preflight with --sandbox <choice>", "", sandboxlib.choice_text(sb)]
    lines += ["", "## Tools", "", "| Tool | Found |", "|---|---|"] + [f"| {t} | {p or 'MISSING'} |" for t, p in tools.items()]
    (out / "preflight-report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print("\n".join(lines))
    if stops:
        print("\nRESULT: STOP – fix the items above before continuing.")
        return 2
    if warns:
        print("\nRESULT: WARN – show each warning to the user and get explicit confirmation before continuing.")
        return 1
    print("\nRESULT: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
