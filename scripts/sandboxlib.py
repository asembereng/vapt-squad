"""Optional containers for vapt-squad: how a run is isolated, and the toolbox image.

The person running the skill chooses the mode (--sandbox). This module checks what the
machine can do, recommends a mode from who wrote the code, and builds the hardened
`docker run` / `podman run` command used by toolbox.py and run_scanners.py.

Modes
  none     tools run on this machine; steps that execute the target's code are off by default
  toolbox  scanners run in the toolbox container (target read-only, no host secrets mounted)
  lab      toolbox + a throwaway copy of the app on an internal network (Django, Laravel; scripts/lab.py)
  sealed   lab + the agent itself inside, AI key held by a host-side proxy      (planned: 1.7)

Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

MODES = ("ask", "none", "toolbox", "lab", "sealed")
CONTAINER_MODES = ("toolbox", "lab", "sealed")
PLANNED = {"sealed": "1.7"}  # designed, not yet shipped
LAB_STACKS = ("django", "laravel", "java-spring", "python-web", "node", "go", "rust")  # preflight stack names with a lab
IMAGE_REPO = "ghcr.io/asembereng/vapt-squad-toolbox"
PROTOCOL = "1"  # bump when the image layout or tool set changes incompatibly
PROTOCOL_LABEL = "io.vapt-squad.protocol"
SOURCE_LABEL = "io.vapt-squad.source"
CACHE_VOLUME = "vapt-squad-cache"
APPROX_DOWNLOAD = {"slim": "about 1.8 GB on disk", "browser": "about 2.4 GB on disk", "full": "about 4.5 GB on disk"}
CI_ENV = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "BUILDKITE", "JENKINS_URL", "TF_BUILD", "CIRCLECI", "TEAMCITY_VERSION")
# names of variables passed into the toolbox when set (values never appear on the command line)
PASS_ENV = ("NVD_API_KEY", "WPSCAN_API_TOKEN", "SEMGREP_APP_TOKEN")
# tools inside each toolbox variant (run_scanners.py uses these when the sandbox mode is a container mode)
TOOLBOX_TOOLS = {
    "slim": {"semgrep", "bandit", "pip-audit", "checkov", "gitleaks", "trivy", "osv-scanner", "hadolint", "go", "gosec",
             "govulncheck", "cargo-audit", "node", "npm", "php", "composer", "phpcs", "git", "jq", "python3"},
}
TOOLBOX_TOOLS["full"] = TOOLBOX_TOOLS["slim"] | {"codeql", "java", "dependency-check", "dotnet", "cargo", "cargo-deny"}
TOOLBOX_TOOLS["browser"] = TOOLBOX_TOOLS["slim"] | {"chromium", "playwright", "vapt-browse"}
COMPOSE_NAMES = ("compose.yaml", "compose.yml", "docker-compose.yml", "docker-compose.yaml")

ROOT = Path(__file__).resolve().parent.parent


def skill_version() -> str:
    m = re.search(r'version:\s*"([^"]+)"', (ROOT / "SKILL.md").read_text(encoding="utf-8"))
    return m.group(1) if m else "unknown"


def image_ref(variant: str = "slim") -> str:
    return os.environ.get("VAPT_TOOLBOX_IMAGE") or f"{IMAGE_REPO}:{skill_version()}-{variant}"


def is_unattended(flag: bool = False) -> bool:
    return bool(flag) or os.environ.get("VAPT_UNATTENDED") == "1" or any(os.environ.get(v) for v in CI_ENV)


def _run(cmd: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def find_runtime() -> dict:
    """First working container runtime: VAPT_CONTAINER_RUNTIME, then docker, podman, nerdctl."""
    names = [os.environ["VAPT_CONTAINER_RUNTIME"]] if os.environ.get("VAPT_CONTAINER_RUNTIME") else ["docker", "podman", "nerdctl"]
    tried = []
    for name in names:
        path = shutil.which(name)
        if not path:
            continue
        fmt = ["--format", "json"] if Path(path).name.startswith("podman") else ["--format", "{{json .}}"]
        code, out = _run([path, "info"] + fmt, timeout=20)
        if code != 0:
            tried.append(f"{name} is installed but its service is not running")
            continue
        try:
            info = json.loads(out)
        except ValueError:
            info = {}
        host = info.get("host") or {}
        rt = {"ok": True, "name": Path(path).name, "path": path,
              "version": info.get("ServerVersion") or (info.get("version") or {}).get("Version") or "",
              "arch": info.get("Architecture") or host.get("arch") or "",
              "mem_bytes": info.get("MemTotal") or host.get("memTotal") or 0,
              "rootless": bool((host.get("security") or {}).get("rootless")) or "rootless" in json.dumps(info.get("SecurityOptions", []))}
        return rt
    return {"ok": False, "name": "", "path": "", "version": "", "arch": "", "mem_bytes": 0, "rootless": False,
            "error": "; ".join(tried) or "no Docker, Podman or nerdctl found"}


def image_labels(rt: dict, ref: str) -> dict | None:
    """Labels of a local image, or None if it is not present."""
    if not rt.get("ok"):
        return None
    code, out = _run([rt["path"], "image", "inspect", "--format", "{{json .Config.Labels}}", ref], timeout=20)
    if code != 0:
        return None
    try:
        return json.loads(out.strip().splitlines()[0]) or {}
    except (ValueError, IndexError):
        return {}


def app_buildable(paths: list[Path]) -> str:
    """Evidence that the target can be run in a container (used by the lab recommendation)."""
    for root in paths:
        for depth_glob in ("*", "*/*"):
            for f in root.glob(depth_glob):
                if f.name in COMPOSE_NAMES or f.name == "Dockerfile" or f.name.startswith("Dockerfile."):
                    return str(f.relative_to(root))
    return ""


def _chain(ideal: str) -> list[str]:
    return {"sealed": ["sealed", "lab", "toolbox", "none"], "lab": ["lab", "toolbox", "none"],
            "toolbox": ["toolbox", "none"]}.get(ideal, ["none"])


LOSS = {
    "lab": "findings are traced in the code but not demonstrated on a running copy (P2/P3 proof needs a lab)",
    "sealed": "the agent itself is not isolated, so hidden instructions in the code are stopped by guardrails, not by a wall",
    "toolbox": "missing tools become coverage gaps, and steps that run the target's code stay off",
}


def assess(owner: str, local_paths: list[Path], requested: str = "ask", allow_builds: bool | None = None,
           stacks: list[str] | None = None,
           unattended: bool = False, pull_allowed: bool = False, variant: str = "slim", probe: bool = True,
           offline: bool = False) -> dict:
    """Decide the sandbox mode. Returns a dict stored in engagement.json under 'sandbox'.

    'mode' is 'ask' when a person must still choose (the agent shows 'options' and reruns preflight).
    'stop' / 'warn' hold (code, message, fix) tuples for preflight.
    """
    rt = find_runtime() if probe else {"ok": False, "error": "not checked"}
    ref = image_ref(variant)
    labels = image_labels(rt, ref) if probe else None
    present = labels is not None
    proto_ok = present and str((labels or {}).get(PROTOCOL_LABEL, "")) == PROTOCOL
    base = local_paths[0] if local_paths else Path.cwd()
    try:
        free_gb = round(shutil.disk_usage(base).free / 1e9, 1)
    except OSError:
        free_gb = None
    buildable = app_buildable(local_paths)
    lab_stack = next((s for s in (stacks or []) if s in LAB_STACKS), "")
    untrusted = owner in ("client", "third-party")
    ideal = "sealed" if untrusted else ("lab" if lab_stack else "toolbox")

    options = []
    for m in ("none", "toolbox", "lab", "sealed"):
        if m == "none":
            avail, why = True, "always available"
        elif m in PLANNED:
            avail, why = False, f"arrives in v{PLANNED[m]}"
        elif not rt.get("ok"):
            avail, why = False, rt.get("error", "no container runtime")
        elif present and not proto_ok:
            avail, why = False, f"image {ref} does not match this skill version (rebuild or pull it)"
        elif m == "lab" and not lab_stack:
            avail, why = False, f"no lab template for this stack yet (labs exist for {', '.join(LAB_STACKS)})"
        elif m == "lab":
            avail, why = True, (f"{lab_stack} lab; " if present else f"{lab_stack} lab; toolbox ") + \
                ("image ready" if present else f"image not downloaded yet ({APPROX_DOWNLOAD[variant]})") + \
                "; the app image is built on first use"
        else:
            avail, why = True, "image ready" if present else f"image not downloaded yet ({APPROX_DOWNLOAD[variant]})"
        options.append({"mode": m, "available": avail, "reason": why})
    usable = {o["mode"] for o in options if o["available"]}
    recommended = next(m for m in _chain(ideal) if m in usable)

    why = []
    if untrusted:
        why.append(f"the code is {owner} code, which you did not write")
    elif buildable:
        why.append(f"the app can be run in a container ({buildable})")
    if recommended != ideal:
        why.append(f"the ideal option, {ideal}, is not available here ({next(o['reason'] for o in options if o['mode'] == ideal)})")
        why.append(f"with {recommended} instead, {LOSS.get(ideal, '')}")
    reason = "; ".join(w for w in why if w)

    stop, warn = [], []
    decision = ""
    mode = requested or "ask"
    if mode not in MODES:
        stop.append(("S11", f"--sandbox {mode} is not a valid choice.", "Use ask, none, toolbox, lab or sealed."))
        mode = "ask"
    if mode == "ask" and unattended:
        if rt.get("ok") and (proto_ok or (pull_allowed and not present)):
            mode = "toolbox"
        else:
            mode = "none"
        decision = (f"Unattended run with --sandbox ask: used '{mode}'"
                    + ("" if mode == "toolbox" else " (no ready toolbox image); static analysis only, build steps off") + ".")
        if mode == "none":
            decision += (" Install Docker or Podman on the runner and pull the toolbox image (or set sandbox_pull: true) "
                         "for full coverage; gate.py repeats this warning.")
    elif mode in PLANNED:
        stop.append(("S11", f"--sandbox {mode} is planned for v{PLANNED[mode]} and not available in this version.",
                      "Choose toolbox or none for now."))
    elif mode in CONTAINER_MODES and not rt.get("ok"):
        stop.append(("S11", f"--sandbox {mode} but no container runtime is working: {rt.get('error', '')}.",
                     "Install or start Docker Desktop, Docker Engine or Podman, or choose --sandbox none."))
    elif mode == "lab" and not lab_stack:
        stop.append(("S11", f"--sandbox lab, but no lab template matches this target's stack (labs: {', '.join(LAB_STACKS)}).",
                     "Choose toolbox, or none."))
    elif mode in ("toolbox", "lab") and present and not proto_ok:
        stop.append(("S11", f"Toolbox image {ref} does not match this skill version (protocol {labels.get(PROTOCOL_LABEL)!r}, expected {PROTOCOL!r}).",
                     "Run: python scripts/toolbox.py pull   (or build)."))
    elif mode in ("toolbox", "lab") and not present:
        warn.append(("W17", f"Toolbox image {ref} is not on this machine yet ({APPROX_DOWNLOAD[variant]}).",
                     "Run: python scripts/toolbox.py pull   (or: toolbox.py build) before scripts/run_scanners.py."))
    if mode == "ask":
        warn.append(("W16", "How this assessment runs has not been chosen yet.",
                     "Show the person the sandbox options below with the recommendation, then rerun preflight with --sandbox <choice>."))

    builds = bool(allow_builds) if allow_builds is not None else (mode in CONTAINER_MODES)
    if mode == "none" and allow_builds:
        warn.append(("W18", "--allow-builds without a container.",
                     "Build steps (package installs, Gradle/Maven/MSBuild, CodeQL builds) will run the target's own code on this "
                     "machine with your rights. Use --sandbox toolbox for code you did not write."))
    if mode == "none" and owner in ("client", "third-party") and not unattended:
        warn.append(("W19", f"--sandbox none on {owner} code.",
                     "Hidden instructions in code you did not write are stopped only by guardrails, not by isolation. "
                     "Prefer --sandbox toolbox (sealed arrives in v1.7)."))

    return {"requested": requested or "ask", "mode": mode, "ideal": ideal, "recommended": recommended,
            "reason": reason, "options": options, "decision": decision, "unattended": bool(unattended),
            "allow_builds": builds, "variant": variant, "offline": bool(offline),
            "runtime": {k: rt.get(k) for k in ("ok", "name", "version", "arch", "mem_bytes", "rootless", "error") if k in rt},
            "image": {"ref": ref, "present": present, "protocol_ok": proto_ok,
                      "source": (labels or {}).get(SOURCE_LABEL, ""), "version": (labels or {}).get("org.opencontainers.image.version", "")},
            "disk_free_gb": free_gb, "buildable": buildable, "lab_stack": lab_stack,
            "stop": [list(s) for s in stop], "warn": [list(w) for w in warn]}


def choice_text(sb: dict) -> str:
    """The explanation an agent shows the person when --sandbox ask (markdown)."""
    rt = sb["runtime"]
    mem = f", {round(rt['mem_bytes'] / 2**30)} GB for containers" if rt.get("mem_bytes") else ""
    machine = (f"This machine has {rt['name']} {rt['version']} ({rt['arch']}){mem}" if rt.get("ok")
               else f"No container runtime is working here ({rt.get('error', '')})")
    if sb.get("disk_free_gb") is not None:
        machine += f", {sb['disk_free_gb']} GB free disk"
    desc = {
        "none": "**No containers**: tools installed on this machine run directly. Steps that would run the target's own code "
                "(package installs, builds) stay off unless you allow them. Missing tools become coverage gaps.",
        "toolbox": "**Toolbox**: all scanners run in a locked-down container that sees the code read-only and none of your "
                   "files, keys or credentials. Build steps run there, not on your machine. The app is not started.",
        "lab": "**Lab**: toolbox plus a throwaway copy of the app, on a network with no internet, with fake data, test "
               "accounts and canary records, so findings can be proven safely. Building it installs the app's "
               "dependencies in a container (a few minutes).",
        "sealed": "**Sealed**: like the lab, and the AI agent itself runs isolated; your AI key stays outside the container. "
                  "Best for code you did not write.",
    }
    lines = ["**How should this assessment run?**", "", machine + ".", ""]
    order = [sb["recommended"]] + [o["mode"] for o in sb["options"] if o["mode"] != sb["recommended"]]
    by = {o["mode"]: o for o in sb["options"]}
    n = 0
    for m in order:
        o = by[m]
        if not o["available"]:
            continue
        n += 1
        tag = " (recommended)" if m == sb["recommended"] else ""
        extra = f" {o['reason'].capitalize()}." if m != "none" else ""
        lines.append(f"{n}. {desc[m].replace('**:', tag + '**:', 1)}{extra}")
    na = [o for o in sb["options"] if not o["available"]]
    if na:
        lines += ["", "Not available here: " + "; ".join(f"{o['mode']} ({o['reason']})" for o in na) + "."]
    if sb.get("reason"):
        lines += ["", f"Why the recommendation: {sb['reason']}."]
    return "\n".join(lines)


# ---------------------------------------------------------------- container command

def mounts_for(ws: Path, eng: dict) -> list[tuple[Path, str, bool]]:
    """(host path, container path, writable). Targets read-only; only the assessment folder writable."""
    out = []
    for i, t in enumerate(eng.get("targets", {}).get("local", [])):
        out.append((Path(t), "/target" if i == 0 else f"/target-{i}", False))
    out.append((ws / "assessment", "/ws/assessment", True))
    return out


def map_text(text: str, mapping: list[tuple[str, str]]) -> str:
    """Rewrite host paths to container paths inside an argument or a shell string."""
    for host, cont in sorted(mapping, key=lambda x: -len(x[0])):
        text = re.sub(r"(?<![^\s\"'=:])" + re.escape(host) + r"(?=[/\"'\s:]|$)", cont, text)
    return text


def path_mapping(ws: Path, eng: dict) -> list[tuple[str, str]]:
    m = [(str(h), c) for h, c, _ in mounts_for(ws, eng)]
    m.append((str(ws), "/ws"))
    return m


def hosts_entries(eng: dict, hosts_file: str = "/etc/hosts") -> list[str]:
    """Custom hostnames from the host's hosts file that the engagement scope names (not loopback)."""
    wanted = {h.lower() for h in eng.get("allowed_hosts", []) if h and not h.startswith("*") and "/" not in h}
    out = []
    try:
        lines = Path(hosts_file).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return out
    for line in lines:
        parts = line.split("#", 1)[0].split()
        if len(parts) < 2 or parts[0].startswith("127.") or parts[0] in ("::1", "0.0.0.0"):
            continue
        for name in parts[1:]:
            if name.lower() in wanted:
                out.append(f"{name}:{parts[0]}")
    return out


def run_args(rt: dict, ws: Path, eng: dict, command: list[str] | str, cwd: Path | None = None, *, offline: bool = False,
             keep: bool = False, interactive: bool = False, builds: bool = False, scratch: bool = False,
             ref: str | None = None, lab_network: str = "", extra_env: list[str] | None = None) -> list[str]:
    """Hardened `<runtime> run` argv for one command in the toolbox."""
    mapping = path_mapping(ws, eng)
    args = [rt["path"], "run"]
    if not keep:
        args.append("--rm")
    if interactive:
        args += ["-it"]
    args += ["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g,mode=1777",
             "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "4096",
             "--label", "io.vapt-squad.run=1"]
    if rt.get("name", "").startswith("podman"):
        args += ["--userns=keep-id"]
    elif hasattr(os, "getuid"):
        args += ["--user", f"{os.getuid()}:{os.getgid()}"]
    if lab_network:  # internal lab network: reaches the lab app, nothing else
        args += ["--network", lab_network]
    elif offline:
        args += ["--network", "none"]
    for h in hosts_entries(eng):
        args += ["--add-host", h]
    for host, cont, writable in mounts_for(ws, eng):
        if host.exists():
            args += ["-v", f"{host}:{cont}:{'rw' if writable else 'ro'}"]
    args += ["-v", f"{CACHE_VOLUME}:/cache"]
    env = {"HOME": "/tmp/home", "XDG_CACHE_HOME": "/cache", "TRIVY_CACHE_DIR": "/cache/trivy",
           "GOMODCACHE": "/cache/go/mod", "GOCACHE": "/cache/go/build", "GOTOOLCHAIN": "local",
           "PIP_CACHE_DIR": "/cache/pip", "npm_config_cache": "/cache/npm",
           "npm_config_registry": "https://registry.npmjs.org/", "SEMGREP_SEND_METRICS": "off",
           "CGO_ENABLED": "1" if builds else "0", "VAPT_IN_TOOLBOX": "1"}
    for k, v in env.items():
        args += ["-e", f"{k}={v}"]
    for k in PASS_ENV:
        if os.environ.get(k):
            args += ["-e", k]  # value taken from the environment, never written on the command line
    for k in extra_env or []:
        args += ["-e", k]  # lab credentials: values come from the caller's environment
    hosts = [h for h in eng.get("allowed_hosts", []) if h and "/" not in h]
    if hosts:  # the browser helper only follows these (plus the lab and localhost)
        args += ["-e", "VAPT_ALLOWED_HOSTS=" + ",".join(hosts)]
    wd = map_text(str(cwd), mapping) if cwd else "/ws"
    args += ["-w", wd, ref or image_ref(eng.get("sandbox", {}).get("variant", "slim"))]
    if isinstance(command, str):
        args += ["sh", "-c", map_text(command, mapping)]
    else:
        args += [map_text(c, mapping) for c in command]
    return args


def build_copy_prefix(src: str = "/target", dst: str = "/ws/assessment/.build/src") -> str:
    """Shell prefix that copies the read-only source to a writable scratch folder for build steps."""
    return f"rm -rf {dst} && mkdir -p {dst} && cp -a {src}/. {dst}/ && "


def host_tool_env(builds: bool) -> dict:
    """Extra environment for tools run directly on the host, so reading a project never runs its code."""
    env = dict(os.environ)
    env.update({"GOTOOLCHAIN": "local", "npm_config_registry": "https://registry.npmjs.org/"})
    if not builds:
        env["CGO_ENABLED"] = "0"
    return env
