"""Sealed mode: run the AI agent itself inside the toolbox, with its AI key held by a separate proxy.

Used by `python scripts/toolbox.py seal`. Layout on the container engine:

  vapt-seal-<id>          internal network (no route out): the agent, the proxy, and nothing else
  vapt-seal-<id>-egress   ordinary network used only by the proxy to reach the AI service
  vapt-seal-<id>-proxy    the key proxy (assets/toolbox/sealed/key_proxy.py): holds the credential, forwards
                          only that service's API paths, logs one line per request to assessment/sealed/
  vapt-seal-<id>-agent    the agent CLI with a placeholder credential; also joins vapt-lab-<id> when a lab is up
  vapt-seal-<id>-home     the agent's home folder (settings, sessions); removed afterwards unless --keep-home

The engagement folder is mounted read-write, the targets and this skill read-only, all at their host paths, so
engagement.json, hooks and evidence paths are the same inside and out. Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guardlib  # noqa: E402
import sandboxlib  # noqa: E402

PLACEHOLDER = "vapt-sealed-placeholder-the-proxy-holds-the-real-key"
PROXY_ALIAS = "ai-proxy"
PROXY_PORT = 8080


def seal_id(ws: Path) -> str:
    return hashlib.sha1(str(ws).encode()).hexdigest()[:8]  # same id as the lab, so names line up


def names(ws: Path) -> dict:
    i = seal_id(ws)
    return {"id": i, "net": f"vapt-seal-{i}", "egress": f"vapt-seal-{i}-egress", "proxy": f"vapt-seal-{i}-proxy",
            "agent": f"vapt-seal-{i}-agent", "home": f"vapt-seal-{i}-home"}


def _sh(rt: dict, *args, check: bool = False) -> subprocess.CompletedProcess:
    p = subprocess.run([rt["path"], *args], capture_output=True, text=True, errors="replace")
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {(p.stderr or p.stdout).strip()[-600:]}")
    return p


def hardening(eng: dict) -> list[str]:
    return sandboxlib.runtime_args(eng) + [
        "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=2g,mode=1777", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "4096", "--label", "io.vapt-squad.run=1"]


def user_args(rt: dict) -> list[str]:
    if rt.get("name", "").startswith("podman"):
        return ["--userns=keep-id"]
    return ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []


def proxy_args(rt: dict, ws: Path, eng: dict, n: dict, provider: str, cred: str, ref: str,
               upstream: str = "") -> list[str]:
    """`run` argv for the key proxy. The credential is passed by name: its value never reaches a command line."""
    logdir = ws / "assessment" / "sealed"
    args = ["run", "-d", "--name", n["proxy"], "--network", n["egress"], *hardening(eng), *user_args(rt),
            "-v", f"{logdir}:/log:rw", "-e", f"VAPT_PROXY_PROVIDER={provider}", "-e", cred,
            "-e", f"VAPT_PROXY_PORT={PROXY_PORT}", "--label", f"io.vapt-squad.seal={n['id']}"]
    if upstream:  # tests only: a mock AI service
        args += ["-e", f"VAPT_PROXY_UPSTREAM={upstream}", "-e", "VAPT_PROXY_ALLOW_INSECURE=1"]
    return args + ["--entrypoint", "python3", ref, "/opt/vapt/key_proxy.py"]


def agent_args(rt: dict, ws: Path, eng: dict, n: dict, agent: str, cred: str, ref: str, command: list[str],
               tty: bool, lab_names: list[str]) -> list[str]:
    """`create` argv for the agent container (started after the lab network is attached)."""
    provider, _, base_var = sandboxlib.SEAL_AGENTS["claude" if agent == "shell" else agent]
    args = ["create", "--name", n["agent"], "--network", n["net"], *hardening(eng), *user_args(rt),
            "--label", f"io.vapt-squad.seal={n['id']}"]
    if tty:
        args += ["-i", "-t"]
    mounts = [(ws, True), (sandboxlib.ROOT, False)]
    for t in (eng.get("targets") or {}).get("local", []):
        mounts.append((Path(t), False))
    seen = set()
    for host, rw in mounts:
        host = Path(host).resolve()
        if str(host) in seen or not host.exists():
            continue
        seen.add(str(host))
        args += ["-v", f"{host}:{host}:{'rw' if rw else 'ro'}"]
    args += ["-v", f"{n['home']}:/home/agent", "-v", f"{sandboxlib.CACHE_VOLUME}:/cache"]
    env = {"HOME": "/home/agent", "XDG_CACHE_HOME": "/cache", "TRIVY_CACHE_DIR": "/cache/trivy",
           "GOMODCACHE": "/cache/go/mod", "GOCACHE": "/cache/go/build", "GOTOOLCHAIN": "local",
           "PIP_CACHE_DIR": "/cache/pip", "npm_config_cache": "/cache/npm", "SEMGREP_SEND_METRICS": "off",
           "VAPT_IN_TOOLBOX": "1", "VAPT_SEALED": "1", "VAPT_AGENT": agent, "VAPT_SKILL_DIR": str(sandboxlib.ROOT),
           "VAPT_WORKSPACE": str(ws), "CODEX_HOME": "/home/agent/.codex", base_var: f"http://{PROXY_ALIAS}:{PROXY_PORT}",
           # the agent's own credential is a placeholder of the same kind as the real one, so the CLI sends the
           # right headers; the proxy replaces it
           cred: PLACEHOLDER, "VAPT_SEAL_CRED": cred}
    hosts = [h for h in eng.get("allowed_hosts", []) if h and "/" not in h]
    if hosts:
        env["VAPT_ALLOWED_HOSTS"] = ",".join(hosts)
    for k, v in env.items():
        args += ["-e", f"{k}={v}"]
    for k in lab_names:
        args += ["-e", k]  # lab account values come from this process's environment, never the command line
    args += ["-w", str(ws), ref, "vapt-seal-agent", *command]
    return args


def wait_proxy(rt: dict, n: dict, seconds: int = 20) -> bool:
    for _ in range(seconds * 2):
        st = _sh(rt, "inspect", "-f", "{{.State.Running}}", n["proxy"]).stdout.strip()
        if st != "true":
            return False
        if '"event": "start"' in _sh(rt, "logs", n["proxy"]).stderr:
            return True
        time.sleep(0.5)
    return False


def summarise_log(ws: Path, since_bytes: int) -> dict:
    p = ws / "assessment" / "sealed" / "proxy.jsonl"
    out = {"requests": 0, "blocked": 0, "bytes_in": 0, "bytes_out": 0, "errors": 0, "blocked_paths": []}
    if not p.exists():
        return out
    with p.open("rb") as fh:
        fh.seek(since_bytes)
        for line in fh.read().decode("utf-8", "replace").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if "event" in r:
                continue
            out["requests"] += 1
            out["bytes_in"] += r.get("bytes_in", 0)
            out["bytes_out"] += r.get("bytes_out", 0)
            if r.get("blocked"):
                out["blocked"] += 1
                if len(out["blocked_paths"]) < 20:
                    out["blocked_paths"].append(f"{r.get('method')} {r.get('path')}: {r['blocked']}")
            elif int(r.get("status", 0)) >= 400:
                out["errors"] += 1
    return out


def cleanup(rt: dict, n: dict, keep_home: bool) -> None:
    for c in (n["agent"], n["proxy"]):
        _sh(rt, "rm", "-f", c)
    for net in (n["net"], n["egress"]):
        _sh(rt, "network", "rm", net)
    if not keep_home:
        _sh(rt, "volume", "rm", n["home"])


def cmd_seal(a, rest: list[str]) -> int:
    from toolbox import ready, ws_from  # late import: toolbox imports this module lazily
    ws = ws_from(a.workspace)
    eng = json.loads((ws / "assessment" / "engagement.json").read_text(encoding="utf-8"))
    sb = eng.get("sandbox") or {}
    agent = a.agent or sb.get("agent") or "claude"
    if sandboxlib.in_toolbox():
        print("Already inside a vapt-squad container.", file=sys.stderr)
        return 4
    if sb.get("mode") != "sealed":
        print(f"This engagement's sandbox mode is '{sb.get('mode', 'none')}'. Choose sealed first: rerun preflight with "
              "--sandbox sealed.", file=sys.stderr)
        return 4
    if os.name == "nt":
        print("Sealed mode is not supported on Windows hosts yet: use WSL 2, Linux or macOS.", file=sys.stderr)
        return 4
    if agent not in sandboxlib.SEAL_AGENTS and agent != "shell":
        print(f"Agent '{agent}' cannot be sealed (supported: {', '.join(sandboxlib.SEAL_AGENTS)}, or shell to inspect "
              "the sealed environment).", file=sys.stderr)
        return 4
    ai = "claude" if agent == "shell" else agent  # shell: a bash prompt in the same environment, with Claude's proxy
    provider, cred_names, _ = sandboxlib.SEAL_AGENTS[ai]
    creds = sandboxlib.seal_credentials(ai)
    if not creds:
        print(f"Set {' or '.join(cred_names)} in this shell first. The value goes to the proxy container only; the agent "
              "container gets a placeholder." + (" For a Claude subscription, create a token with: claude setup-token"
                                                  if agent == "claude" else ""), file=sys.stderr)
        return 4
    cred = creds[0]
    rt = sandboxlib.find_runtime()
    ref = sandboxlib.image_ref("sealed")
    ok, why = ready(rt, ref)
    if not ok:
        print(f"Sealed image not ready: {why} (python scripts/toolbox.py build --target sealed)", file=sys.stderr)
        return 4
    problem = sandboxlib.oci_runtime_check(rt, sb.get("oci_runtime", ""))
    if problem:
        print(f"sandbox_runtime: {problem}", file=sys.stderr)
        return 4
    n = names(ws)
    logdir = ws / "assessment" / "sealed"
    logdir.mkdir(parents=True, exist_ok=True)
    log = logdir / "proxy.jsonl"
    start_at = log.stat().st_size if log.exists() else 0

    lab = eng.get("lab") or {}
    lab_net = lab.get("network", "") if lab.get("status") == "up" else ""
    lab_env: dict = {}
    if lab_net:
        import lab as labmod
        lab_env = labmod.lab_env(ws)

    command = list(rest)
    if a.prompt:
        text = Path(a.prompt).expanduser().read_text(encoding="utf-8")
        command = {"claude": ["-p", text], "codex": ["exec", text], "shell": ["-c", text]}[agent] + command
    tty = sys.stdin.isatty() and sys.stdout.isatty() and not a.prompt

    cleanup(rt, n, keep_home=True)  # leftovers from an interrupted run
    started = time.time()
    code = 1
    try:
        _sh(rt, "network", "create", "--internal", "--label", f"io.vapt-squad.seal={n['id']}", n["net"], check=True)
        _sh(rt, "network", "create", "--label", f"io.vapt-squad.seal={n['id']}", n["egress"], check=True)
        p = subprocess.run([rt["path"], *proxy_args(rt, ws, eng, n, provider, cred, ref,
                                                     upstream=os.environ.get("VAPT_SEAL_TEST_UPSTREAM", ""))],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError("the key proxy did not start: " + (p.stderr or p.stdout).strip()[-400:])
        _sh(rt, "network", "connect", "--alias", PROXY_ALIAS, n["net"], n["proxy"], check=True)
        if os.environ.get("VAPT_SEAL_TEST_UPSTREAM_NET"):  # tests only: where the mock AI service lives
            _sh(rt, "network", "connect", os.environ["VAPT_SEAL_TEST_UPSTREAM_NET"], n["proxy"], check=True)
        if not wait_proxy(rt, n):
            raise RuntimeError("the key proxy exited: " + _sh(rt, "logs", n["proxy"]).stderr.strip()[-400:])
        env = dict(os.environ, **lab_env)
        p = subprocess.run([rt["path"], *agent_args(rt, ws, eng, n, agent, cred, ref, command, tty, sorted(lab_env))],
                           capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError("the agent container could not be created: " + (p.stderr or p.stdout).strip()[-400:])
        if lab_net:
            _sh(rt, "network", "connect", lab_net, n["agent"], check=True)
        guardlib.append_chain(ws, "Seal", {"action": "start", "agent": agent, "provider": provider, "credential": cred,
                                           "lab": bool(lab_net), "runtime": sb.get("oci_runtime") or "default"},
                              f"sealed session started; image {ref}", agent="A00", decision="allowed")
        print(f"[vapt-squad] sealed session: agent {agent} in {n['agent']}; AI key held by {n['proxy']} "
              f"(reaches {provider} only){'; lab attached' if lab_net else ''}.", file=sys.stderr)
        code = subprocess.run([rt["path"], "start", "-a", *(["-i"] if tty else []), n["agent"]]).returncode
    except (RuntimeError, OSError) as e:
        print(f"[vapt-squad] sealed session failed: {e}", file=sys.stderr)
        code = 4
    finally:
        cleanup(rt, n, keep_home=a.keep_home)
    summary = summarise_log(ws, start_at)
    summary.update({"agent": agent, "provider": provider, "exit": code, "seconds": int(time.time() - started),
                    "lab": bool(lab_net)})
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    (logdir / f"session-{stamp}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    guardlib.append_chain(ws, "Seal", {"action": "end", "exit": code}, json.dumps(summary), agent="A00", decision="allowed")
    print(f"[vapt-squad] sealed session ended (exit {code}): {summary['requests']} AI requests, "
          f"{summary['blocked']} blocked by the proxy. Log: assessment/sealed/.", file=sys.stderr)
    return code
