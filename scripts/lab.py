#!/usr/bin/env python3
"""Test labs: a throwaway running copy of the app, with synthetic data, for safe proof (P2/P3).

  python scripts/lab.py plan   --workspace DIR          what would be built; changes nothing
  python scripts/lab.py up     --workspace DIR [--seed FILE] [--env-file FILE] [--start CMD] [--prepare CMD]
                                               [--port N] [--rebuild]
  python scripts/lab.py status --workspace DIR
  python scripts/lab.py reset  --workspace DIR          back to the freshly seeded state
  python scripts/lab.py canary --workspace DIR --add CANARY-NOTE-0001 --where "notes #4" --owner user
  python scripts/lab.py logs   --workspace DIR [--tail N] [--service postgres]
  python scripts/lab.py down   --workspace DIR [--keep-image]

Needs --sandbox lab (or sealed) in preflight, a container runtime and the toolbox image. Stacks: Django, Laravel,
Spring Boot, FastAPI, Flask, Node.js, Go, Rust, ASP.NET Core and WordPress (a plugin, a theme or a site's
wp-content). The lab is built from a filtered copy of the target (never .git, .env
files, keys, local databases, virtualenvs, vendor, node_modules or target/) and runs on an internal container
network with no internet and no published ports, as an unprivileged user with no Linux capabilities.
Databases the app depends on (PostgreSQL, MySQL/MariaDB, Redis, MongoDB) run beside it as lab containers with
random passwords, and the app receives the usual connection variables (DATABASE_URL, REDIS_URL, MONGODB_URI,
SPRING_DATASOURCE_URL…). Agents reach the lab only from the toolbox:

  python scripts/toolbox.py run --workspace DIR --lab -- 'curl -s "$VAPT_LAB_URL/"'

(single quotes, so the variables are expanded inside the toolbox, not by your shell)

Accounts: one per role, each with a canary marker (CANARY-<ROLE>-0001). Django, Laravel and WordPress labs
create them inside the app, with a ready session cookie or API token (WordPress: an application password, sent
as "Authorization: $VAPT_LAB_<KEY>_AUTH"). Other stacks are seeded through the app's own HTTP
API by a project hook, vapt-lab-seed-http.py, run in the toolbox with VAPT_LAB_URL and VAPT_LAB_ACCOUNTS set;
without a hook the lab generates credentials for the agent to register through the app, and the agent records
the canaries it creates with `lab.py canary --add`. Credentials are stored only in assessment/lab/accounts.json
(mode 0600) and reach toolbox commands as VAPT_LAB_URL, VAPT_LAB_<KEY>_USER, _PASSWORD, _SESSION, _TOKEN.

Building installs the app's dependencies with network access, inside the build container; the running lab
has none. Exit codes: 0 ok, 1 failed, 2 not available here.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guardlib  # noqa: E402
import sandboxlib  # noqa: E402

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "vendor", "venv", ".venv", "__pycache__", ".mypy_cache",
             ".pytest_cache", ".tox", ".idea", ".vscode", "assessment", ".vapt-lab", "dist", "build", "target",
             ".gradle", ".next", ".nuxt", "coverage", "bin", "obj"}
SKIP_FILES = re.compile(r"^(\.env(\..*)?|.*\.(pem|key|p12|pfx|jks|keystore|sqlite3?|db|dump|bak)|id_(rsa|ecdsa|ed25519).*|"
                        r".*\.sql\.gz|credentials(\..*)?|secrets?\.(json|ya?ml))$", re.I)
KEEP_ENV = {".env.example", ".env.dist", ".env.sample", ".env.template"}
DEFAULT_PORT = 8000
# The lab app's name on the lab network. Not "app": .app is an HSTS-preloaded top-level domain, so browsers
# would force HTTPS on http://app:… ("app" stays as a second alias for scripts that use it).
HOST = "lab-app"
IN_APP_SEED = ("django", "laravel", "wordpress")  # stacks whose lab creates accounts inside the app
SNAPSHOT_RESET = ("django", "laravel")  # stacks whose data lives in the app volume (reset = restore a snapshot)
HTTP_HOOK = "vapt-lab-seed-http.py"
TEMPLATE = {"fastapi": "python", "flask": "python"}  # stacks sharing a lab template
STACKS = ("django", "laravel", "spring", "fastapi", "flask", "node", "go", "rust", "dotnet", "wordpress")
DOTNET_VERSIONS = ("9.0", "10.0")  # lab SDK/runtime images; older target frameworks build and run on 9.0
SIDE_CAPS = ["CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "FOWNER"]  # database images drop to their own user

SERVICES = {
    "postgres": {
        "image": "postgres:17-alpine@sha256:69bacad2d537e24ac7f3e54cf875c3f0c2e8a985a40db3f63d27ab777748cd67",
        "alias": "db", "env": lambda pw: {"POSTGRES_USER": "lab", "POSTGRES_PASSWORD": pw, "POSTGRES_DB": "app"},
        "ready": ["pg_isready", "-U", "lab", "-d", "app", "-h", "127.0.0.1"],
        "app_env": lambda pw: {"DATABASE_URL": f"postgres://lab:{pw}@db:5432/app", "PGHOST": "db", "PGPORT": "5432",
                               "PGUSER": "lab", "PGPASSWORD": pw, "PGDATABASE": "app", "POSTGRES_HOST": "db",
                               "POSTGRES_USER": "lab", "POSTGRES_PASSWORD": pw, "POSTGRES_DB": "app",
                               "SPRING_DATASOURCE_URL": "jdbc:postgresql://db:5432/app",
                               "ConnectionStrings__DefaultConnection": f"Host=db;Port=5432;Database=app;Username=lab;Password={pw}",
                               "SPRING_DATASOURCE_USERNAME": "lab", "SPRING_DATASOURCE_PASSWORD": pw}},
    "mysql": {
        "image": "mariadb:11@sha256:f9c8e1499321d4fef75cd16828bfa6e64a108710ab50c27a27e27812f22afc24",
        "alias": "mysql", "env": lambda pw: {"MARIADB_USER": "lab", "MARIADB_PASSWORD": pw, "MARIADB_DATABASE": "app",
                                             "MARIADB_ROOT_PASSWORD": pw + "-root"},
        "ready": ["healthcheck.sh", "--connect", "--innodb_initialized"],
        "app_env": lambda pw: {"DATABASE_URL": f"mysql://lab:{pw}@mysql:3306/app", "MYSQL_HOST": "mysql",
                               "MYSQL_PORT": "3306", "MYSQL_USER": "lab", "MYSQL_PASSWORD": pw, "MYSQL_DATABASE": "app",
                               "DB_HOST": "mysql", "DB_USER": "lab", "DB_PASSWORD": pw, "DB_NAME": "app",
                               "WORDPRESS_DB_HOST": "mysql", "WORDPRESS_DB_USER": "lab", "WORDPRESS_DB_PASSWORD": pw,
                               "WORDPRESS_DB_NAME": "app",
                               "ConnectionStrings__DefaultConnection": f"Server=mysql;Port=3306;Database=app;User=lab;Password={pw}",
                               "SPRING_DATASOURCE_URL": "jdbc:mysql://mysql:3306/app",
                               "SPRING_DATASOURCE_USERNAME": "lab", "SPRING_DATASOURCE_PASSWORD": pw}},
    "redis": {
        "image": "redis:7-alpine@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe",
        "alias": "redis", "env": lambda pw: {}, "ready": ["redis-cli", "ping"],
        "app_env": lambda pw: {"REDIS_URL": "redis://redis:6379/0", "REDIS_HOST": "redis", "REDIS_PORT": "6379",
                               "SPRING_DATA_REDIS_HOST": "redis", "ConnectionStrings__Redis": "redis:6379"}},
    "mongo": {
        "image": "mongo:8@sha256:cfdf8c0faa29e1c50bc05925ce0851a5f358c43fe0ae352f605e6c17b1969b7b",
        "alias": "mongo", "env": lambda pw: {}, "ready": ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1}).ok"],
        "app_env": lambda pw: {"MONGODB_URI": "mongodb://mongo:27017/app", "MONGO_URL": "mongodb://mongo:27017/app",
                               "MONGO_URI": "mongodb://mongo:27017/app",
                               "SPRING_DATA_MONGODB_URI": "mongodb://mongo:27017/app",
                               "ConnectionStrings__MongoDb": "mongodb://mongo:27017/app"}},
}
# dependency names that mean the app needs a service (searched in the dependency manifests)
SERVICE_DEPS = {
    "postgres": r"[\"'\s/](pg|postgres|pg-promise|psycopg2?(-binary)?|psycopg|asyncpg|lib/pq|pgx(/v\d)?|tokio-postgres|"
                r"postgresql|r2dbc-postgresql)[\"'\s=<>~^@,\]]|sqlx[^\n]*postgres|prisma[^\n]*postgres",
    "mysql": r"[\"'\s/](mysql2?|pymysql|mysqlclient|aiomysql|go-sql-driver/mysql|mysql-connector-j|mariadb-java-client|"
             r"mysql_async)[\"'\s=<>~^@,\]]|sqlx[^\n]*mysql",
    "redis": r"[\"'\s/](redis|ioredis|go-redis(/v\d)?|aioredis|spring-boot-starter-data-redis|jedis|lettuce-core)"
             r"[\"'\s=<>~^@,\]]",
    "mongo": r"[\"'\s/](mongodb|mongoose|pymongo|motor|mongo-driver|spring-boot-starter-data-mongodb)[\"'\s=<>~^@,\]]",
}
# .NET package references (in *.csproj) that mean a service
DOTNET_DEPS = {"postgres": r"Include=\"Npgsql", "mysql": r"Include=\"(Pomelo\.EntityFrameworkCore\.MySql|MySqlConnector|MySql\.Data)",
               "redis": r"Include=\"(StackExchange\.Redis|Microsoft\.Extensions\.Caching\.StackExchangeRedis)",
               "mongo": r"Include=\"MongoDB\.Driver"}
MANIFESTS = ("package.json", "requirements.txt", "requirements/base.txt", "pyproject.toml", "go.mod", "Cargo.toml",
             "pom.xml", "build.gradle", "build.gradle.kts", "composer.json")


def ws_from(arg):
    ws = Path(arg).expanduser().resolve() if arg else guardlib.find_workspace()
    if not ws or not (ws / "assessment" / "engagement.json").exists():
        raise SystemExit("No engagement found: pass --workspace or run from inside the engagement folder.")
    return ws


def load(ws: Path) -> dict:
    return json.loads((ws / "assessment" / "engagement.json").read_text(encoding="utf-8"))


def save(ws: Path, eng: dict) -> None:
    p = ws / "assessment" / "engagement.json"
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(eng, indent=2), encoding="utf-8")
    tmp.replace(p)


def lab_id(ws: Path) -> str:
    return hashlib.sha1(str(ws).encode()).hexdigest()[:8]


def names(ws: Path) -> dict:
    i = lab_id(ws)
    return {"id": i, "network": f"vapt-lab-{i}", "container": f"vapt-lab-{i}-app", "volume": f"vapt-lab-{i}-data",
            "image": f"vapt-lab-{i}:latest"}


def svc_name(n: dict, svc: str) -> str:
    return f"vapt-lab-{n['id']}-{svc}"


# ------------------------------------------------------------------ detection

def _walk(root: Path, depth: int = 2):
    yield root
    if depth:
        for d in sorted(root.iterdir()):
            if d.is_dir() and d.name not in SKIP_DIRS and not d.name.startswith("."):
                yield from _walk(d, depth - 1)


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _files(root: Path, suffix: str, limit: int = 400):
    n = 0
    for p in root.rglob(f"*{suffix}"):
        if any(part in SKIP_DIRS or part.startswith(".") for part in p.relative_to(root).parts[:-1]):
            continue
        yield p
        n += 1
        if n >= limit:
            return


def detect_port(app: Path, stack: str) -> tuple[int, list[str]]:
    """The port the app listens on. Apps that read PORT get 8000; a hard-coded port is used as found."""
    notes = []
    suffix = {"go": ".go", "rust": ".rs", "node": ".js"}.get(stack)
    if not suffix:
        return DEFAULT_PORT, notes
    texts = [_read(p) for p in _files(app, suffix)]
    if stack == "node":
        texts += [_read(p) for p in _files(app, ".ts")]
    blob = "\n".join(texts)
    if re.search(r"process\.env\.PORT|os\.Getenv\(\"PORT\"\)|env::var\(\"PORT\"\)|LookupEnv\(\"PORT\"\)", blob):
        return DEFAULT_PORT, notes
    pats = [r"ListenAndServe(?:TLS)?\(\s*\"[\w.]*:(\d{2,5})\"", r"Listen\(\"tcp\",\s*\"[\w.]*:(\d{2,5})\"",
            r"\.Run\(\s*\"[\w.]*:(\d{2,5})\"", r"bind\(\s*\"[\w.]*:(\d{2,5})\"",
            r"\(\[\s*0\s*,\s*0\s*,\s*0\s*,\s*0\s*\]\s*,\s*(\d{2,5})\)",
            r"\.listen\(\s*(\d{2,5})", r"\"0\.0\.0\.0:(\d{2,5})\"", r"\":(\d{2,5})\""]
    for pat in pats:
        m = re.search(pat, blob)
        if m:
            port = int(m.group(1))
            notes.append(f"the app does not read PORT; using the port it hard-codes ({port})")
            if re.search(r"(127\.0\.0\.1|localhost):" + str(port), blob):
                notes.append("it may listen on localhost only, which other containers cannot reach: use --start or a code change")
            return port, notes
    return DEFAULT_PORT, notes


def detect_services(app: Path, extra_roots: list[Path]) -> list[str]:
    text = "\n".join(_read(r / m) for r in [app, *extra_roots] for m in MANIFESTS)
    text += "\n" + "\n".join(_read(p) for p in app.glob("requirements*.txt"))
    proj = "\n".join(_read(p) for p in list(app.glob("*.csproj")) + list(app.glob("*/*.csproj")))
    return [s for s, rx in SERVICE_DEPS.items() if re.search(rx, text, re.I)
            or (proj and re.search(DOTNET_DEPS[s], proj, re.I))]


def _dotnet_web(d: Path) -> dict | None:
    """An ASP.NET Core project in folder d: the project file, assembly name and lab SDK version."""
    for p in sorted(d.glob("*.csproj")):
        t = _read(p)
        if "Microsoft.NET.Sdk.Web" not in t:
            continue
        asm = re.search(r"<AssemblyName>\s*([^<\s]+)\s*</AssemblyName>", t)
        tfm = re.search(r"<TargetFrameworks?>\s*net(\d+)\.\d", t)
        major = int(tfm.group(1)) if tfm else 9
        return {"project": p.name, "assembly": asm.group(1) if asm else p.stem,
                "dotnet": "10.0" if major >= 10 else "9.0", "tfm_major": major}
    return None


def _wordpress(d: Path) -> dict | None:
    """A WordPress plugin, theme or site (wp-content) in folder d."""
    if (d / "wp-content").is_dir() and ((d / "wp-config-sample.php").exists() or (d / "wp-includes").is_dir()
                                       or (d / "wp-config.php").exists()):
        return {"wp_kind": "site", "wp_slug": d.name}
    st = d / "style.css"
    if st.is_file() and re.search(r"(?m)^\s*Theme Name:", _read(st)[:4000]):
        return {"wp_kind": "theme", "wp_slug": re.sub(r"[^a-z0-9_-]+", "-", d.name.lower()) or "theme"}
    for p in sorted(d.glob("*.php")):
        if re.search(r"(?m)^\s*\*?\s*Plugin Name:", _read(p)[:4000]):
            return {"wp_kind": "plugin", "wp_slug": re.sub(r"[^a-z0-9_-]+", "-", d.name.lower()) or "plugin"}
    return None


def _python_app(app: Path) -> tuple[str, str]:
    """The ASGI/WSGI application object: ("pkg.main:app", "fastapi") or ("app:app", "flask")."""
    for p in _files(app, ".py"):
        t = _read(p)
        for kind, rx in (("fastapi", r"^(\w+)\s*(?::\s*\w+\s*)?=\s*FastAPI\("), ("flask", r"^(\w+)\s*=\s*Flask\(")):
            m = re.search(rx, t, re.M)
            if m:
                mod = ".".join(p.relative_to(app).with_suffix("").parts)
                return f"{mod}:{m.group(1)}", kind
    return "", ""


def _go_main(app: Path) -> str:
    best = ""
    for p in _files(app, ".go"):
        t = _read(p)
        if re.search(r"^package main\b", t, re.M) and re.search(r"^func main\(\)", t, re.M):
            d = str(p.parent.relative_to(app)) or "."
            if d == ".":
                return "."
            best = best or d
    return best


def _rust_bin(app: Path) -> str:
    t = _read(app / "Cargo.toml")
    m = re.search(r"\[\[bin\]\][^\[]*?name\s*=\s*\"([^\"]+)\"", t, re.S)
    if m:
        return m.group(1)
    m = re.search(r"\[package\][^\[]*?name\s*=\s*\"([^\"]+)\"", t, re.S)
    return m.group(1) if m and (app / "src" / "main.rs").exists() else ""


def detect(target: Path) -> dict | None:
    """Find a supported app in the target (top two levels). Returns stack details, or None."""
    found = None
    for d in _walk(target):
        rel = str(d.relative_to(target)) or "."
        mp = d / "manage.py"
        if mp.is_file():
            m = re.search(r"DJANGO_SETTINGS_MODULE['\"]\s*,\s*['\"]([\w.]+)", _read(mp))
            if m:
                found = {"stack": "django", "app_dir": rel, "settings": m.group(1)}
                break
        cj = d / "composer.json"
        if (d / "artisan").is_file() and cj.is_file() and "laravel/framework" in _read(cj):
            found = {"stack": "laravel", "app_dir": rel}
            break
        pom = d / "pom.xml"
        gradle = next((d / g for g in ("build.gradle", "build.gradle.kts") if (d / g).is_file()), None)
        if (pom.is_file() and "spring-boot" in _read(pom)) or (gradle and "org.springframework.boot" in _read(gradle)):
            found = {"stack": "spring", "app_dir": rel, "build": "maven" if pom.is_file() else "gradle"}
            break
        req = (_read(d / "requirements.txt") + _read(d / "pyproject.toml")).lower()
        if "fastapi" in req or "flask" in req:
            mod, kind = _python_app(d)
            if mod:
                found = {"stack": kind, "app_dir": rel, "app_module": mod}
                break
        pj = d / "package.json"
        if pj.is_file():
            try:
                pkg = json.loads(_read(pj))
            except ValueError:
                pkg = {}
            deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
            servers = {"express", "fastify", "koa", "@nestjs/core", "@hapi/hapi", "hapi", "restify", "next", "nuxt",
                       "@adonisjs/core", "sails", "loopback", "@loopback/core", "polka", "hono"}
            if servers & set(deps) or (pkg.get("scripts") or {}).get("start"):
                found = {"stack": "node", "app_dir": rel}
                break
        if (d / "go.mod").is_file():
            main = _go_main(d)
            if main:
                found = {"stack": "go", "app_dir": rel, "main": main}
                break
        if (d / "Cargo.toml").is_file():
            b = _rust_bin(d)
            if b:
                found = {"stack": "rust", "app_dir": rel, "bin": b}
                break
        dn = _dotnet_web(d)
        if dn:
            found = {"stack": "dotnet", "app_dir": rel, **dn}
            break
        wp = _wordpress(d)
        if wp:
            found = {"stack": "wordpress", "app_dir": rel, **wp}
            break
    if not found:
        return None
    app = target / found["app_dir"]
    port, notes = detect_port(app, found["stack"])
    found.setdefault("settings", "")
    found["port"] = port
    found["notes"] = notes
    found["services"] = ["mysql"] if found["stack"] == "wordpress" else \
        ([] if found["stack"] in IN_APP_SEED else detect_services(app, [target]))
    if found["stack"] == "dotnet" and found.get("tfm_major", 9) < 9:
        found["notes"].append(f"targets net{found['tfm_major']}; the lab builds it with the .NET 9 SDK and runs it on "
                              "the .NET 9 runtime (roll-forward), which can differ slightly from production")
    if found["stack"] == "wordpress" and found["wp_kind"] == "site":
        found["notes"].append("a whole site: its wp-content plugins and themes are installed into a fresh WordPress "
                              "with an empty database; content and settings are not copied")
    return found


def lab_target(eng: dict) -> tuple[Path, dict] | tuple[None, None]:
    for t in eng.get("targets", {}).get("local", []):
        info = detect(Path(t))
        if info:
            return Path(t), info
    return None, None


def accounts_for(eng: dict) -> list[dict]:
    """One lab account per role in the engagement's auth block, or admin + two users by default.
    The second account of a role goes into a different organisation, for cross-tenant tests."""
    roles = [a.get("role") for a in (eng.get("auth") or {}).get("accounts", []) if a.get("role")]
    if not roles:
        roles = ["admin", "user", "user"]
    out, seen = [], {}
    for r in roles:
        seen[r] = seen.get(r, 0) + 1
        n = seen[r]
        tag = re.sub(r"[^A-Z0-9]+", "_", r.upper()).strip("_") or "ROLE"
        key = tag if roles.count(r) == 1 else f"{tag}_{n}"
        out.append({"role": r, "key": key, "username": f"lab-{key.lower().replace('_', '-')}",
                    "password": secrets.token_urlsafe(18), "canary": f"CANARY-{key.replace('_', '-')}-0001",
                    "admin": "admin" in r.lower(), "org": 2 if n > 1 else 1})
    return out


# ------------------------------------------------------------------ helpers

def rt_or_exit() -> dict:
    rt = sandboxlib.find_runtime()
    if not rt.get("ok"):
        print(f"No container runtime works here: {rt.get('error')}.", file=sys.stderr)
        raise SystemExit(2)
    return rt


def toolbox_ready(rt: dict, eng: dict) -> str:
    ref = sandboxlib.image_ref((eng.get("sandbox") or {}).get("variant", "slim"))
    labels = sandboxlib.image_labels(rt, ref)
    if labels is None or str(labels.get(sandboxlib.PROTOCOL_LABEL)) != sandboxlib.PROTOCOL:
        print(f"The lab needs the toolbox image {ref}: run python scripts/toolbox.py pull (or build).", file=sys.stderr)
        raise SystemExit(2)
    return ref


RUNTIME_ARGS: list[str] = []  # ['--runtime', 'runsc'] when the engagement asks for a stronger OCI runtime


def sh(rt: dict, *args, check=False, capture=True, env=None, timeout=None) -> subprocess.CompletedProcess:
    if args and args[0] == "run" and RUNTIME_ARGS:
        args = ("run", *RUNTIME_ARGS, *args[1:])
    p = subprocess.run([rt["path"], *args], capture_output=capture, text=True, errors="replace", env=env, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {(p.stderr or p.stdout).strip()[-600:]}")
    return p


def exists(rt, kind: str, name: str) -> bool:
    return sh(rt, kind, "inspect", name).returncode == 0


def build_context(target: Path, info: dict, dest: Path) -> list[str]:
    """Filtered copy of the target plus the lab template. Returns what was left out."""
    if dest.exists():
        shutil.rmtree(dest)
    left_out = []

    def ignore(d, entries):
        out = []
        for e in entries:
            p = Path(d) / e
            if p.is_symlink():
                out.append(e)
            elif p.is_dir() and (e in SKIP_DIRS or (p / "pyvenv.cfg").exists()):
                out.append(e)
            elif p.is_file() and SKIP_FILES.match(e) and e not in KEEP_ENV:
                out.append(e)
        left_out.extend(str((Path(d) / e).relative_to(target)) for e in out)
        return out

    shutil.copytree(target, dest, ignore=ignore)
    shutil.copytree(sandboxlib.ROOT / "assets" / "labs" / TEMPLATE.get(info["stack"], info["stack"]), dest / ".vapt-lab")
    (dest / ".dockerignore").write_text(".git\n**/.env\n", encoding="utf-8")
    return left_out


def wait_ready(rt: dict, n: dict, toolbox: str, port: int, seconds: int = 180) -> int:
    deadline = time.time() + seconds
    while time.time() < deadline:
        p = sh(rt, "run", "--rm", "--network", n["network"], "--cap-drop", "ALL", "--read-only", "--user", "10001",
               "--security-opt", "no-new-privileges", toolbox, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
               "--max-time", "4", f"http://{HOST}:{port}/", timeout=60)
        out = (p.stdout or "").strip()
        if out.isdigit() and out != "000":
            return int(out)
        if sh(rt, "inspect", "-f", "{{.State.Running}}", n["container"]).stdout.strip() != "true":
            return 0
        time.sleep(3)
    return 0


def seed_cmd(stack: str) -> list[str]:
    if stack == "wordpress":
        return ["sh", "/opt/vapt-lab/seed.sh"]
    if stack == "django":
        return ["python", "manage.py", "shell", "-c", "import runpy; runpy.run_path('/opt/vapt-lab/seed.py')"]
    return ["php", "/opt/vapt-lab/seed.php"]


def lab_env(ws: Path) -> dict:
    """Environment variables for toolbox commands run against the lab (values from accounts.json)."""
    p = ws / "assessment" / "lab" / "accounts.json"
    if not p.exists():
        return {}
    data = json.loads(p.read_text(encoding="utf-8"))
    env = {"VAPT_LAB_URL": data.get("url") or f"http://{HOST}:{DEFAULT_PORT}"}
    for a in data.get("accounts", []):
        k = f"VAPT_LAB_{a['key']}"
        env[k + "_USER"] = a["username"]
        env[k + "_PASSWORD"] = a["password"]
        if a.get("session"):
            env[k + "_SESSION"] = a["session"]
            env["VAPT_LAB_SESSION_COOKIE"] = a.get("session_cookie", "sessionid")
        if a.get("token"):
            env[k + "_TOKEN"] = a["token"]
            env[k + "_AUTH"] = f"{a.get('token_scheme', 'Bearer')} {a['token']}"  # ready Authorization header value
    return env


def canaries(ws: Path) -> list[dict]:
    p = ws / "assessment" / "lab" / "canaries.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else []


def write_summary(ws: Path, eng: dict) -> None:
    lab = eng["lab"]
    labdir = ws / "assessment" / "lab"
    data = json.loads(_read(labdir / "accounts.json") or "{}")
    left_out = json.loads(_read(labdir / "left-out.json") or "[]")
    lines = [f"# Test lab ({lab['stack']})", "",
             f"Throwaway copy of `{lab['target']}`, reachable only from the toolbox at **{lab['url']}** "
             f"(`python scripts/toolbox.py run --lab -- '…'`). No internet, no published ports."
             + (f" Databases beside it: {', '.join(lab.get('services', []))}." if lab.get("services") else ""), ""]
    for note in lab.get("notes", []):
        lines.append(f"> {note}")
    lines += ["", "## Accounts", "", "| Role | Username | Environment variables | Seeded |", "|---|---|---|---|"]
    for a in data.get("accounts", []):
        k = f"VAPT_LAB_{a['key']}"
        extra = (f", `{k}_SESSION`" if a.get("session") else "") + (f", `{k}_TOKEN`" if a.get("token") else "")
        lines.append(f"| {a['role']} | `{a['username']}` | `{k}_USER`, `{k}_PASSWORD`{extra} | "
                     f"{'yes' if a.get('id') is not None else 'no: register it through the app'} |")
    lines += ["", "Passwords, sessions and tokens are only in `accounts.json` (mode 0600) and in the environment "
              "of toolbox commands. They are synthetic and valid only in this lab.", "",
              "## Canary records", "", "Prove impact (P3) by reading or changing one of these, never anything else. "
              "Record canaries you create yourself with `lab.py canary --add`.", "",
              "| Canary | Where | Record | Belongs to |", "|---|---|---|---|"]
    for c in canaries(ws):
        lines.append(f"| `{c.get('canary')}` | {c.get('where', '')} | {c.get('id', '')} | {c.get('owner', '')} |")
    if lab["stack"] in SNAPSHOT_RESET:
        diff = ["- Database: SQLite in a lab volume, not the production engine; SQL dialect differences can hide or "
                "create injection behaviour, so confirm SQL findings in code (P1) too.",
                "- Cache and email: in memory. Secret key: random for this lab. Allowed hosts: the lab names."]
    else:
        diff = ["- Databases: lab containers of the same kind (" + (", ".join(lab.get("services", [])) or "none detected")
                + "), empty apart from the seed, possibly a different version from production.",
                "- Configuration: only the lab variables (connection strings, PORT) and any synthetic --env-file; the "
                "project's .env files are never copied."]
    lines += ["", "## How the lab differs from the real system", "", *diff,
              "- Data: synthetic accounts and canaries only. Integrations with outside services do not work (no internet).",
              "- No reverse proxy, TLS or WAF in front. Everything else is the project's own code and settings."]
    if left_out:
        lines += ["", "## Left out of the copy", "", ", ".join(f"`{x}`" for x in left_out[:40]) +
                  (" …" if len(left_out) > 40 else "")]
    (labdir / "lab.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ------------------------------------------------------------------ lifecycle pieces

def build_image(rt, n, target, info, labdir: Path) -> bool:
    print(f"Building the lab image ({info['stack']}) from a filtered copy of {target} (installs dependencies; "
          "several minutes the first time) …")
    left_out = build_context(target, info, labdir / "context")
    args = ["build", "-t", n["image"], "-f", str(labdir / "context" / ".vapt-lab" / "Dockerfile"),
            "--build-arg", f"APP_DIR={info['app_dir']}", "--label", f"io.vapt-squad.lab={n['id']}"]
    for k, arg in (("settings", "BASE_SETTINGS"), ("app_module", "APP_MODULE"), ("main", "GO_MAIN"), ("bin", "BIN_NAME"),
                   ("build", "BUILD_TOOL"), ("project", "PROJECT"), ("assembly", "ASSEMBLY"), ("dotnet", "DOTNET"),
                   ("wp_kind", "WP_KIND"), ("wp_slug", "WP_SLUG")):
        if info.get(k):
            args += ["--build-arg", f"{arg}={info[k]}"]
    if info["stack"] in TEMPLATE:
        args += ["--build-arg", f"PY_SERVER={'uvicorn' if info['stack'] == 'fastapi' else 'gunicorn'}"]
    with open(labdir / "build.log", "w", encoding="utf-8") as log:
        code = subprocess.run([rt["path"], *args, str(labdir / "context")], stdout=log, stderr=subprocess.STDOUT).returncode
    shutil.rmtree(labdir / "context", ignore_errors=True)
    if code != 0:
        tail = _read(labdir / "build.log").splitlines()[-25:]
        print("Lab build failed. Last lines of assessment/lab/build.log:\n" + "\n".join(tail), file=sys.stderr)
        return False
    (labdir / "left-out.json").write_text(json.dumps(left_out, indent=1), encoding="utf-8")
    return True


def start_services(rt, n, services: list[str], labdir: Path) -> dict:
    """Start database containers beside the app. Returns the connection variables for the app."""
    pwfile = labdir / "services.json"
    pws = json.loads(_read(pwfile) or "{}")
    app_env = {}
    for svc in services:
        spec = SERVICES[svc]
        pw = pws.setdefault(svc, secrets.token_urlsafe(16))
        name = svc_name(n, svc)
        sh(rt, "rm", "-f", "-v", name)
        env = dict(os.environ, **spec["env"](pw))
        args = ["run", "-d", "--name", name, "--network", n["network"], "--network-alias", spec["alias"],
                "--cap-drop", "ALL", *[x for c in SIDE_CAPS for x in ("--cap-add", c)], "--security-opt",
                "no-new-privileges", "--pids-limit", "512", "--memory", "1g", "--label", f"io.vapt-squad.lab={n['id']}"]
        for k in spec["env"](pw):
            args += ["-e", k]
        print(f"Starting {svc} for the lab …")
        sh(rt, *args, spec["image"], env=env, check=True)
        for k, v in spec["app_env"](pw).items():
            app_env.setdefault(k, v)  # the first database detected keeps DATABASE_URL
    pwfile.write_text(json.dumps(pws), encoding="utf-8")
    try:
        os.chmod(pwfile, 0o600)
    except OSError:
        pass
    for svc in services:
        deadline = time.time() + 120
        while time.time() < deadline:
            if sh(rt, "exec", svc_name(n, svc), *SERVICES[svc]["ready"], timeout=30).returncode == 0:
                break
            time.sleep(2)
        else:
            raise RuntimeError(f"{svc} did not become ready")
    return app_env


def start_app(rt, n, info, a, app_env: dict) -> None:
    sh(rt, "rm", "-f", n["container"])
    port = info["port"]
    std = {"PORT": str(port), "HOST": "0.0.0.0", "ADDR": f"0.0.0.0:{port}", "BIND": f"0.0.0.0:{port}",
           "LISTEN_ADDR": f"0.0.0.0:{port}", "SERVER_PORT": str(port), "APP_PORT": str(port),
           "VAPT_LAB_SECRET": secrets.token_urlsafe(32)}
    env = dict(os.environ, **app_env, **std)
    run = ["run", "-d", "--name", n["container"], "--hostname", HOST, "--network", n["network"], "--network-alias", HOST, "--network-alias", "app",
           "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "1024", "--memory", "2g",
           "-v", f"{n['volume']}:/data", "--label", f"io.vapt-squad.lab={n['id']}"]
    for k in list(app_env) + list(std):
        run += ["-e", k]  # values come from the environment, not the command line
    if a.start:
        run += ["-e", f"VAPT_LAB_START={a.start}"]
    if a.prepare:
        run += ["-e", f"VAPT_LAB_PREPARE={a.prepare}"]
    if a.env_file:
        run += ["--env-file", str(Path(a.env_file).expanduser().resolve())]
    sh(rt, *run, n["image"], env=env, check=True)


def seed(rt, ws, n, eng, info, target, hook_rel: str, toolbox: str) -> dict | None:
    accounts = accounts_for(eng)
    url = f"http://{HOST}:{info['port']}"
    data = None
    if info["stack"] in IN_APP_SEED:
        env = dict(os.environ, VAPT_LAB_ACCOUNTS=json.dumps(accounts))
        exe = ["exec", "-e", "VAPT_LAB_ACCOUNTS"]
        if hook_rel:
            env["VAPT_LAB_SEED_HOOK"] = f"/app/{info['app_dir']}/{hook_rel}".replace("/./", "/")
            exe += ["-e", "VAPT_LAB_SEED_HOOK"]
        p = sh(rt, *exe, n["container"], *seed_cmd(info["stack"]), env=env, timeout=300)
        out = (p.stdout or "") + (p.stderr or "")
    elif hook_rel:  # seed through the app's own HTTP API, from the toolbox on the lab network
        hook = (target / info["app_dir"] / hook_rel).resolve()
        eng_tmp = {"targets": {"local": [str(target)]}, "allowed_hosts": [], "sandbox": eng.get("sandbox", {})}
        cont = sandboxlib.map_text(str(hook), sandboxlib.path_mapping(ws, eng_tmp))
        env = dict(os.environ, VAPT_LAB_ACCOUNTS=json.dumps(accounts), VAPT_LAB_URL=url)
        argv = sandboxlib.run_args(rt, ws, eng_tmp, ["python3", cont], lab_network=n["network"],
                                   extra_env=["VAPT_LAB_ACCOUNTS", "VAPT_LAB_URL"], ref=toolbox)
        p = subprocess.run(argv, capture_output=True, text=True, errors="replace", env=env, timeout=300)
        out = (p.stdout or "") + (p.stderr or "")
    else:
        data = {"accounts": [{"role": x["role"], "username": x["username"], "id": None} for x in accounts],
                "canaries": [], "notes": ["no seed hook: accounts were not created; register them through the app"]}
        out = ""
    if data is None:
        line = next((x for x in out.splitlines() if x.startswith("VAPT_LAB_RESULT=")), "")
        if not line:
            print("Seeding failed:\n" + out[-3000:], file=sys.stderr)
            return None
        data = json.loads(line.split("=", 1)[1])
    by_user = {x["username"]: x for x in accounts}
    for acc in data["accounts"]:
        src = by_user.get(acc["username"]) or by_user.get(acc["username"].split("@")[0])
        if src:
            acc.update({"key": src["key"], "password": src["password"], "canary": src["canary"]})
    data["url"] = url
    return data


def store(ws: Path, data: dict) -> None:
    labdir = ws / "assessment" / "lab"
    secret_file = labdir / "accounts.json"
    canary_list = data.pop("canaries", [])
    secret_file.write_text(json.dumps(data, indent=1), encoding="utf-8")
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    (labdir / "canaries.json").write_text(json.dumps(canary_list, indent=1), encoding="utf-8")


# ------------------------------------------------------------------ commands

def _hook(appdir: Path, info: dict, a) -> str:
    if a.seed:
        return a.seed
    if info["stack"] == "wordpress":
        return ""  # accounts and canaries come from the lab's own seed (wp-cli); hooks are not supported yet
    names_ = ("vapt-lab-seed.py", "vapt-lab-seed.php") if info["stack"] in IN_APP_SEED else (HTTP_HOOK,)
    return next((h for h in names_ if (appdir / h).exists()), "")


def cmd_plan(ws: Path, a) -> int:
    eng = load(ws)
    target, info = lab_target(eng)
    if not info:
        print("No supported app found in the targets (labs: Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go, Rust, ASP.NET Core, WordPress).")
        return 2
    n = names(ws)
    if a.port:
        info["port"] = a.port
    hook = _hook(target / info["app_dir"], info, a)
    detail = {k: info[k] for k in ("settings", "app_module", "main", "bin", "build") if info.get(k)}
    print(f"Stack        {info['stack']} (app in {info['app_dir']}" + "".join(f", {k} {v}" for k, v in detail.items()) + ")")
    print(f"Image        {n['image']} from a filtered copy of {target}")
    print(f"Network      {n['network']} (internal: no internet, no published ports)")
    print(f"URL          http://{HOST}:{info['port']} (from the toolbox only)")
    print(f"Databases    {', '.join(info['services']) or 'none detected'}")
    print("Accounts     " + ", ".join(f"{x['role']} → {x['username']} ({x['canary']})" for x in accounts_for(eng)))
    print(f"Seed         {hook or ('in-app accounts only' if info['stack'] in IN_APP_SEED else 'none: the agent registers the accounts through the app')}")
    for note in info["notes"]:
        print(f"Note         {note}")
    print(f"Sandbox      {(eng.get('sandbox') or {}).get('mode', 'none')}"
          + ("" if (eng.get("sandbox") or {}).get("mode") == "lab" else "  ← preflight must run with --sandbox lab"))
    return 0


def cmd_up(ws: Path, a, reset: bool = False) -> int:
    eng = load(ws)
    if (eng.get("sandbox") or {}).get("mode") != "lab":
        print("The engagement's sandbox mode is not 'lab'. Rerun preflight with --sandbox lab (the person's choice).",
              file=sys.stderr)
        return 2
    target, info = lab_target(eng)
    if not info:
        print("No supported app found in the targets (labs: Django, Laravel, Spring Boot, FastAPI, Flask, Node.js, Go, Rust, ASP.NET Core, WordPress).",
              file=sys.stderr)
        return 2
    prev = eng.get("lab") or {}
    if reset:  # reuse the options the lab was started with
        for k in ("start", "prepare", "env_file", "port"):
            if prev.get(k) and not getattr(a, k, None):
                setattr(a, k, prev[k])
        a.seed = a.seed or prev.get("seed_hook") or ""
    if a.port:
        info["port"] = a.port
    rt = rt_or_exit()
    toolbox = toolbox_ready(rt, eng)
    n = names(ws)
    labdir = ws / "assessment" / "lab"
    labdir.mkdir(parents=True, exist_ok=True)
    appdir = target / info["app_dir"]
    hook_rel = _hook(appdir, info, a)
    if hook_rel and not (appdir / hook_rel).exists():
        print(f"Seed hook {hook_rel} not found in {appdir}.", file=sys.stderr)
        return 1
    if (a.rebuild or not exists(rt, "image", n["image"])) and not build_image(rt, n, target, info, labdir):
        return 1
    try:
        if not exists(rt, "network", n["network"]):
            sh(rt, "network", "create", "--internal", "--label", f"io.vapt-squad.lab={n['id']}", n["network"], check=True)
        if a.rebuild or reset:
            sh(rt, "rm", "-f", n["container"])
            sh(rt, "volume", "rm", "-f", n["volume"])
        app_env = start_services(rt, n, info["services"], labdir)
        start_app(rt, n, info, a, app_env)
    except RuntimeError as e:
        print(f"Lab start failed: {e}", file=sys.stderr)
        return 1
    print(f"Starting the app on the lab network (port {info['port']}) …")
    status = wait_ready(rt, n, toolbox, info["port"], seconds=300 if info["stack"] in ("spring", "rust") else 180)
    if not status:
        logs = sh(rt, "logs", "--tail", "30", n["container"])
        print("The app did not start. Last log lines:\n" + (logs.stdout + logs.stderr)[-3000:], file=sys.stderr)
        for note in info["notes"]:
            print(f"Note: {note}", file=sys.stderr)
        return 1
    print(f"App answers on http://{HOST}:{info['port']}/ (HTTP {status}). Seeding accounts and canaries …")
    data = seed(rt, ws, n, eng, info, target, hook_rel, toolbox)
    if data is None:
        return 1
    notes = info["notes"] + data.get("notes", [])
    store(ws, data)
    if info["stack"] in SNAPSHOT_RESET:
        sh(rt, "exec", n["container"], "sh", "-c", "cd /data && tar --exclude=./.snapshot.tar -cf /data/.snapshot.tar .",
           check=True)
    eng["lab"] = {"status": "up", "stack": info["stack"], "target": str(target), "app_dir": info["app_dir"],
                  "url": data["url"], "port": info["port"], "services": info["services"],
                  **{k: n[k] for k in ("id", "network", "container", "volume", "image")},
                  "seed_hook": hook_rel, "canaries": [c.get("canary") for c in canaries(ws)],
                  "roles": [x["role"] for x in data["accounts"]], "notes": notes,
                  "start": a.start or "", "prepare": a.prepare or "", "env_file": a.env_file or "",
                  "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    save(ws, eng)
    write_summary(ws, eng)
    guardlib.append_chain(ws, "Lab", {"action": "reset" if reset else "up", "stack": info["stack"], "image": n["image"],
                                      "services": info["services"]},
                          f"lab {'reset' if reset else 'up'}: {len(data['accounts'])} accounts, "
                          f"{len(eng['lab']['canaries'])} canaries", agent="A00", decision="allowed")
    seeded = sum(1 for x in data["accounts"] if x.get("id") is not None)
    print(f"Lab ready: {seeded}/{len(data['accounts'])} accounts seeded, {len(eng['lab']['canaries'])} canary records. "
          "See assessment/lab/lab.md.")
    if seeded < len(data["accounts"]):
        print("Accounts not seeded: register them through the app with the lab credentials, then record the canaries "
              "you create with lab.py canary --add.")
    print("Run commands against it with: python scripts/toolbox.py run --lab -- 'curl -s \"$VAPT_LAB_URL/\"'")
    return 0


def cmd_status(ws: Path, a) -> int:
    eng = load(ws)
    lab = eng.get("lab")
    if not lab:
        print("No lab for this engagement (python scripts/lab.py up).")
        return 1
    rt = rt_or_exit()
    running = sh(rt, "inspect", "-f", "{{.State.Running}}", lab["container"]).stdout.strip() == "true"
    print(f"Lab {lab['id']} · {lab['stack']} · {'running' if running else 'stopped'} · {lab['url']} · network {lab['network']}")
    for svc in lab.get("services", []):
        up = sh(rt, "inspect", "-f", "{{.State.Running}}", svc_name(names(ws), svc)).stdout.strip() == "true"
        print(f"Database {svc}: {'running' if up else 'stopped'}")
    if running:
        ref = sandboxlib.image_ref((eng.get("sandbox") or {}).get("variant", "slim"))
        code = wait_ready(rt, names(ws), ref, lab.get("port", DEFAULT_PORT), seconds=10)
        print(f"App answers: {'HTTP ' + str(code) if code else 'no'}")
    print("Canaries: " + (", ".join(lab.get("canaries", [])) or "none recorded"))
    return 0 if running else 1


def cmd_reset(ws: Path, a) -> int:
    eng = load(ws)
    lab = eng.get("lab")
    if not lab or lab.get("status") != "up":
        print("No running lab to reset.", file=sys.stderr)
        return 1
    if lab["stack"] not in SNAPSHOT_RESET:  # recreate the app and its databases, then seed again
        print("Recreating the app and its databases, then seeding again (new canary ids and tokens) …")
        return cmd_up(ws, a, reset=True)
    rt = rt_or_exit()
    sh(rt, "exec", lab["container"], "sh", "-c",
       "cd /data && find . -mindepth 1 -maxdepth 1 ! -name .snapshot.tar -exec rm -rf {} + && tar -xf .snapshot.tar", check=True)
    sh(rt, "restart", lab["container"], check=True)
    code = wait_ready(rt, names(ws), sandboxlib.image_ref((eng.get("sandbox") or {}).get("variant", "slim")),
                      lab.get("port", DEFAULT_PORT))
    guardlib.append_chain(ws, "Lab", {"action": "reset"}, f"lab reset, app HTTP {code}", agent="A00", decision="allowed")
    print(f"Lab restored to its freshly seeded state (app HTTP {code})." if code else "Restored, but the app did not answer.")
    return 0 if code else 1


def cmd_canary(ws: Path, a) -> int:
    eng = load(ws)
    if not eng.get("lab"):
        print("No lab for this engagement.", file=sys.stderr)
        return 1
    if not a.add or not re.fullmatch(r"CANARY-[A-Z0-9-]*[A-Z0-9]", a.add):
        print("Give a canary id such as CANARY-NOTE-0001 with --add (capitals, digits and dashes).", file=sys.stderr)
        return 1
    items = [c for c in canaries(ws) if c.get("canary") != a.add]
    items.append({"canary": a.add, "where": a.where or "", "id": a.id or "", "owner": a.owner or ""})
    (ws / "assessment" / "lab" / "canaries.json").write_text(json.dumps(items, indent=1), encoding="utf-8")
    eng["lab"]["canaries"] = [c["canary"] for c in items]
    save(ws, eng)
    write_summary(ws, eng)
    print(f"Recorded {a.add}. Canaries: {', '.join(eng['lab']['canaries'])}")
    return 0


def cmd_logs(ws: Path, a) -> int:
    lab = load(ws).get("lab") or {}
    if not lab:
        return 1
    rt = rt_or_exit()
    name = svc_name(names(ws), a.service) if a.service else lab["container"]
    p = sh(rt, "logs", "--tail", str(a.tail), name)
    sys.stdout.write(p.stdout + p.stderr)
    return 0


def cmd_down(ws: Path, a) -> int:
    eng = load(ws)
    n = names(ws)
    rt = rt_or_exit()
    sh(rt, "rm", "-f", n["container"])
    for svc in SERVICES:
        sh(rt, "rm", "-f", "-v", svc_name(n, svc))
    sh(rt, "network", "rm", n["network"])
    sh(rt, "volume", "rm", "-f", n["volume"])
    if not a.keep_image:
        sh(rt, "rmi", "-f", n["image"])
    if eng.get("lab"):
        eng["lab"]["status"] = "down"
        save(ws, eng)
    for f in ("accounts.json", "services.json"):
        p = ws / "assessment" / "lab" / f
        if p.exists():
            p.unlink()
    guardlib.append_chain(ws, "Lab", {"action": "down"}, "lab removed", agent="A00", decision="allowed")
    print("Lab removed (app, databases, network, volume" + ("" if a.keep_image else ", image") + "; lab credentials deleted).")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["plan", "up", "status", "reset", "canary", "logs", "down"])
    ap.add_argument("--workspace")
    ap.add_argument("--seed", help="seed hook, relative to the app folder")
    ap.add_argument("--env-file", help="synthetic environment variables the app needs to start (never real secrets)")
    ap.add_argument("--start", help="custom start command inside the lab (default: the stack's usual way)")
    ap.add_argument("--prepare", help="command run inside the lab before the app starts (e.g. database migrations)")
    ap.add_argument("--port", type=int, help="port the app listens on, if detection gets it wrong")
    ap.add_argument("--rebuild", action="store_true", help="rebuild the image and start from empty data")
    ap.add_argument("--keep-image", action="store_true")
    ap.add_argument("--tail", type=int, default=100)
    ap.add_argument("--service", choices=sorted(SERVICES), help="logs of a database container instead of the app")
    ap.add_argument("--add", help="canary id to record (lab.py canary)")
    ap.add_argument("--where", help="where the canary lives (table, endpoint)")
    ap.add_argument("--id", help="record id of the canary")
    ap.add_argument("--owner", help="role that owns the canary")
    a = ap.parse_args()
    ws = ws_from(a.workspace)
    global RUNTIME_ARGS
    try:
        RUNTIME_ARGS = sandboxlib.runtime_args(load(ws))
    except (OSError, ValueError):
        RUNTIME_ARGS = []
    if sandboxlib.in_toolbox() and a.action in ("up", "reset", "logs", "down", "status"):
        print(f"lab.py {a.action} runs on the host, not inside the sealed container (it has no container engine). "
              "Ask the person to run it on their machine; the lab app is reachable from here at $VAPT_LAB_URL.",
              file=sys.stderr)
        return 4
    return {"plan": cmd_plan, "up": cmd_up, "status": cmd_status, "reset": cmd_reset, "canary": cmd_canary,
            "logs": cmd_logs, "down": cmd_down}[a.action](ws, a)


if __name__ == "__main__":
    sys.exit(main())
