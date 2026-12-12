#!/usr/bin/env python3
"""Check the engagement's test logins before the long run, and help agents log in safely.

  python scripts/auth_check.py --workspace <ws>                     # validate the auth block, show which credential variables are set
  python scripts/auth_check.py --workspace <ws> --live [--role R]   # api/token logins: log in once per account, through the scope gate
  python scripts/auth_check.py --workspace <ws> --plan [--role R]   # form/SSO logins: the browser steps, with placeholders
  python scripts/auth_check.py --workspace <ws> --role R --totp     # current one-time code for that account
  python scripts/auth_check.py --workspace <ws> --role R --value password   # one value, to type into a login form

Credentials come only from the environment variables named in the auth block, never from files.
Values printed with --value or --totp are for typing into a login form at that moment: never paste
them into findings, notes or evidence (write $username, $password, $totp). Evidence capture masks them.
Results go to assessment/auth-status.json; a session token from an api login goes to
assessment/sessions/<role>.json (owner-only permissions; the sessions folder is never reported).
Exit 0 ready, 1 configuration problem, 2 a live login failed or was blocked by the scope gate.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import authlib  # noqa: E402
import guardlib  # noqa: E402
from _common import load_engagement  # noqa: E402


def json_has(obj, path: str) -> bool:
    for part in path.split("."):
        if isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return False
    return obj not in (None, "")


def json_get(obj, path: str):
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


def live_login(ws: Path, auth: dict, acc: dict, timeout: int) -> tuple[bool, str, str | None]:
    lt = auth.get("login_type")
    sc = auth.get("success_condition") or {}
    if lt == "api":
        api = auth.get("api") or {}
        url, method = api["url"], api.get("method", "POST").upper()
        body = authlib.resolve(api.get("body") or {"username": "$username", "password": "$password"}, acc)
        headers = {"Content-Type": "application/json", **authlib.resolve(api.get("headers") or {}, acc)}
        data = json.dumps(body).encode()
    else:  # token: check a protected URL with the token
        url, method, data = auth.get("token_check_url") or "", "GET", None
        if not url:
            return False, "login_type token needs auth.token_check_url to verify the token", None
        headers = {"Authorization": authlib.resolve(auth.get("token_header") or "Bearer $token", acc)}
    ok, why = guardlib.decide(ws, "WebFetch", {"url": url})
    if not ok:
        return False, f"blocked by the scope gate: {why}", None
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (scope-gated above)
            status, raw = r.status, r.read(200_000)
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read(20_000)
    except (urllib.error.URLError, OSError) as e:
        return False, f"request failed: {e}", None
    try:
        payload = json.loads(raw or b"null")
    except ValueError:
        payload = None
    st = sc.get("type", "status_code")
    if st == "json_has":
        success = 200 <= status < 300 and json_has(payload, str(sc.get("value", "")))
    elif st == "status_code":
        success = status == int(sc.get("value", 200))
    else:
        success = 200 <= status < 300
    token = None
    if success and lt == "api" and (auth.get("api") or {}).get("token_path"):
        token = json_get(payload, auth["api"]["token_path"])
        if not token:
            return False, f"HTTP {status} but no token at {auth['api']['token_path']}", None
    guardlib.append_chain(ws, "auth_check", {"role": acc.get("role"), "url": url, "method": method},
                          {"status": status, "success": success}, agent="A00", decision="allow")
    return success, f"HTTP {status}" + ("" if success else f", success condition {st} not met"), token


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--role")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--totp", action="store_true")
    ap.add_argument("--value", choices=["username", "password", "token"])
    ap.add_argument("--timeout", type=int, default=20)
    a = ap.parse_args()
    ws = Path(a.workspace).expanduser().resolve()
    eng = load_engagement(ws)
    auth = eng.get("auth") or {}
    if not auth:
        print("No auth block in the engagement: testing runs unauthenticated. Add one to the config to test logged-in roles.")
        return 0
    accounts = [x for x in auth.get("accounts") or [] if not a.role or x.get("role") == a.role]
    if a.role and not accounts:
        raise SystemExit(f"no account with role '{a.role}'")

    if a.totp or a.value:
        acc = accounts[0]
        if a.totp:
            name = acc.get("totp_secret_env")
            if not name or not os.environ.get(name):
                raise SystemExit(f"{acc['role']}: totp_secret_env not set")
            print(authlib.totp(os.environ[name]))
        else:
            name = acc.get(f"{a.value}_env")
            if not name or not os.environ.get(name):
                raise SystemExit(f"{acc['role']}: {a.value}_env not set")
            print(os.environ[name])
        return 0

    errors, warnings = authlib.validate(auth)
    print(f"Login type: {auth.get('login_type', 'form')} · accounts: {', '.join(x.get('role', '?') for x in auth.get('accounts') or [])}")
    for e in errors:
        print(f"ERROR   {e}")
    for w in warnings:
        print(f"WARNING {w}")
    missing = [s for s in authlib.env_status(auth) if not s["set"] and (not a.role or s["role"] == a.role)]
    for s in authlib.env_status(auth):
        if not a.role or s["role"] == a.role:
            print(f"  {s['role']:12} {s['field']:16} {s['env']:28} {'set' if s['set'] else 'NOT SET'}")
    if errors or missing:
        if missing:
            print("Set the missing variables in the shell that runs the agent (never in a file inside the target or workspace).")
        return 1

    status_path = ws / "assessment" / "auth-status.json"
    status = json.loads(status_path.read_text(encoding="utf-8")) if status_path.exists() else {}
    rc = 0
    if a.plan or auth.get("login_type") in ("form", "sso"):
        print("\nBrowser login (one session per role; keep each role's browser state separate):")
        print(f"  open {auth.get('login_url')}")
        for i, step in enumerate(auth.get("login_flow") or [], 1):
            print(f"  {i}. {step}")
        sc = auth.get("success_condition") or {}
        print(f"  then confirm: {sc.get('type')} = {sc.get('value')}")
        print("Get a value to type with --role <role> --value password (or --totp). Never write values into notes or findings.")
        print("Record the result per role in assessment/auth-status.json: {\"<role>\": {\"ok\": true, \"method\": \"browser\", \"checked\": \"<UTC time>\"}}")
    if a.live:
        if auth.get("login_type") not in ("api", "token"):
            print("--live logs in only for api and token logins; form and SSO logins are done in the browser (see the steps above).")
        else:
            sess = ws / "assessment" / "sessions"
            sess.mkdir(parents=True, exist_ok=True)
            for acc in accounts:
                ok, msg, token = live_login(ws, auth, acc, a.timeout)
                print(f"  {acc['role']:12} {'OK  ' if ok else 'FAIL'} {msg}")
                status[acc["role"]] = {"ok": ok, "method": auth.get("login_type"), "detail": msg,
                                       "checked": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
                if token:
                    p = sess / f"{acc['role']}.json"
                    p.write_text(json.dumps({"role": acc["role"], "token": token}), encoding="utf-8")
                    os.chmod(p, 0o600)
                rc = rc or (0 if ok else 2)
            status_path.write_text(json.dumps(status, indent=2), encoding="utf-8")
    return rc


if __name__ == "__main__":
    sys.exit(main())
