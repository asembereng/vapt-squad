"""Authenticated testing support for vapt-squad: the `auth` block, test accounts, TOTP codes.

Credentials never live in the engagement config or the workspace. The config names environment
variables (`username_env`, `password_env`, `totp_secret_env`, `token_env`); the values are read from
the environment only at the moment they are needed, and are masked in evidence and findings as the
placeholders `$username`, `$password`, `$totp` and `$token`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import time

LOGIN_TYPES = ("form", "sso", "api", "token", "none")
SUCCESS_TYPES = ("url_contains", "url_equals", "element_present", "status_code", "json_has")
CRED_FIELDS = {"username_env": "$username", "password_env": "$password", "totp_secret_env": "$totp", "token_env": "$token"}
LITERAL_KEYS = ("username", "password", "totp_secret", "token", "secret", "api_key")
PLACEHOLDER_RX = re.compile(r"\$(username|password|totp|token)\b")


def totp(secret_b32: str, at: float | None = None, digits: int = 6, period: int = 30, algo: str = "sha1") -> str:
    """RFC 6238 time-based one-time password from a base32 secret."""
    key = base64.b32decode(secret_b32.replace(" ", "").upper() + "=" * (-len(secret_b32.replace(" ", "")) % 8))
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), getattr(hashlib, algo)).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def literal_credentials(auth: dict) -> list[str]:
    """Paths of credential values written literally in the config (forbidden)."""
    hits = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in LITERAL_KEYS and isinstance(v, str) and v and not v.startswith("$"):
                    hits.append(f"{path}.{k}" if path else k)
                walk(v, f"{path}.{k}" if path else k)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
    walk(auth or {}, "auth")
    return hits


def validate(auth: dict) -> tuple[list[str], list[str]]:
    """Return (errors, warnings) for an auth block. Never reads credential values."""
    errors, warnings = [], []
    if not auth:
        return errors, warnings
    lt = auth.get("login_type", "form")
    if lt not in LOGIN_TYPES:
        errors.append(f"auth.login_type '{lt}' not in {LOGIN_TYPES}")
    for p in literal_credentials(auth):
        errors.append(f"{p} holds a literal credential: name an environment variable instead (e.g. password_env: VAPT_CLERK_PASS)")
    accounts = auth.get("accounts") or []
    if lt != "none" and not accounts:
        errors.append("auth.accounts is empty: list one test account per role")
    roles = []
    for i, acc in enumerate(accounts):
        if not isinstance(acc, dict) or not acc.get("role"):
            errors.append(f"auth.accounts[{i}] needs a role")
            continue
        roles.append(acc["role"])
        if lt in ("form", "sso", "api") and not (acc.get("username_env") and acc.get("password_env")):
            errors.append(f"auth.accounts[{i}] ({acc['role']}) needs username_env and password_env")
        if lt == "token" and not acc.get("token_env"):
            errors.append(f"auth.accounts[{i}] ({acc['role']}) needs token_env")
    if lt in ("form", "sso") and not auth.get("login_url"):
        errors.append("auth.login_url is required for form and SSO logins")
    if lt in ("form", "sso") and not auth.get("login_flow"):
        errors.append("auth.login_flow is required: the steps a person takes, with $username, $password and $totp")
    for step in auth.get("login_flow") or []:
        for tok in re.findall(r"\$[a-z_]+", str(step)):
            if tok not in ("$username", "$password", "$totp", "$token"):
                errors.append(f"login_flow step uses unknown placeholder {tok}: {step!r}")
    if lt == "api":
        api = auth.get("api") or {}
        if not api.get("url"):
            errors.append("auth.api.url is required for login_type api")
    sc = auth.get("success_condition") or {}
    if lt != "none":
        if not sc:
            errors.append("auth.success_condition is required, so a failed login is never mistaken for a working one")
        elif sc.get("type") not in SUCCESS_TYPES:
            errors.append(f"auth.success_condition.type '{sc.get('type')}' not in {SUCCESS_TYPES}")
    if lt != "none" and len(accounts) < 2:
        warnings.append("Only one test account: authorization tests need two accounts of the same role (horizontal) "
                        "and a lower and a higher role (vertical).")
    return errors, warnings


def env_status(auth: dict) -> list[dict]:
    """Which credential variables are set, without revealing values."""
    out = []
    for acc in (auth or {}).get("accounts") or []:
        if not isinstance(acc, dict):
            continue
        for field in CRED_FIELDS:
            name = acc.get(field)
            if name:
                out.append({"role": acc.get("role"), "field": field, "env": name, "set": bool(os.environ.get(name))})
    return out


def secret_terms(auth: dict) -> dict:
    """Map of credential value -> placeholder, for masking. Values shorter than 4 characters are ignored."""
    terms = {}
    for acc in (auth or {}).get("accounts") or []:
        if not isinstance(acc, dict):
            continue
        for field, placeholder in CRED_FIELDS.items():
            val = os.environ.get(acc.get(field) or "", "")
            if len(val) >= 4:
                terms[val] = placeholder
                if field == "totp_secret_env":
                    terms[val.replace(" ", "")] = placeholder
    return terms


def mask(text: str, terms: dict) -> str:
    for val in sorted(terms, key=len, reverse=True):
        text = text.replace(val, terms[val])
    return text


def resolve(template, account: dict):
    """Fill $username/$password/$totp/$token in a string or JSON-like value for one account."""
    def fill(s: str) -> str:
        def rep(m):
            key = m.group(1)
            if key == "totp":
                sec = os.environ.get(account.get("totp_secret_env") or "", "")
                return totp(sec) if sec else m.group(0)
            env = account.get({"username": "username_env", "password": "password_env", "token": "token_env"}[key]) or ""
            return os.environ.get(env, m.group(0))
        return PLACEHOLDER_RX.sub(rep, s)
    if isinstance(template, str):
        return fill(template)
    if isinstance(template, dict):
        return {k: resolve(v, account) for k, v in template.items()}
    if isinstance(template, list):
        return [resolve(v, account) for v in template]
    return template
