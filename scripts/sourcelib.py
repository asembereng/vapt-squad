"""Code from a repository link: clone a pinned copy safely, and find its licence and security policy.

Used by preflight when --target is a repository URL (https://github.com/owner/repo, a GitLab, Bitbucket, Codeberg
or other git host, git@host:owner/repo.git, or any https URL ending in .git). The repository is cloned into the
engagement folder at one commit, and that commit is what the assessment covers. The repository host is never a
test target: it is only where the code comes from.

Clone hardening (the code is untrusted):
- only https and ssh transports; no credentials prompt;
- no submodules, no Git LFS downloads, no hooks;
- symbolic links are checked out as plain files (core.symlinks=false), so a link cannot point an agent at
  ~/.ssh or other files outside the copy.

Standard library only.
"""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

KNOWN_HOSTS = ("github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitea.com", "git.sr.ht", "sourceforge.net",
               "dev.azure.com", "salsa.debian.org", "invent.kde.org", "gitlab.gnome.org", "framagit.org")
SCP_RX = re.compile(r"^[\w.-]+@([\w.-]+):([\w./~-]+?)(\.git)?/?$")
FILE_OK_ENV = "VAPT_ALLOW_FILE_REPOS"  # tests only: allow file:// repositories

# SPDX id -> distinctive text. Checked in order; first match wins.
LICENCES = [
    ("AGPL-3.0", r"GNU AFFERO GENERAL PUBLIC LICENSE"),
    ("LGPL-3.0", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 3"),
    ("LGPL-2.1", r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1"),
    ("GPL-3.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 3"),
    ("GPL-2.0", r"GNU GENERAL PUBLIC LICENSE\s+Version 2"),
    ("Apache-2.0", r"Apache License,?\s+Version 2\.0"),
    ("MPL-2.0", r"Mozilla Public License,?\s+(Version|v\.)\s*2\.0"),
    ("EPL-2.0", r"Eclipse Public License\s*-?\s*v?\s*2\.0"),
    ("BSL-1.0", r"Boost Software License"),
    ("MIT", r"Permission is hereby granted, free of charge, to any person obtaining a copy"),
    ("BSD-3-Clause", r"Neither the name of .{0,120}? nor the names of (its|the) contributors"),
    ("BSD-2-Clause", r"Redistribution and use in source and binary forms, with or without\s+modification"),
    ("ISC", r"Permission to use, copy, modify, and/or distribute this software for any"),
    ("Unlicense", r"This is free and unencumbered software released into the public domain"),
    ("0BSD", r"Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted\.\s+THE SOFTWARE"),
    ("Zlib", r"This software is provided 'as-is', without any express or implied\s+warranty"),
]
# Licences that do not grant everyone the right to run and study the code (source-available, not open source)
NOT_OPEN = [("BUSL-1.1", r"Business Source License"), ("SSPL-1.0", r"Server Side Public License"),
            ("Elastic-2.0", r"Elastic License 2\.0"), ("Commons-Clause", r"Commons Clause")]
LICENCE_FILES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "LICENCE.txt", "COPYING", "COPYING.md",
                 "LICENSE-MIT", "LICENSE-APACHE", "UNLICENSE")
POLICY_FILES = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "SECURITY.rst", "SECURITY.txt",
                ".gitlab/SECURITY.md")


def parse(t: str) -> dict | None:
    """{'url', 'host', 'path', 'name', 'ref'} for a repository link, or None if t is not one."""
    t = t.strip()
    m = SCP_RX.match(t)
    if m and not t.startswith(("http://", "https://")):
        path = m.group(2).strip("/")
        return {"url": t, "host": m.group(1), "path": path, "name": path.rsplit("/", 1)[-1], "ref": ""}
    u = urlparse(t)
    if u.scheme == "file" and os.environ.get(FILE_OK_ENV) == "1":
        p = u.path.rstrip("/")
        return {"url": t, "host": "", "path": p, "name": re.sub(r"\.git$", "", Path(p).name), "ref": ""}
    if u.scheme not in ("https", "ssh", "git+ssh") or not u.netloc:
        return None
    host = u.hostname or ""
    parts = [p for p in u.path.split("/") if p]
    ref = ""
    # https://github.com/o/r/tree/<ref>  ·  https://gitlab.com/g/r/-/tree/<ref>  ·  .../commit/<sha>
    for marker in ("tree", "commit", "releases/tag"):
        mk = marker.split("/")
        for i in range(len(parts) - len(mk)):
            if parts[i:i + len(mk)] == mk and i >= 2:
                ref = "/".join(parts[i + len(mk):])
                parts = parts[:i]
                break
        if ref:
            break
    if parts and parts[-1] == "-":
        parts = parts[:-1]
    is_git = u.path.endswith(".git") or u.scheme != "https"
    known = host in KNOWN_HOSTS or host.endswith(tuple("." + h for h in KNOWN_HOSTS)) or host.startswith(("gitlab.", "git."))
    if not (is_git or (known and len(parts) >= 2)):
        return None
    if host == "github.com" or host == "codeberg.org" or host == "bitbucket.org":
        parts = parts[:2]  # owner/repo; anything after (issues, blob…) is not part of the repository path
    path = "/".join(parts)
    if not path:
        return None
    clean = f"{u.scheme}://{u.netloc}/{path}"
    if u.fragment:
        ref = ref or u.fragment
    return {"url": clean, "host": host, "path": re.sub(r"\.git$", "", path),
            "name": re.sub(r"\.git$", "", parts[-1]), "ref": ref}


def _git(args: list[str], cwd: Path | None = None, timeout: int = 900) -> subprocess.CompletedProcess:
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_LFS_SKIP_SMUDGE="1", GIT_ASKPASS="true", SSH_ASKPASS="true")
    allow = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always"]
    if os.environ.get(FILE_OK_ENV) == "1":
        allow += ["-c", "protocol.file.allow=always"]
    safe = ["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "submodule.recurse=false",
            "-c", "advice.detachedHead=false", "-c", "core.fsmonitor=false"]
    return subprocess.run(["git", *allow, *safe, *args], cwd=str(cwd) if cwd else None, capture_output=True, text=True,
                          errors="replace", env=env, timeout=timeout)


def clone(src: dict, dest: Path, ref: str = "", full_history: bool = False) -> dict:
    """Clone src (from parse) into dest at ref (branch, tag or commit; default branch if empty).
    Returns {'ok', 'commit', 'ref', 'path', 'error'}. Reuses dest when it already holds the same repository."""
    ref = ref or src.get("ref", "")
    dest = Path(dest)
    out = {"ok": False, "commit": "", "ref": ref or "HEAD", "path": str(dest), "error": ""}
    try:
        if dest.exists() and any(dest.iterdir()):
            have = _git(["remote", "get-url", "origin"], cwd=dest).stdout.strip() if (dest / ".git").exists() else ""
            if have != src["url"]:
                out["error"] = f"{dest} already exists and is not a copy of {src['url']}"
                return out
        else:
            dest.mkdir(parents=True, exist_ok=True)
            for args in (["init", "-q"], ["remote", "add", "origin", src["url"]]):
                p = _git(args, cwd=dest)
                if p.returncode:
                    out["error"] = p.stderr.strip()[-300:]
                    return out
        if full_history:
            p = _git(["fetch", "-q", "--tags", "origin", "+refs/heads/*:refs/remotes/origin/*"], cwd=dest)
            want = ref or "origin/HEAD"
            if p.returncode == 0 and not ref:
                _git(["remote", "set-head", "origin", "--auto"], cwd=dest)
            if p.returncode == 0:
                for cand in ([want] if not ref else [ref, f"origin/{ref}"]):
                    if _git(["rev-parse", "--verify", "-q", cand + "^{commit}"], cwd=dest).returncode == 0:
                        want = cand
                        break
                p = _git(["checkout", "-q", "--detach", "-f", want], cwd=dest)
        else:
            p = _git(["fetch", "-q", "--depth", "1", "origin", ref or "HEAD"], cwd=dest)
            if p.returncode == 0:
                p = _git(["checkout", "-q", "--detach", "-f", "FETCH_HEAD"], cwd=dest)
        if p.returncode:
            out["error"] = (p.stderr or p.stdout).strip()[-300:] or "git failed"
            return out
        out["commit"] = _git(["rev-parse", "HEAD"], cwd=dest).stdout.strip()
        out["ok"] = bool(out["commit"])
    except (OSError, subprocess.TimeoutExpired) as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def detect_licence(root: Path) -> dict:
    """{'spdx', 'file', 'open'}: the licence found in the repository's top folder ('' when none)."""
    root = Path(root)
    for name in LICENCE_FILES:
        f = root / name
        if not f.is_file():
            continue
        text = re.sub(r"\s+", " ", f.read_text(encoding="utf-8", errors="replace")[:20000])
        for spdx, rx in NOT_OPEN:
            if re.search(rx, text, re.I):
                return {"spdx": spdx, "file": name, "open": False}
        for spdx, rx in LICENCES:
            if re.search(rx, text, re.I | re.S):
                return {"spdx": spdx, "file": name, "open": True}
        return {"spdx": "unrecognised", "file": name, "open": False}
    for manifest, rx in (("package.json", r'"license"\s*:\s*"([^"]+)"'), ("Cargo.toml", r'(?m)^license\s*=\s*"([^"]+)"'),
                         ("pyproject.toml", r'(?m)^license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"'),
                         ("composer.json", r'"license"\s*:\s*"([^"]+)"')):
        f = root / manifest
        if f.is_file():
            m = re.search(rx, f.read_text(encoding="utf-8", errors="replace")[:20000])
            if m:
                spdx = m.group(1).strip()
                ok = any(spdx.upper().startswith(s.upper()) for s, _ in LICENCES)
                return {"spdx": spdx, "file": manifest, "open": ok}
    return {"spdx": "", "file": "", "open": False}


def security_policy(root: Path) -> str:
    for name in POLICY_FILES:
        if (Path(root) / name).is_file():
            return name
    return ""


def report_channel(src: dict) -> str:
    """Where to report privately, as far as can be told from the host alone."""
    host, path = src.get("host", ""), src.get("path", "")
    if host == "github.com" and path.count("/") == 1:
        return (f"https://github.com/{path}/security/advisories/new (GitHub private vulnerability reporting, if enabled; "
                f"https://github.com/{path}/security/policy also shows an organisation-wide policy)")
    if host == "gitlab.com" or host.startswith("gitlab."):
        return f"https://{host}/{path}/-/issues/new with \"This issue is confidential\" ticked"
    return ""
