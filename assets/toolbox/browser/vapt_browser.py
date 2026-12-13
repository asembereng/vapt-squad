"""Browser automation for vapt-squad proofs (toolbox `browser` variant).

    from vapt_browser import Session
    with Session(finding="F-301", role="USER_1") as s:      # log in as a lab account (session cookie or token)
        s.page.goto(s.url("/notes/3"))
        s.shot("other-users-note")                           # → assessment/evidence/F-301/browser/01-other-users-note.png
        print(s.text("body")[:500])

    vapt-browse "$VAPT_LAB_URL/profile" --as USER_1 --finding F-302      # one page: screenshot, status, text

Safety, enforced here rather than left to the caller:
- The browser may only reach the lab (VAPT_LAB_URL), localhost and the engagement's allowed hosts
  (VAPT_ALLOWED_HOSTS). Every other request, and any cloud metadata address, is aborted and listed in
  blocked.json. On the lab network nothing else is reachable anyway.
- Each session records a HAR file of its traffic as evidence. Lab passwords, sessions and tokens found in it
  are replaced with their variable names before it is saved, as they are in screenshots' companion log.
- Chromium runs headless without its own sandbox; the container provides isolation (non-root, no
  capabilities, read-only root filesystem, default system-call filter).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
from pathlib import Path


EVIDENCE = Path(os.environ.get("VAPT_EVIDENCE_DIR", "/ws/assessment/evidence"))
METADATA = {"169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254", "metadata"}
SECRET_SUFFIXES = ("_PASSWORD", "_SESSION", "_TOKEN")


def _secrets() -> dict:
    return {v: f"${k}" for k, v in os.environ.items() if k.startswith("VAPT_LAB_") and k.endswith(SECRET_SUFFIXES) and len(v) >= 6}


def redact(text: str) -> str:
    for value, name in sorted(_secrets().items(), key=lambda kv: -len(kv[0])):
        text = text.replace(value, name)
    return text


def _allowed() -> set:
    hosts = {"localhost", "127.0.0.1", "::1"}
    lab = os.environ.get("VAPT_LAB_URL")
    if lab:
        hosts.add(urllib.parse.urlparse(lab).hostname)
    hosts |= {h.strip().lower() for h in os.environ.get("VAPT_ALLOWED_HOSTS", "").split(",") if h.strip()}
    return hosts


def _host_ok(host: str, allowed: set) -> bool:
    host = (host or "").lower()
    if host in METADATA or host.startswith("169.254."):
        return False
    return any(host == a or (a.startswith("*.") and host.endswith(a[1:])) for a in allowed)


class Session:
    def __init__(self, finding: str = "scratch", role: str | None = None, viewport=(1280, 900)):
        if not finding.replace("-", "").replace("_", "").isalnum():
            raise ValueError("finding must be an id such as F-301")
        self.dir = EVIDENCE / finding / "browser"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.role, self.viewport = role, viewport
        self.allowed, self.blocked, self.log, self._n = _allowed(), [], [], 0
        self.base = os.environ.get("VAPT_LAB_URL", "").rstrip("/")

    def url(self, path: str) -> str:
        return self.base + path if path.startswith("/") else path

    def __enter__(self):
        from playwright.sync_api import sync_playwright  # imported here so the helpers work without it

        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch(
            executable_path=os.environ.get("CHROMIUM_PATH", "/usr/bin/chromium"), headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu", "--no-first-run"])
        self._har = self.dir / "session.raw.har"
        self.ctx = self.browser.new_context(record_har_path=str(self._har), ignore_https_errors=True,
                                            viewport={"width": self.viewport[0], "height": self.viewport[1]})
        self.ctx.route("**/*", self._gate)
        self.page = self.ctx.new_page()
        self.page.on("response", lambda r: self.log.append(f"{r.status} {r.request.method} {redact(r.url)}"))
        if self.role:
            self.as_role(self.role)
        return self

    def _gate(self, route):
        u = urllib.parse.urlparse(route.request.url)
        if u.scheme in ("data", "blob", "about") or _host_ok(u.hostname, self.allowed):
            return route.continue_()
        self.blocked.append(route.request.url)
        return route.abort("blockedbyclient")

    def as_role(self, key: str) -> None:
        """Act as a lab account: its session cookie (Django) or bearer token (others), from the lab variables."""
        key = key.upper().replace("-", "_")
        session = os.environ.get(f"VAPT_LAB_{key}_SESSION")
        token = os.environ.get(f"VAPT_LAB_{key}_TOKEN")
        if session and self.base:
            self.ctx.add_cookies([{"name": os.environ.get("VAPT_LAB_SESSION_COOKIE", "sessionid"), "value": session,
                                   "url": self.base}])
        elif token:
            self.ctx.set_extra_http_headers({"Authorization": f"Bearer {token}"})
        else:
            raise SystemExit(f"No session or token for lab account {key}: log in with login_form() instead.")

    def login_form(self, path: str, key: str, user_field: str = "input[name=username], input[name=email], input[type=email]",
                   pass_field: str = "input[type=password]", submit: str = "button[type=submit], input[type=submit]") -> None:
        """Log in through the app's own form with a lab account's credentials."""
        key = key.upper().replace("-", "_")
        self.page.goto(self.url(path))
        self.page.locator(user_field).first.fill(os.environ[f"VAPT_LAB_{key}_USER"])
        self.page.locator(pass_field).first.fill(os.environ[f"VAPT_LAB_{key}_PASSWORD"])
        self.page.locator(submit).first.click()
        self.page.wait_for_load_state("networkidle")

    def shot(self, name: str) -> Path:
        self._n += 1
        safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in name)[:60]
        p = self.dir / f"{self._n:02d}-{safe}.png"
        self.page.screenshot(path=str(p), full_page=True)
        self.log.append(f"screenshot {p.name} of {redact(self.page.url)}")
        return p

    def text(self, selector: str = "body") -> str:
        return redact(self.page.locator(selector).first.inner_text())

    def __exit__(self, *exc):
        self.ctx.close()  # writes the HAR
        self.browser.close()
        self._pw.stop()
        if self._har.exists():
            (self.dir / "session.har").write_text(redact(self._har.read_text(encoding="utf-8", errors="replace")), encoding="utf-8")
            self._har.unlink()
        (self.dir / "blocked.json").write_text(json.dumps(self.blocked, indent=1), encoding="utf-8")
        (self.dir / "log.txt").write_text("\n".join(self.log) + "\n", encoding="utf-8")
        print(f"[vapt-browser] evidence in {self.dir} · {len(self.log)} events · {len(self.blocked)} blocked request(s)",
              file=sys.stderr)
        return False


def main() -> int:
    ap = argparse.ArgumentParser(prog="vapt-browse", description="Open one page in the toolbox browser and record it.")
    ap.add_argument("url", help="full URL, or a path on the lab (e.g. /profile)")
    ap.add_argument("--as", dest="role", help="lab account key, e.g. USER_1 (uses its session or token)")
    ap.add_argument("--finding", default="scratch", help="finding id: evidence goes to assessment/evidence/<id>/browser/")
    ap.add_argument("--wait", help="CSS selector to wait for before the screenshot")
    ap.add_argument("--chars", type=int, default=1500, help="how much visible text to print")
    a = ap.parse_args()
    with Session(finding=a.finding, role=a.role) as s:
        resp = s.page.goto(s.url(a.url), wait_until="networkidle")
        if a.wait:
            s.page.wait_for_selector(a.wait, timeout=15000)
        shot = s.shot(urllib.parse.urlparse(s.page.url).path.strip("/") or "page")
        print(f"status {resp.status if resp else '?'} · title {redact(s.page.title())!r} · {redact(s.page.url)}")
        print(f"screenshot {shot}")
        print(s.text()[:a.chars])
    return 0


if __name__ == "__main__":
    sys.exit(main())
