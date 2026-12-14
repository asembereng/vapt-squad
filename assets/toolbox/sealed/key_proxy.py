#!/usr/bin/env python3
"""vapt-squad sealed mode: the AI-key proxy.

The sealed agent container has no route to the internet. Its only way out is this proxy, which runs in a
separate container (on the sealed network and on an ordinary network with egress) and:

- forwards requests to ONE AI service (Anthropic or OpenAI), never anywhere else;
- accepts only that service's API paths, and only POST/GET;
- removes whatever credential the agent sent and adds the real one, which only the proxy holds, so the agent
  container never contains a key worth stealing;
- caps request size, and logs one line per request (time, method, path, bytes in and out, status, duration),
  never bodies or headers, to /log/proxy.jsonl, which vapt-squad adds to the evidence chain afterwards.

Configuration (environment):
  VAPT_PROXY_PROVIDER   anthropic | openai
  ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN   (anthropic)      OPENAI_API_KEY   (openai)
  VAPT_PROXY_MAX_BODY   request body cap in bytes (default 33554432)
  VAPT_PROXY_UPSTREAM   override the upstream (tests only; plain http needs VAPT_PROXY_ALLOW_INSECURE=1)

Standard library only.
"""
from __future__ import annotations

import http.client
import http.server
import json
import os
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse

PROVIDERS = {
    "anthropic": {"upstream": "https://api.anthropic.com",
                  "paths": ("/v1/messages", "/v1/models", "/v1/complete", "/api/oauth/claude_cli/client_data",
                            "/api/claude_cli_profile", "/api/hello")},
    "openai": {"upstream": "https://api.openai.com",
               "paths": ("/v1/responses", "/v1/chat/completions", "/v1/models", "/v1/embeddings")},
}
STRIP = {"authorization", "x-api-key", "cookie", "host", "proxy-authorization", "proxy-connection", "connection",
         "keep-alive", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "x-forwarded-for",
         "forwarded", "accept-encoding"}
HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "content-length", "content-encoding"}
LOG_LOCK = threading.Lock()


def credential(provider: str) -> dict:
    if provider == "anthropic":
        if os.environ.get("ANTHROPIC_API_KEY"):
            return {"x-api-key": os.environ["ANTHROPIC_API_KEY"]}
        if os.environ.get("CLAUDE_CODE_OAUTH_TOKEN"):
            return {"authorization": "Bearer " + os.environ["CLAUDE_CODE_OAUTH_TOKEN"]}
    if provider == "openai" and os.environ.get("OPENAI_API_KEY"):
        return {"authorization": "Bearer " + os.environ["OPENAI_API_KEY"]}
    raise SystemExit(f"key_proxy: no credential for {provider} in the proxy's environment")


PROVIDER = os.environ.get("VAPT_PROXY_PROVIDER", "anthropic")
if PROVIDER not in PROVIDERS:
    raise SystemExit(f"key_proxy: unknown provider {PROVIDER!r}")
UPSTREAM = urllib.parse.urlparse(os.environ.get("VAPT_PROXY_UPSTREAM") or PROVIDERS[PROVIDER]["upstream"])
if UPSTREAM.scheme != "https" and os.environ.get("VAPT_PROXY_ALLOW_INSECURE") != "1":
    raise SystemExit("key_proxy: the upstream must be https")
MAX_BODY = int(os.environ.get("VAPT_PROXY_MAX_BODY", str(32 * 1024 * 1024)))
CRED = credential(PROVIDER)
LOG = os.environ.get("VAPT_PROXY_LOG", "/log/proxy.jsonl")


def log(rec: dict) -> None:
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with LOG_LOCK:
        try:
            with open(LOG, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass
    print(json.dumps(rec), file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vapt-key-proxy"

    def log_message(self, *a):  # quiet: we write our own log
        pass

    def deny(self, code: int, why: str) -> None:
        body = json.dumps({"error": {"type": "vapt_sealed_proxy", "message": why}}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        log({"method": self.command, "path": urllib.parse.urlparse(self.path).path, "status": code, "blocked": why})

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def do_PUT(self):
        self.deny(405, "method not allowed in sealed mode")

    do_DELETE = do_PATCH = do_PUT

    def do_CONNECT(self):
        self.deny(405, "tunnelling is not allowed in sealed mode")

    def forward(self):
        t0 = time.time()
        u = urllib.parse.urlparse(self.path)
        if u.scheme or u.netloc:  # absolute-form request: someone is trying to use us as a general proxy
            return self.deny(403, "only the configured AI service can be reached")
        path = u.path
        if not any(path == p or path.startswith(p + "/") or path.startswith(p + "?") for p in PROVIDERS[PROVIDER]["paths"]):
            return self.deny(403, f"path {path} is not an allowed {PROVIDER} API path")
        length = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            return self.deny(411, "chunked request bodies are not accepted")
        if length > MAX_BODY:
            return self.deny(413, f"request body over {MAX_BODY} bytes")
        body = self.rfile.read(length) if length else b""
        headers = {k: v for k, v in self.headers.items() if k.lower() not in STRIP}
        headers.update(CRED)
        headers["Host"] = UPSTREAM.netloc
        if body or self.command == "POST":
            headers["Content-Length"] = str(len(body))
        conn_cls = http.client.HTTPSConnection if UPSTREAM.scheme == "https" else http.client.HTTPConnection
        kw = {"context": ssl.create_default_context()} if UPSTREAM.scheme == "https" else {}
        conn = conn_cls(UPSTREAM.hostname, UPSTREAM.port, timeout=600, **kw)
        target = (UPSTREAM.path.rstrip("/") + path) + (f"?{u.query}" if u.query else "")
        try:
            conn.request(self.command, target, body=body or None, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as e:
            return self.deny(502, f"upstream unreachable: {type(e).__name__}")
        self.send_response(resp.status, resp.reason)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "set-cookie":
                self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        sent = 0
        try:
            while True:
                chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                if not chunk:
                    break
                sent += len(chunk)
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            conn.close()
        log({"method": self.command, "path": path, "status": resp.status, "bytes_in": len(body), "bytes_out": sent,
             "ms": int((time.time() - t0) * 1000)})


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    port = int(os.environ.get("VAPT_PROXY_PORT", "8080"))
    log({"event": "start", "provider": PROVIDER, "upstream": f"{UPSTREAM.scheme}://{UPSTREAM.netloc}"})
    Server(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
