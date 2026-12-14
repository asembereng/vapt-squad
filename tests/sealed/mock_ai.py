#!/usr/bin/env python3
"""A stand-in for the Anthropic and OpenAI APIs, for testing sealed mode without a real key.

It answers /v1/messages (streaming or not) with a short canned reply, records every request's method, path and
the credential headers it received to /log/mock-requests.jsonl, and fails the request (HTTP 401) when the
credential is not the expected test value, so a placeholder that leaks through the proxy is caught.

  MOCK_EXPECT_KEY      the value the proxy must inject (x-api-key, or the Bearer token)
Standard library only.
"""
import http.server
import json
import os
import socketserver

EXPECT = os.environ.get("MOCK_EXPECT_KEY", "")
LOG = os.environ.get("MOCK_LOG", "/log/mock-requests.jsonl")
TEXT = "SEALED-MOCK-REPLY: hello from the mock AI service"


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _cred(self):
        if self.headers.get("x-api-key"):
            return self.headers["x-api-key"]
        auth = self.headers.get("authorization", "")
        return auth[7:] if auth.lower().startswith("bearer ") else ""

    def _send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        cred = self._cred()
        rec = {"method": self.command, "path": self.path, "cred_ok": cred == EXPECT,
               "placeholder_seen": "placeholder" in cred, "headers": sorted(k.lower() for k in self.headers.keys())}
        with open(LOG, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        if cred != EXPECT:
            return self._send(401, {"type": "error", "error": {"type": "authentication_error", "message": "mock: wrong key"}})
        path = self.path.split("?")[0]
        if path.endswith("/count_tokens"):
            return self._send(200, {"input_tokens": 10})
        if path == "/v1/messages":
            try:
                req = json.loads(raw or b"{}")
            except ValueError:
                req = {}
            model = req.get("model", "mock")
            if not req.get("stream"):
                return self._send(200, {"id": "msg_mock", "type": "message", "role": "assistant", "model": model,
                                        "content": [{"type": "text", "text": TEXT}], "stop_reason": "end_turn",
                                        "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 12}})
            events = [
                ("message_start", {"type": "message_start", "message": {"id": "msg_mock", "type": "message", "role": "assistant",
                 "model": model, "content": [], "stop_reason": None, "stop_sequence": None,
                 "usage": {"input_tokens": 10, "output_tokens": 1}}}),
                ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": TEXT}}),
                ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                 "usage": {"output_tokens": 12}}),
                ("message_stop", {"type": "message_stop"}),
            ]
            body = "".join(f"event: {e}\ndata: {json.dumps(d)}\n\n" for e, d in events).encode()
            return self._send(200, body, "text/event-stream")
        if path.startswith("/v1/models"):
            return self._send(200, {"data": [{"id": "mock-model", "type": "model"}], "has_more": False})
        return self._send(200, {})

    do_GET = do_POST = handle_any


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", int(os.environ.get("MOCK_PORT", "9000"))), H).serve_forever()
