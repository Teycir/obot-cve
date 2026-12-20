#!/usr/bin/env python3
"""Controlled listener for the OBT-SSRF-02 live reproduction.

Binds 100.64.0.1:18999 (RFC 6598 shared address space, added to lo):
  POST /mcp -> 401 JSON without WWW-Authenticate (triggers OAuth metadata discovery)
  any other method/path -> 500 with MARKER body

Logs every request to LOG_PATH (default /tmp/obot-live/listener.log).
"""
import datetime
import http.server
import os
import sys

MARKER = os.environ.get("MARKER", "OBT-SSRF-02-LIVE-INTERNAL-BODY-9d4e7c2a")
BIND = os.environ.get("BIND", "100.64.0.1")
PORT = int(os.environ.get("PORT", "18999"))
LOG_PATH = os.environ.get("LOG_PATH", "/tmp/obot-live/listener.log")


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _log(self, body=b""):
        with open(LOG_PATH, "ab") as f:
            ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
            f.write(f"[{ts}] {self.command} {self.path} from {self.client_address[0]}\n".encode())
            for k, v in self.headers.items():
                f.write(f"  {k}: {v}\n".encode())
            if body:
                f.write(b"  BODY: " + body + b"\n")

    def _handle(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n) if n else b""
        self._log(body)
        if self.command == "POST" and self.path.rstrip("/") == "/mcp":
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"error":"unauthorized"}')
            return
        self.send_response(500)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(MARKER.encode())

    do_GET = _handle
    do_POST = _handle


if __name__ == "__main__":
    http.server.HTTPServer((BIND, PORT), Handler).serve_forever()
