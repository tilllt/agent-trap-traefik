#!/usr/bin/env python3
"""Tiny origin app for the agent-trap Traefik plugin end-to-end test."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = {
    "/": (200, "ORIGIN HOME\n"),
    "/admin": (200, "ORIGIN ADMIN (real route)\n"),
    "/admin/login": (200, "ORIGIN ADMIN LOGIN\n"),
    "/healthz": (200, "healthy\n"),
    "/api/orders": (200, "ORIGIN ORDERS\n"),
}


class Handler(BaseHTTPRequestHandler):
    def _handle(self, send_body=True):
        path = self.path.split("?", 1)[0]
        status, body = ROUTES.get(path, (404, "origin 404\n"))
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Origin", "yes")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or "0")
        if n:
            self.rfile.read(n)
        self._handle()

    def do_HEAD(self):
        self._handle(send_body=False)

    def do_OPTIONS(self):
        self._handle()

    def log_message(self, fmt, *args):
        print("origin:", fmt % args, flush=True)


if __name__ == "__main__":
    host = os.environ.get("ORIGIN_HOST", "127.0.0.1")
    port = int(os.environ.get("ORIGIN_PORT", "18081"))
    print(f"origin listening on {host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
