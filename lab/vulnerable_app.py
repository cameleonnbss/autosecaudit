#!/usr/bin/env python3
"""Intentionally vulnerable lab app — for practising with AutoSecAudit.

Everything here is deliberate: reflected XSS, broken object-level
authorization (IDOR) on /api/users/<id>, an unprotected /admin, missing
security headers and a weak demo login. It binds to 127.0.0.1 only so it can
never be reached from another machine.

Run:
    python3 lab/vulnerable_app.py
    # then, in another terminal:
    python3 autosecaudit.py --authorize http://127.0.0.1:8081 \
        --operator "me" --attest "This is my local lab, I own it"
    python3 autosecaudit.py http://127.0.0.1:8081 --mode standard --yes \
        --require-proof --ownership-token autosecaudit-verify-lab-local-0001

Never deploy this file anywhere reachable.
"""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8081
# Published at /.well-known/autosecaudit-verification.txt so the lab can
# also exercise the proof-of-ownership gate.
OWNERSHIP_TOKEN = "autosecaudit-verify-lab-local-0001"

USERS = {
    1: {"id": 1, "name": "Alice Martin", "email": "alice@lab.test",
        "role": "user", "iban": "FR7612345678901234567890123"},
    2: {"id": 2, "name": "Bob Durand", "email": "bob@lab.test",
        "role": "user", "iban": "FR7698765432109876543210987"},
    3: {"id": 3, "name": "Chloé Petit", "email": "chloe@lab.test",
        "role": "admin", "iban": "FR7611112222333344445555666"},
    4: {"id": 4, "name": "Dan Moreau", "email": "dan@lab.test",
        "role": "user", "iban": "FR7677778888999900001111222"},
}

INDEX = """<!doctype html><html><head><title>Lab Shop</title></head><body>
<h1>Lab Shop</h1>
<form action="/search" method="get">
  <input name="q" placeholder="search products">
  <button>Search</button>
</form>
<ul>
  <li><a href="/api/users/1">/api/users/1</a></li>
  <li><a href="/login">/login</a></li>
  <li><a href="/admin">/admin</a></li>
</ul>
</body></html>"""

LOGIN = """<!doctype html><html><body>
<h1>Sign in</h1>
<form action="/login" method="post">
  <input name="username"><input name="password" type="password">
  <button>Sign in</button>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "LabServer/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status: int, body: str, ctype: str = "text/html",
              extra: dict | None = None) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(raw)

    # ------------------------------------------------------------------ GET
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            self._send(200, INDEX)
        elif path == "/search":
            # reflected XSS: the query is echoed without escaping
            query = parse_qs(parsed.query).get("q", [""])[0]
            self._send(200, f"<html><body><h1>Results for {query}</h1>"
                            "<p>No product matched.</p></body></html>")
        elif re.fullmatch(r"/api/users/\d+", path):
            user_id = int(path.rsplit("/", 1)[-1])
            # IDOR / BOLA: no session check, any id returns another user
            user = USERS.get(user_id)
            if user is None:
                self._send(404, json.dumps({"error": "not found"}),
                           "application/json")
                return
            self._send(200, json.dumps(user), "application/json")
        elif path == "/admin":
            # unprotected admin surface
            self._send(200, "<html><body><h1>Admin panel</h1>"
                            "<p>Users: 4 — Export CSV</p></body></html>")
        elif path == "/login":
            self._send(200, LOGIN)
        elif path == "/.well-known/autosecaudit-verification.txt":
            # proof-of-ownership artefact (read-only, like the real gate)
            self._send(200, OWNERSHIP_TOKEN, "text/plain")
        elif path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\n"
                            "Disallow: /api/\n", "text/plain")
        else:
            self._send(404, "<html><body>Not found</body></html>")

    # ----------------------------------------------------------------- POST
    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", 0))
        data = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
        if urlparse(self.path).path == "/login":
            user = (data.get("username") or [""])[0]
            password = (data.get("password") or [""])[0]
            if user == "admin" and password == "password123":
                self._send(302, "", extra={
                    "Location": "/admin",
                    "Set-Cookie": "session=lab-admin-token; Path=/",
                })
            else:
                self._send(200, "<html><body>Invalid credentials</body></html>")
        else:
            self._send(404, "not found", "text/plain")


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Vulnerable lab on http://{HOST}:{PORT} — loopback only, never deploy")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
