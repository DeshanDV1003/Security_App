"""A deliberately vulnerable demo app — FOR TESTING SENTINEL ONLY.

Binds to 127.0.0.1 so it is reachable only from this machine. It fakes a
handful of classic web vulnerabilities so Sentinel's checks have
something real to find end-to-end. Do NOT expose this to a network.

Vulnerabilities on purpose:
* /item?id=     -> error-based SQL injection (echoes a DB error on `'`)
* /search?q=    -> reflected XSS (echoes input unescaped)
* /transfer     -> POST form with NO anti-CSRF token
* /proxy?url=   -> SSRF (server fetches the supplied URL)
* /login        -> session cookie with no flags; session id never rotates
* (no security headers anywhere)
"""
from __future__ import annotations

import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

FIXED_SESSION = "sessionid=STATIC-DOES-NOT-ROTATE"  # fixation + no flags


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send(self, body: str, status: int = 200, extra_headers: dict | None = None):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)

        if path == "/":
            self._send(
                "<html><body><h1>Demo</h1>"
                '<a href="/item?id=1">item</a> '
                '<a href="/search?q=hello">search</a> '
                '<a href="/proxy?url=http://example.com">proxy</a> '
                '<a href="/login">login</a>'
                '<form action="/transfer" method="post">'
                '<input name="amount"><input name="to">'
                '<button>send</button></form>'
                "</body></html>",
                extra_headers={"Set-Cookie": "prefs=darkmode"},  # no Secure/HttpOnly/SameSite
            )
        elif path == "/item":
            v = (qs.get("id") or [""])[0]
            if "'" in v:  # simulate unsanitized SQL
                self._send("You have an error in your SQL syntax near '''", status=500)
            else:
                self._send(f"<html>item {v} — a product with a long description</html>")
        elif path == "/search":
            q = (qs.get("q") or [""])[0]
            self._send(f"<html><body>results for {q}</body></html>")  # reflected raw
        elif path == "/proxy":
            url = (qs.get("url") or [""])[0]
            fetched = ""
            if url.startswith("http://") or url.startswith("https://"):
                try:  # SSRF: fetch whatever the user supplied
                    fetched = urllib.request.urlopen(url, timeout=3).read()[:0].decode()
                except Exception:
                    fetched = ""
            self._send(f"<html>proxied {url} {fetched}</html>")
        elif path == "/login":
            self._send("<html><form method=post><input name=username>"
                       "<input name=password type=password></form></html>",
                       extra_headers={"Set-Cookie": FIXED_SESSION})
        else:
            self._send("<html>not found</html>", status=404)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", 0))
        _ = self.rfile.read(length)
        parsed = urlparse(self.path)
        if parsed.path == "/login":
            # session id never rotates after login -> fixation; no flags
            self._send("<html>logged in</html>", extra_headers={"Set-Cookie": FIXED_SESSION})
        elif parsed.path == "/transfer":
            self._send("<html>transferred</html>")
        else:
            self._send("<html>ok</html>")


def serve(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    return httpd


if __name__ == "__main__":
    srv = serve(port=8009)
    print(f"Vulnerable demo app on http://{srv.server_address[0]}:{srv.server_address[1]}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
