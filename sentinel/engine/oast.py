"""Out-of-band application security testing (OAST) collaborator.

A tiny local HTTP listener used to confirm blind SSRF: the scanner injects
a unique callback URL into a parameter; if the *target server* fetches it,
this listener records the token, proving the server made an
attacker-controlled outbound request.

For a real engagement you would run a collaborator the target can reach
(a host/VM you control). For local testing it binds to 127.0.0.1 and the
scanned app — also local — can reach it. The listener never executes
anything; it only records which tokens were seen.
"""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer


class Collaborator:
    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._hits: set[str] = set()
        self._lock = threading.Lock()

        collaborator = self

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                token = self.path.strip("/").split("/")[0].split("?")[0]
                if token:
                    with collaborator._lock:
                        collaborator._hits.add(token)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args):  # silence default logging
                pass

        self._server = HTTPServer((host, port), _Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "Collaborator":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def callback_url(self, token: str) -> str:
        return f"{self.base_url}/{token}"

    def received(self, token: str) -> bool:
        with self._lock:
            return token in self._hits
