"""SSRF detection (active). DETECTION ONLY, via out-of-band callback.

For parameters that look like they carry URLs/hosts, injects a unique
callback URL pointing at a :class:`Collaborator` the operator controls.
If the collaborator receives a request for that token, the *target
server* made an attacker-controlled outbound request = SSRF.

Only runs when a collaborator is configured. Marked ``destructive`` so the
orchestrator gates it to non-production environments unless explicitly
allowed — coaxing a server into outbound requests can touch internal
systems.
"""
from __future__ import annotations

import re
import secrets
import time
from typing import Iterator, Optional

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.active._surface import InjectionPoint, injection_points, send
from sentinel.engine.checks.base import Check, CheckContext
from sentinel.engine.oast import Collaborator

# Parameter names that commonly carry a URL/host (SSRF candidates).
_URLISH = re.compile(
    r"(url|uri|link|src|dest|destination|redirect|redir|return|next|"
    r"host|domain|site|path|file|feed|callback|webhook|image|img|load|fetch|proxy)",
    re.I,
)


class SSRFCheck(Check):
    check_id = "active.ssrf"
    name = "Server-side request forgery"
    #: Involves coaxing the server into outbound requests; gate to
    #: non-production unless explicitly allowed.
    destructive = True

    def __init__(self, collaborator: Optional[Collaborator] = None, *, settle_seconds: float = 1.0):
        self.collaborator = collaborator
        self.settle_seconds = settle_seconds

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        if self.collaborator is None:
            ctx.audit.record(
                "check.skipped", check_id=self.check_id,
                reason="no OAST collaborator configured", target=ctx.target,
            )
            return

        candidates = [p for p in injection_points(ctx) if self._is_urlish(p)]
        pending: list[tuple[InjectionPoint, str]] = []
        for point in candidates:
            token = "ssrf" + secrets.token_hex(5)
            send(ctx, point, self.collaborator.callback_url(token))
            pending.append((point, token))

        # Give the target a moment to perform any outbound fetch.
        if pending:
            time.sleep(self.settle_seconds)

        for point, token in pending:
            if self.collaborator.received(token):
                yield self._finding(point, token)

    @staticmethod
    def _is_urlish(point: InjectionPoint) -> bool:
        if _URLISH.search(point.name):
            return True
        val = point.baseline_value()
        return val.startswith("http://") or val.startswith("https://")

    def _finding(self, point: InjectionPoint, token: str) -> Finding:
        where = f"{point.method} {point.url} (param '{point.name}')"
        return Finding(
            check_id=self.check_id,
            title=f"SSRF via parameter '{point.name}'",
            severity=Severity.HIGH,
            target=where,
            description="The server fetched an attacker-controlled URL (confirmed "
                        "out-of-band), allowing requests to internal or unintended hosts.",
            evidence=f"Collaborator received callback for token {token} after injecting "
                     f"its URL into '{point.name}'.",
            cwe="CWE-918",
            cvss=8.6,
            remediation="Allowlist outbound destinations; block link-local/metadata ranges "
                        "(169.254.169.254, 127.0.0.0/8, RFC1918); never fetch raw user URLs.",
        )
