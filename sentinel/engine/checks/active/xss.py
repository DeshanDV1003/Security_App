"""Reflected-XSS detection (active). DETECTION ONLY.

For each discovered parameter, injects a unique, inert marker wrapped in
HTML-significant characters and checks whether it is reflected UNescaped
in the response. A marker that survives with its angle brackets / quotes
intact indicates the input is not being output-encoded — i.e. reflected
XSS. No real script execution is attempted; the payload uses a benign
non-executing tag so even a human reviewing traffic sees nothing harmful.
"""
from __future__ import annotations

import secrets
from typing import Iterator

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.active._surface import InjectionPoint, injection_points, send
from sentinel.engine.checks.base import Check, CheckContext


class XSSCheck(Check):
    check_id = "active.xss"
    name = "Reflected cross-site scripting"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        for point in injection_points(ctx):
            finding = self._test_point(ctx, point)
            if finding is not None:
                yield finding

    def _test_point(self, ctx: CheckContext, point: InjectionPoint) -> Finding | None:
        token = "sntl" + secrets.token_hex(4)
        # Distinct markers for three reflection contexts.
        html_ctx = f'"><svg/data-{token}>'      # breaks out into HTML
        attr_ctx = f'" data-{token}="x'          # breaks out of an attribute value
        payload = html_ctx + attr_ctx

        probe = send(ctx, point, payload)
        if probe is None:
            return None
        body = probe.body

        # Reflected unescaped if the raw dangerous substrings survive.
        if f"<svg/data-{token}>" in body:
            return self._finding(
                point, "HTML context",
                f"Marker reflected unescaped in HTML: `<svg/data-{token}>` present in response.",
            )
        if f'data-{token}="x' in body and f"&lt;svg/data-{token}" not in body:
            return self._finding(
                point, "attribute context",
                f"Marker broke out of an attribute: `data-{token}=\"x` present in response.",
            )
        return None

    def _finding(self, point: InjectionPoint, where_ctx: str, evidence: str) -> Finding:
        where = f"{point.method} {point.url} (param '{point.name}')"
        return Finding(
            check_id=self.check_id,
            title=f"Reflected XSS ({where_ctx}) in parameter '{point.name}'",
            severity=Severity.HIGH,
            target=where,
            description="User input is reflected into the page without context-appropriate "
                        "output encoding, allowing script injection in a victim's browser.",
            evidence=evidence,
            cwe="CWE-79",
            cvss=6.1,
            remediation="Apply context-aware output encoding (HTML, attribute, JS, URL). "
                        "Add a strict Content-Security-Policy as defense in depth.",
        )
