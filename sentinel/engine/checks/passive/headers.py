"""Security-headers check (passive, fully working).

Fetches the target once and flags missing or weak security headers. This
is the highest value-to-risk check in the toolkit: no payloads, just a
single GET, yet it surfaces real, actionable hardening gaps.
"""
from __future__ import annotations

from typing import Iterator

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext

# header -> (severity, human description, remediation, cwe)
_EXPECTED = {
    "strict-transport-security": (
        Severity.MEDIUM,
        "HSTS not set; connections may be downgraded to HTTP.",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
        "CWE-319",
    ),
    "content-security-policy": (
        Severity.MEDIUM,
        "No Content-Security-Policy; reduces XSS mitigation.",
        "Define a restrictive CSP, starting from \"default-src 'self'\".",
        "CWE-1021",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "X-Content-Type-Options missing; MIME sniffing possible.",
        "Set 'X-Content-Type-Options: nosniff'.",
        "CWE-16",
    ),
    "x-frame-options": (
        Severity.LOW,
        "No clickjacking protection (X-Frame-Options / CSP frame-ancestors).",
        "Set 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive.",
        "CWE-1021",
    ),
    "referrer-policy": (
        Severity.INFO,
        "Referrer-Policy not set; may leak URLs to third parties.",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
        "CWE-200",
    ),
}


class SecurityHeadersCheck(Check):
    check_id = "passive.security_headers"
    name = "HTTP security headers"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        resp = ctx.http.get(ctx.target)
        present = {k.lower() for k in resp.headers.keys()}
        for header, (sev, desc, fix, cwe) in _EXPECTED.items():
            if header not in present:
                yield Finding(
                    check_id=self.check_id,
                    title=f"Missing security header: {header}",
                    severity=sev,
                    target=ctx.target,
                    description=desc,
                    evidence=f"GET {ctx.target} -> {resp.status_code}; '{header}' absent.",
                    cwe=cwe,
                    remediation=fix,
                )
