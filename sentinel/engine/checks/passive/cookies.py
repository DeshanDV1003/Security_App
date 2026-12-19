"""Cookie-flags check (passive, working).

Inspects Set-Cookie headers for Secure / HttpOnly / SameSite flags.
"""
from __future__ import annotations

from typing import Iterator

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext


class CookieFlagsCheck(Check):
    check_id = "passive.cookies"
    name = "Cookie security flags"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        resp = ctx.http.get(ctx.target)
        for raw in resp.headers.get_list("set-cookie"):
            name = raw.split("=", 1)[0].strip()
            low = raw.lower()
            missing = [f for f in ("secure", "httponly") if f not in low]
            if "samesite" not in low:
                missing.append("samesite")
            if missing:
                yield Finding(
                    check_id=self.check_id,
                    title=f"Cookie '{name}' missing flags: {', '.join(missing)}",
                    severity=Severity.LOW if "secure" not in missing else Severity.MEDIUM,
                    target=ctx.target,
                    description="Session cookies without Secure/HttpOnly/SameSite are "
                                "exposed to interception, theft via XSS, or CSRF.",
                    evidence=f"Set-Cookie: {raw[:120]}",
                    cwe="CWE-614",
                    remediation="Set Secure, HttpOnly, and SameSite=Lax/Strict on cookies.",
                )
