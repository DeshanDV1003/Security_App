"""CSRF-protection posture check (active, low-intrusion).

For each state-changing (POST) form discovered by the crawler, checks
whether the application exposes an anti-CSRF defense:

* a hidden anti-CSRF token field in the form, and/or
* a session cookie with ``SameSite=Lax|Strict``.

A POST form with neither is reported. This check does NOT submit any
forged request — it inspects the protection posture only.
"""
from __future__ import annotations

import re
from typing import Iterator

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext

# Common anti-CSRF field names across frameworks.
_TOKEN_NAMES = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|csrfmiddlewaretoken|"
    r"__requestverificationtoken|nonce)",
    re.I,
)


class CSRFCheck(Check):
    check_id = "active.csrf"
    name = "Cross-site request forgery protection"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        if ctx.surface is None:
            return
        samesite = self._session_has_samesite(ctx)
        for form in ctx.surface.forms:
            if form.method.upper() != "POST":
                continue
            has_token = any(_TOKEN_NAMES.search(name or "") for name in form.inputs)
            if not has_token and not samesite:
                yield Finding(
                    check_id=self.check_id,
                    title="State-changing form lacks CSRF protection",
                    severity=Severity.MEDIUM,
                    target=form.action,
                    description="A POST form exposes no anti-CSRF token and the session "
                                "cookie does not set SameSite, so a cross-site request "
                                "could be forged against an authenticated user.",
                    evidence=f"Form action: {form.action}; fields: {', '.join(form.inputs) or '(none)'}; "
                             f"session SameSite: {'present' if samesite else 'absent'}.",
                    cwe="CWE-352",
                    cvss=6.5,
                    remediation="Add per-session anti-CSRF tokens to state-changing forms and "
                                "set SameSite=Lax or Strict on session cookies.",
                )

    def _session_has_samesite(self, ctx: CheckContext) -> bool:
        try:
            resp = ctx.http.get(ctx.target)
        except Exception:  # noqa: BLE001
            return False
        for raw in resp.headers.get_list("set-cookie"):
            if "samesite" in raw.lower():
                return True
        return False
