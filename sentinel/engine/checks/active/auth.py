"""Authentication / session-handling checks (active).

Tests the operator's OWN login flow with credentials they control. Looks
for common session weaknesses WITHOUT brute-forcing or spraying:

* Login submitted over plaintext HTTP.
* Session identifier not rotated after login (session fixation).
* Session cookie missing Secure / HttpOnly / SameSite after login.

If no auth config is supplied the check is skipped cleanly.
"""
from __future__ import annotations

import re
from http.cookies import SimpleCookie
from typing import Iterator, Optional

from sentinel.core.models import AuthConfig, Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext

# Heuristic for the name of a session cookie.
_SESSION_COOKIE = re.compile(r"(session|sess|sid|auth|jwt|token)", re.I)


class AuthCheck(Check):
    check_id = "active.auth"
    name = "Authentication & session handling"
    destructive = False

    def __init__(self, auth: Optional[AuthConfig] = None):
        self.auth = auth

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        if not self.auth or not self.auth.enabled:
            ctx.audit.record("check.skipped", check_id=self.check_id,
                             reason="auth not configured/enabled", target=ctx.target)
            return
        if not (self.auth.login_url and self.auth.username and self.auth.password):
            ctx.audit.record("check.skipped", check_id=self.check_id,
                             reason="missing login_url/credentials", target=ctx.target)
            return

        # (1) Login over HTTP
        if self.auth.login_url.lower().startswith("http://"):
            yield Finding(
                check_id=self.check_id,
                title="Login submitted over plaintext HTTP",
                severity=Severity.HIGH,
                target=self.auth.login_url,
                description="Credentials are transmitted without TLS and can be intercepted.",
                evidence=f"login_url: {self.auth.login_url}",
                cwe="CWE-319", cvss=7.4,
                remediation="Serve the login endpoint only over HTTPS and redirect HTTP.",
            )

        # Capture a pre-login session id, then log in.
        pre = self._session_id(self._get_set_cookies(ctx, self.auth.login_url))
        post_cookies = self._login(ctx)
        if post_cookies is None:
            ctx.audit.record("check.error", check_id=self.check_id, error="login request failed")
            return
        post = self._session_id(post_cookies)

        # (2) Session fixation — id unchanged across authentication.
        if pre and post and pre == post:
            yield Finding(
                check_id=self.check_id,
                title="Session ID not rotated after login (session fixation)",
                severity=Severity.HIGH,
                target=self.auth.login_url,
                description="The session identifier is unchanged across authentication, "
                            "enabling session fixation.",
                evidence=f"Session id before and after login matched ({pre[:8]}…).",
                cwe="CWE-384", cvss=7.5,
                remediation="Issue a fresh session identifier upon successful authentication.",
            )

        # (3) Post-login cookie flags.
        for raw in post_cookies:
            if not _SESSION_COOKIE.search(raw.split("=", 1)[0]):
                continue
            low = raw.lower()
            missing = [f for f in ("secure", "httponly") if f not in low]
            if "samesite" not in low:
                missing.append("samesite")
            if missing:
                yield Finding(
                    check_id=self.check_id,
                    title=f"Session cookie missing flags after login: {', '.join(missing)}",
                    severity=Severity.MEDIUM,
                    target=self.auth.login_url,
                    description="The authenticated session cookie lacks protective flags, "
                                "exposing it to theft or cross-site use.",
                    evidence=f"Set-Cookie: {raw[:120]}",
                    cwe="CWE-614", cvss=5.3,
                    remediation="Set Secure, HttpOnly and SameSite on the session cookie.",
                )

    # ── helpers ───────────────────────────────────────────────────
    def _get_set_cookies(self, ctx: CheckContext, url: str) -> list[str]:
        try:
            resp = ctx.http.get(url)
        except Exception:  # noqa: BLE001
            return []
        return list(resp.headers.get_list("set-cookie"))

    def _login(self, ctx: CheckContext) -> Optional[list[str]]:
        data = {
            self.auth.username_field: self.auth.username,
            self.auth.password_field: self.auth.password,
        }
        try:
            resp = ctx.http.post(self.auth.login_url, data=data)
        except Exception:  # noqa: BLE001
            return None
        return list(resp.headers.get_list("set-cookie"))

    @staticmethod
    def _session_id(set_cookies: list[str]) -> Optional[str]:
        for raw in set_cookies:
            jar = SimpleCookie()
            jar.load(raw)
            for name, morsel in jar.items():
                if _SESSION_COOKIE.search(name):
                    return morsel.value
        return None
