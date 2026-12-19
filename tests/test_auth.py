"""Tests for the auth / session-handling check."""
import httpx

from conftest import BASE, make_ctx
from sentinel.core.models import AuthConfig
from sentinel.engine.checks.active.auth import AuthCheck


def _auth(login_url=f"{BASE}/login"):
    return AuthConfig(enabled=True, login_url=login_url, username="tester", password="pw")


def test_session_fixation_detected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        # Same session id on GET and after POST login -> fixation.
        return httpx.Response(200, headers={"set-cookie": "sessionid=FIXED123; HttpOnly; Secure; SameSite=Lax"})

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(AuthCheck(_auth()).run(ctx))
    http.close()
    titles = [f.title for f in findings]
    assert any("session fixation" in t.lower() for t in titles)


def test_missing_cookie_flags_detected(tmp_path):
    state = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        state["n"] += 1
        # rotate id so no fixation; but cookie lacks flags.
        return httpx.Response(200, headers={"set-cookie": f"sessionid=val{state['n']}"})

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(AuthCheck(_auth()).run(ctx))
    http.close()
    assert any("missing flags" in f.title.lower() for f in findings)


def test_http_login_flagged(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"set-cookie": "sessionid=x1; Secure; HttpOnly; SameSite=Lax"})

    # Register the http host as in-scope by using an http target.
    ctx, http = make_ctx(handler, None, tmp_path, target="http://staging.example.com/")
    findings = list(AuthCheck(_auth(login_url="http://staging.example.com/login")).run(ctx))
    http.close()
    assert any("plaintext http" in f.title.lower() for f in findings)


def test_disabled_auth_skipped(tmp_path):
    def handler(request):
        return httpx.Response(200)

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(AuthCheck(AuthConfig(enabled=False)).run(ctx))
    http.close()
    assert findings == []
