"""Tests for the CSRF posture check."""
import httpx

from conftest import BASE, make_ctx
from sentinel.engine.checks.active.csrf import CSRFCheck
from sentinel.engine.discovery.crawler import CrawlResult, Form


def _no_cookie_handler(request):
    return httpx.Response(200, text="<html></html>")


def test_unprotected_post_form_flagged(tmp_path):
    surface = CrawlResult(forms=[Form(action=f"{BASE}/transfer", method="POST", inputs=["amount", "to"])])
    ctx, http = make_ctx(_no_cookie_handler, surface, tmp_path)
    findings = list(CSRFCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-352"


def test_form_with_token_not_flagged(tmp_path):
    surface = CrawlResult(forms=[Form(action=f"{BASE}/transfer", method="POST",
                                      inputs=["amount", "to", "csrf_token"])])
    ctx, http = make_ctx(_no_cookie_handler, surface, tmp_path)
    findings = list(CSRFCheck().run(ctx))
    http.close()
    assert findings == []


def test_samesite_cookie_mitigates(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"set-cookie": "session=abc; SameSite=Lax"}, text="<html></html>")

    surface = CrawlResult(forms=[Form(action=f"{BASE}/transfer", method="POST", inputs=["amount"])])
    ctx, http = make_ctx(handler, surface, tmp_path)
    findings = list(CSRFCheck().run(ctx))
    http.close()
    assert findings == []


def test_get_form_ignored(tmp_path):
    surface = CrawlResult(forms=[Form(action=f"{BASE}/search", method="GET", inputs=["q"])])
    ctx, http = make_ctx(_no_cookie_handler, surface, tmp_path)
    findings = list(CSRFCheck().run(ctx))
    http.close()
    assert findings == []
