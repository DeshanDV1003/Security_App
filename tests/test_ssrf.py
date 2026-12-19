"""Tests for the SSRF check using a real local OAST collaborator.

The mock app simulates a vulnerable server: when given a ``url`` param it
performs a real outbound fetch of that URL — which hits the collaborator.
"""
import urllib.request

import httpx

from conftest import BASE, make_ctx
from sentinel.engine.checks.active.ssrf import SSRFCheck
from sentinel.engine.discovery.crawler import CrawlResult
from sentinel.engine.oast import Collaborator


def _surface():
    return CrawlResult(pages=[f"{BASE}/proxy?url=http://seed.example"])


def test_ssrf_detected_via_callback(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        url = dict(request.url.params).get("url", "")
        if url.startswith("http://127.0.0.1"):
            try:  # vulnerable: server fetches attacker-controlled URL
                urllib.request.urlopen(url, timeout=3).read()
            except Exception:
                pass
        return httpx.Response(200, text="ok")

    with Collaborator() as collab:
        ctx, http = make_ctx(handler, _surface(), tmp_path)
        findings = list(SSRFCheck(collaborator=collab, settle_seconds=0.6).run(ctx))
        http.close()
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-918"


def test_no_callback_no_finding(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="ok")  # server ignores the url param

    with Collaborator() as collab:
        ctx, http = make_ctx(handler, _surface(), tmp_path)
        findings = list(SSRFCheck(collaborator=collab, settle_seconds=0.4).run(ctx))
        http.close()
    assert findings == []


def test_skipped_without_collaborator(tmp_path):
    def handler(request):
        return httpx.Response(200)

    ctx, http = make_ctx(handler, _surface(), tmp_path)
    findings = list(SSRFCheck(collaborator=None).run(ctx))
    http.close()
    assert findings == []
