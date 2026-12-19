"""Tests for the reflected-XSS check."""
import html
from urllib.parse import parse_qs

import httpx

from conftest import BASE, make_ctx
from sentinel.engine.checks.active.xss import XSSCheck
from sentinel.engine.discovery.crawler import CrawlResult


def _surface():
    return CrawlResult(pages=[f"{BASE}/search?q=test"])


def test_reflected_unescaped_detected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode()).get("q", [""])[0]
        return httpx.Response(200, text=f"<html>results for {q}</html>")  # reflected raw

    ctx, http = make_ctx(handler, _surface(), tmp_path)
    findings = list(XSSCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert findings[0].cwe == "CWE-79"


def test_escaped_output_safe(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        q = parse_qs(request.url.query.decode()).get("q", [""])[0]
        return httpx.Response(200, text=f"<html>results for {html.escape(q)}</html>")  # encoded

    ctx, http = make_ctx(handler, _surface(), tmp_path)
    findings = list(XSSCheck().run(ctx))
    http.close()
    assert findings == []
