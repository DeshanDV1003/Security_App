"""Tests for the dependency-CVE check (offline built-in DB)."""
import httpx

from conftest import make_ctx
from sentinel.engine.checks.passive.dependencies import DependencyCVECheck


def test_vulnerable_version_flagged(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"server": "nginx/1.20.0"}, text="ok")

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(DependencyCVECheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert "CVE-2021-23017" in findings[0].title


def test_patched_version_not_flagged(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"server": "nginx/1.25.0"}, text="ok")

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(DependencyCVECheck().run(ctx))
    http.close()
    assert findings == []


def test_unknown_product_ignored(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"server": "cheroot/8.0.0"}, text="ok")

    ctx, http = make_ctx(handler, None, tmp_path)
    findings = list(DependencyCVECheck().run(ctx))
    http.close()
    assert findings == []
