"""Tests for the SQLi detection check against mock vulnerable apps.

Uses httpx.MockTransport so no real network traffic is sent. Each mock
simulates one injection behaviour (error / boolean / time) and we assert
the matching technique fires — and that a safe app yields nothing.
"""
import time
from datetime import datetime, timezone
from urllib.parse import parse_qs

import httpx
import pytest

from sentinel.core.audit import AuditLog
from sentinel.core.models import Asset, Environment, Ownership, OwnershipMethod
from sentinel.core.scope_guard import ScopeGuard
from sentinel.engine.checks.active.sqli import SQLiCheck
from sentinel.engine.checks.base import CheckContext
from sentinel.engine.discovery.crawler import CrawlResult, Form
from sentinel.engine.http_client import ScopedHTTPClient

HOST = "staging.example.com"
BASE = f"https://{HOST}"


def _asset():
    return Asset(
        name="t", hosts=[HOST],
        ownership=Ownership(method=OwnershipMethod.MANUAL, verified=True,
                            verified_at=datetime.now(timezone.utc)),
        environment=Environment.STAGING,
    )


def _ctx(handler, surface, tmp_path):
    guard = ScopeGuard([_asset()])
    audit = AuditLog(tmp_path / "audit.jsonl")
    http = ScopedHTTPClient(guard, audit, transport=httpx.MockTransport(handler))
    return CheckContext(http=http, target=BASE, asset=_asset(), audit=audit, surface=surface), http


def _get_surface():
    return CrawlResult(pages=[f"{BASE}/item?id=1"])


def _form_surface():
    return CrawlResult(forms=[Form(action=f"{BASE}/login", method="POST", inputs=["user"])])


# ── mock apps ──────────────────────────────────────────────────────
def test_error_based_detected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        val = parse_qs(request.url.query.decode()).get("id", [""])[0]
        if "'" in val:
            return httpx.Response(500, text="SQL syntax error near ''' at line 1")
        return httpx.Response(200, text="<html>item 1</html>")

    ctx, http = _ctx(handler, _get_surface(), tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert "error-based" in findings[0].title
    assert findings[0].cwe == "CWE-89"


def test_boolean_based_detected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        val = parse_qs(request.url.query.decode()).get("id", [""])[0]
        # TRUE-ish and baseline -> full row; FALSE -> empty result page.
        if "1'='2" in val:
            return httpx.Response(200, text="<html>no results</html>")
        return httpx.Response(200, text="<html>item 1 — a detailed product description here</html>")

    ctx, http = _ctx(handler, _get_surface(), tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert "boolean-based" in findings[0].title


def test_time_based_detected(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        val = parse_qs(request.url.query.decode()).get("id", [""])[0]
        if "SLEEP(" in val or "pg_sleep(" in val or "DBMS_PIPE" in val:
            time.sleep(3.1)
        return httpx.Response(200, text="<html>item 1</html>")

    ctx, http = _ctx(handler, _get_surface(), tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert "time-based" in findings[0].title


def test_safe_app_no_findings(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>always the same safe page</html>")

    ctx, http = _ctx(handler, _get_surface(), tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert findings == []


def test_post_form_injection(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content.decode()
        if "'" in parse_qs(body).get("user", [""])[0]:
            return httpx.Response(200, text="You have an error in your SQL syntax")
        return httpx.Response(200, text="<html>login form</html>")

    ctx, http = _ctx(handler, _form_surface(), tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert len(findings) == 1
    assert findings[0].target.startswith("POST ")


def test_no_surface_yields_nothing(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="whatever")

    ctx, http = _ctx(handler, None, tmp_path)
    findings = list(SQLiCheck().run(ctx))
    http.close()
    assert findings == []
