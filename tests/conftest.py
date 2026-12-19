"""Shared test fixtures/helpers."""
from datetime import datetime, timezone

import httpx

from sentinel.core.audit import AuditLog
from sentinel.core.models import Asset, Environment, Ownership, OwnershipMethod
from sentinel.core.scope_guard import ScopeGuard
from sentinel.engine.checks.base import CheckContext
from sentinel.engine.http_client import ScopedHTTPClient

HOST = "staging.example.com"
BASE = f"https://{HOST}"


def verified_asset(name: str = "t", hosts=(HOST,), cidrs=()) -> Asset:
    return Asset(
        name=name, hosts=list(hosts), cidrs=list(cidrs),
        ownership=Ownership(method=OwnershipMethod.MANUAL, verified=True,
                            verified_at=datetime.now(timezone.utc)),
        environment=Environment.STAGING,
    )


def make_ctx(handler, surface, tmp_path, *, target=BASE):
    guard = ScopeGuard([verified_asset()])
    audit = AuditLog(tmp_path / "audit.jsonl")
    http = ScopedHTTPClient(guard, audit, transport=httpx.MockTransport(handler))
    ctx = CheckContext(http=http, target=target, asset=verified_asset(), audit=audit, surface=surface)
    return ctx, http
