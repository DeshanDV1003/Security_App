"""Scope-enforced HTTP client.

This is the ONLY component checks are allowed to send requests through.
It wraps httpx and performs three jobs before every request:

1. Clears the target with the :class:`ScopeGuard` (deny-by-default).
2. Re-checks every redirect hop so a crafted redirect cannot pull the
   scanner out of scope.
3. Writes an audit-log entry for each allowed and blocked request.

It also applies a simple per-host token-bucket rate limiter so scans
stay gentle on production.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

import httpx

from sentinel.core.audit import AuditLog
from sentinel.core.scope_guard import OutOfScopeError, ScopeGuard


@dataclass
class _Bucket:
    rate: float
    capacity: float
    tokens: float = field(default=0.0)
    last: float = field(default_factory=time.monotonic)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def take(self) -> None:
        with self.lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
            self.last = now
            if self.tokens < 1.0:
                sleep_for = (1.0 - self.tokens) / self.rate
                time.sleep(sleep_for)
                self.tokens = 0.0
            else:
                self.tokens -= 1.0


class ScopedHTTPClient:
    def __init__(
        self,
        guard: ScopeGuard,
        audit: AuditLog,
        *,
        rate_limit_rps: float = 5.0,
        timeout_s: float = 15.0,
        user_agent: str = "Sentinel/0.1 (authorized defensive scan)",
        transport: httpx.BaseTransport | None = None,
    ):
        self.guard = guard
        self.audit = audit
        self.rate = rate_limit_rps
        self._buckets: dict[str, _Bucket] = {}
        self._buckets_lock = threading.Lock()
        # follow_redirects=False so WE control each hop and re-check scope.
        # `transport` lets tests inject an httpx.MockTransport.
        self._client = httpx.Client(
            timeout=timeout_s,
            follow_redirects=False,
            headers={"User-Agent": user_agent},
            transport=transport,
        )

    # ── context manager ───────────────────────────────────────────
    def __enter__(self) -> "ScopedHTTPClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    # ── request ───────────────────────────────────────────────────
    def request(self, method: str, url: str, *, max_redirects: int = 5, **kw) -> httpx.Response:
        """Scope-checked request that manually, safely follows redirects."""
        current = url
        for _ in range(max_redirects + 1):
            decision = self.guard.check(current)
            if not decision.allowed:
                self.audit.request_blocked(current, decision.reason)
                raise OutOfScopeError(f"Blocked: {current} — {decision.reason}")

            self._throttle(current)
            self.audit.request_allowed(current, decision.matched_asset or "?", method)
            resp = self._client.request(method, current, **kw)

            if resp.is_redirect and "location" in resp.headers:
                current = str(resp.next_request.url) if resp.next_request else resp.headers["location"]
                continue
            return resp
        raise httpx.TooManyRedirects(f"Exceeded {max_redirects} redirects from {url}")

    def get(self, url: str, **kw) -> httpx.Response:
        return self.request("GET", url, **kw)

    def post(self, url: str, **kw) -> httpx.Response:
        return self.request("POST", url, **kw)

    # ── internals ─────────────────────────────────────────────────
    def _throttle(self, url: str) -> None:
        host = httpx.URL(url).host or url
        with self._buckets_lock:
            bucket = self._buckets.get(host)
            if bucket is None:
                bucket = _Bucket(rate=self.rate, capacity=max(1.0, self.rate))
                self._buckets[host] = bucket
        bucket.take()
