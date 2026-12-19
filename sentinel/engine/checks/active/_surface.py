"""Shared attack-surface helpers for active checks.

Turns a crawler :class:`CrawlResult` into concrete, testable
:class:`InjectionPoint` objects, and provides a safe request+timing helper.
Reused by the SQLi, XSS, and SSRF checks so they agree on where inputs go.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, urlparse, urlunparse

from sentinel.engine.checks.base import CheckContext

#: A benign default for form fields that have no known value.
DEFAULT_VALUE = "1"


@dataclass
class InjectionPoint:
    """A single testable parameter: where it lives and its neighbours."""

    method: str                       # "GET" or "POST"
    url: str                          # base URL (query stripped for GET)
    params: dict[str, str]            # all params with baseline values
    name: str                         # the parameter under test

    def with_value(self, value: str) -> dict[str, str]:
        merged = dict(self.params)
        merged[self.name] = value
        return merged

    def baseline_value(self) -> str:
        return self.params.get(self.name, DEFAULT_VALUE)


@dataclass
class Probe:
    status: int
    length: int
    body: str
    elapsed: float


def injection_points(ctx: CheckContext) -> list[InjectionPoint]:
    """Build de-duplicated injection points from the crawled surface."""
    points: list[InjectionPoint] = []
    surface = ctx.surface
    if surface is None:
        return points

    # 1) GET params from crawled URLs that carry a query string.
    for page in surface.pages:
        parsed = urlparse(page)
        if not parsed.query:
            continue
        baseline = dict(parse_qsl(parsed.query, keep_blank_values=True))
        base_url = urlunparse(parsed._replace(query="", fragment=""))
        for name in baseline:
            points.append(InjectionPoint("GET", base_url, baseline, name))

    # 2) Form fields (GET or POST).
    for form in surface.forms:
        baseline = {inp: DEFAULT_VALUE for inp in form.inputs}
        for name in form.inputs:
            points.append(InjectionPoint(form.method.upper(), form.action, baseline, name))

    return _dedup(points)


def _dedup(points: list[InjectionPoint]) -> list[InjectionPoint]:
    seen: set[tuple[str, str, str]] = set()
    out: list[InjectionPoint] = []
    for p in points:
        key = (p.method, p.url, p.name)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def send(ctx: CheckContext, point: InjectionPoint, value: str) -> Optional[Probe]:
    """Send one scoped probe setting ``point.name`` to ``value``.

    Returns None on any transport error so a single bad probe never aborts
    the check. Timing is measured with a monotonic clock (robust across
    transports).
    """
    params = point.with_value(value)
    started = time.monotonic()
    try:
        if point.method == "POST":
            resp = ctx.http.post(point.url, data=params)
        else:
            resp = ctx.http.get(point.url, params=params)
    except Exception:  # noqa: BLE001 — never let one probe abort the check
        return None
    elapsed = time.monotonic() - started
    return Probe(status=resp.status_code, length=len(resp.text), body=resp.text, elapsed=elapsed)


def similar(a: Probe, b: Probe, *, tolerance: float = 0.05) -> bool:
    """Heuristic: same status and body length within ``tolerance``."""
    if a.status != b.status:
        return False
    longest = max(a.length, b.length, 1)
    return abs(a.length - b.length) / longest <= tolerance
