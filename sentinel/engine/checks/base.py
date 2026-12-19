"""Base class and shared context for all checks.

A Check receives a :class:`CheckContext` (scoped HTTP client + target +
asset + audit) and yields :class:`Finding` objects. Checks must ONLY
send requests via ``ctx.http`` so the scope guard always applies.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Iterator, Optional

from sentinel.core.audit import AuditLog
from sentinel.core.models import Asset, Finding
from sentinel.engine.http_client import ScopedHTTPClient

if TYPE_CHECKING:  # avoid a runtime import cycle (discovery imports engine)
    from sentinel.engine.discovery.crawler import CrawlResult


@dataclass
class CheckContext:
    http: ScopedHTTPClient
    target: str
    asset: Asset
    audit: AuditLog
    #: Attack surface discovered by the crawler (pages, forms, params).
    #: None when discovery was skipped; checks should degrade gracefully.
    surface: Optional["CrawlResult"] = None


class Check:
    """Subclass this. Set ``check_id``, ``name``, and ``destructive``."""

    check_id: str = "base"
    name: str = "Base check"
    #: If True, the orchestrator refuses to run it against production and
    #: only runs it elsewhere when allow_destructive is set.
    destructive: bool = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:  # pragma: no cover - abstract
        raise NotImplementedError
        yield  # pragma: no cover - makes this a generator for type checkers
