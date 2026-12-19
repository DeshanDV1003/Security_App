"""Scope Guard — the legal and safety boundary of Sentinel.

Every outbound request MUST be cleared by a ScopeGuard before it is sent.
The guard is DENY-BY-DEFAULT: a target is allowed only if it matches a
registered, verified asset. This prevents the tool from ever touching a
system the operator has not proven they own.

Design notes
------------
* Hostname matching supports exact matches and single-level wildcards
  (``*.example.com`` matches ``a.example.com`` but not ``example.com``
  or ``a.b.example.com``).
* IP targets are matched against registered CIDR ranges.
* Only verified assets count. An unverified asset is treated as
  out-of-scope, even if listed in config.
* The guard refuses to resolve/trust redirects that leave scope — the
  caller is expected to re-check every hop.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

from sentinel.core.models import Asset


class OutOfScopeError(Exception):
    """Raised when a request is attempted against an unauthorized target."""


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    target: str
    matched_asset: str | None = None
    reason: str = ""


class ScopeGuard:
    """Holds the set of authorized assets and vets every target."""

    def __init__(self, assets: list[Asset]):
        # Only verified assets are ever in scope.
        self._assets = [a for a in assets if a.ownership.verified]
        self._rejected = [a for a in assets if not a.ownership.verified]

    # ── public API ────────────────────────────────────────────────
    @property
    def verified_asset_names(self) -> list[str]:
        return [a.name for a in self._assets]

    @property
    def unverified_asset_names(self) -> list[str]:
        return [a.name for a in self._rejected]

    def check(self, url_or_host: str) -> ScopeDecision:
        """Return a ScopeDecision for a URL or bare host. Never raises."""
        host = self._extract_host(url_or_host)
        if not host:
            return ScopeDecision(False, url_or_host, reason="could not parse host")

        for asset in self._assets:
            if self._host_in_asset(host, asset):
                return ScopeDecision(True, url_or_host, asset.name, "matched authorized asset")

        return ScopeDecision(
            False, url_or_host,
            reason="target not in any verified authorized asset (deny-by-default)",
        )

    def enforce(self, url_or_host: str) -> ScopeDecision:
        """Like :meth:`check` but raises OutOfScopeError if denied."""
        decision = self.check(url_or_host)
        if not decision.allowed:
            raise OutOfScopeError(
                f"Refusing request to '{url_or_host}': {decision.reason}"
            )
        return decision

    # ── internals ─────────────────────────────────────────────────
    @staticmethod
    def _extract_host(url_or_host: str) -> str | None:
        s = url_or_host.strip()
        if "://" not in s:
            # Bare host[:port] — wrap so urlparse populates .hostname.
            s = "//" + s
        parsed = urlparse(s if "://" in s else "http:" + s)
        host = parsed.hostname
        return host.lower() if host else None

    @classmethod
    def _host_in_asset(cls, host: str, asset: Asset) -> bool:
        # 1) IP target → CIDR membership
        ip = cls._as_ip(host)
        if ip is not None:
            for cidr in asset.cidrs:
                try:
                    if ip in ipaddress.ip_network(cidr, strict=False):
                        return True
                except ValueError:
                    continue
            return False

        # 2) Hostname target → exact or wildcard match
        for pattern in asset.hosts:
            if cls._host_matches(host, pattern.lower()):
                return True
        return False

    @staticmethod
    def _as_ip(host: str):
        try:
            return ipaddress.ip_address(host)
        except ValueError:
            return None

    @staticmethod
    def _host_matches(host: str, pattern: str) -> bool:
        if pattern == host:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]          # ".example.com"
            # Single-level wildcard: exactly one extra label.
            if not host.endswith(suffix):
                return False
            prefix = host[: -len(suffix)]
            return bool(prefix) and "." not in prefix
        return False
