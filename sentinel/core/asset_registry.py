"""Asset Registry — loads authorized assets and verifies ownership.

Ownership verification methods
------------------------------
* ``dns-txt``  — operator publishes a TXT record containing the asset's
  token at the apex/host. Sentinel resolves it and confirms the match.
* ``file``     — operator serves a well-known file
  (``/.well-known/sentinel-verify.txt``) containing the token.
* ``manual``   — operator attests ownership out-of-band (signed RoE on
  file). Recorded with a note; use only when you control the paperwork.

Verification is deliberately explicit: assets are NOT auto-trusted from
config. ``sentinel verify`` must flip ``ownership.verified`` to True.
"""
from __future__ import annotations

import socket
from datetime import datetime, timezone
from pathlib import Path

import yaml

from sentinel.core.models import Asset, Ownership, OwnershipMethod


class AssetRegistry:
    def __init__(self, assets: list[Asset]):
        self.assets = assets

    # ── loading ───────────────────────────────────────────────────
    @classmethod
    def from_config(cls, config: dict) -> "AssetRegistry":
        raw_assets = config.get("assets", []) or []
        assets = [Asset.model_validate(a) for a in raw_assets]
        return cls(assets)

    @classmethod
    def from_file(cls, path: str | Path) -> "AssetRegistry":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls.from_config(data)

    def get(self, name: str) -> Asset | None:
        return next((a for a in self.assets if a.name == name), None)

    # ── verification ──────────────────────────────────────────────
    def verify(self, asset: Asset) -> tuple[bool, str]:
        """Attempt to verify ownership. Returns (ok, message).

        On success, mutates ``asset.ownership`` to mark it verified.
        """
        method = asset.ownership.method
        if method == OwnershipMethod.MANUAL:
            return self._mark_verified(
                asset, f"manual attestation: {asset.ownership.note or 'no note'}"
            )
        if method == OwnershipMethod.DNS_TXT:
            return self._verify_dns_txt(asset)
        if method == OwnershipMethod.FILE:
            # Network-bound; wired through the scope-enforced HTTP client
            # by the CLI. Left as an explicit NotImplemented here to keep
            # the registry free of HTTP concerns.
            return False, "file verification is performed by the verify command"
        return False, f"unknown ownership method: {method}"

    def _verify_dns_txt(self, asset: Asset) -> tuple[bool, str]:
        token = (asset.ownership.token or "").strip()
        if not token:
            return False, "no ownership token configured"
        # Check the TXT records of the first concrete (non-wildcard) host.
        host = next((h for h in asset.hosts if not h.startswith("*.")), None)
        if not host:
            return False, "no concrete host to query for TXT record"
        try:
            records = _resolve_txt(host)
        except Exception as exc:  # noqa: BLE001 — surface as message
            return False, f"DNS lookup failed: {exc}"
        if any(token in r for r in records):
            return self._mark_verified(asset, f"dns-txt matched on {host}")
        return False, f"token not found in TXT records of {host}"

    @staticmethod
    def _mark_verified(asset: Asset, note: str) -> tuple[bool, str]:
        asset.ownership = Ownership(
            method=asset.ownership.method,
            token=asset.ownership.token,
            verified=True,
            verified_at=datetime.now(timezone.utc),
            note=note,
        )
        return True, note


def _resolve_txt(host: str) -> list[str]:
    """Resolve TXT records.

    Tries dnspython if available; otherwise raises so the caller can
    report that TXT verification needs the optional dependency. Kept
    dependency-light on purpose.
    """
    try:
        import dns.resolver  # type: ignore
    except ImportError as exc:  # pragma: no cover - optional dep
        raise RuntimeError(
            "TXT verification needs 'dnspython' (pip install dnspython)"
        ) from exc
    answers = dns.resolver.resolve(host, "TXT")
    out: list[str] = []
    for rdata in answers:
        out.append(b"".join(rdata.strings).decode("utf-8", "replace"))
    return out


# Keep socket import meaningful for future A/AAAA ownership helpers.
_ = socket
