"""Dependency / component CVE check (passive).

Fingerprints component versions from response signals (Server,
X-Powered-By) and matches them against a vulnerability source.

The source is pluggable. A small, offline, built-in map ships as a
demonstration and default so the check works with no network egress —
important for defensive scanning where you may not want target data
leaving your network. Point ``load_vuln_db`` at an OSV/NVD mirror for
production coverage.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator, Optional

from packaging.version import InvalidVersion, Version

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext
from sentinel.engine.discovery.fingerprint import fingerprint

# product -> list of {max_affected, severity, cve, summary, cwe, cvss, fixed_in}
# Offline demonstration data. Replace with an OSV/NVD mirror for real use.
_BUILTIN_DB: dict[str, list[dict]] = {
    "nginx": [
        {"max_affected": "1.21.0", "severity": "high", "cve": "CVE-2021-23017",
         "summary": "nginx resolver off-by-one heap write.", "cwe": "CWE-193",
         "cvss": 7.7, "fixed_in": "1.21.0"},
    ],
    "openssh": [
        {"max_affected": "9.3", "severity": "high", "cve": "CVE-2023-38408",
         "summary": "OpenSSH ssh-agent remote code execution via forwarded agent.",
         "cwe": "CWE-94", "cvss": 8.1, "fixed_in": "9.3p2"},
    ],
    "apache": [
        {"max_affected": "2.4.49", "severity": "critical", "cve": "CVE-2021-41773",
         "summary": "Apache HTTP Server path traversal and RCE.", "cwe": "CWE-22",
         "cvss": 9.8, "fixed_in": "2.4.51"},
    ],
    "php": [
        {"max_affected": "8.1.0", "severity": "high", "cve": "CVE-2023-3824",
         "summary": "PHP buffer overflow in phar handling.", "cwe": "CWE-787",
         "cvss": 8.1, "fixed_in": "8.1.22"},
    ],
}

_VERSION_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9\-_]*)[/ ]v?(\d+(?:\.\d+){0,3})")


def load_vuln_db(path: Optional[str | Path] = None) -> dict[str, list[dict]]:
    if path is None:
        return _BUILTIN_DB
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k.lower(): v for k, v in data.items()}


class DependencyCVECheck(Check):
    check_id = "passive.dependencies"
    name = "Known-vulnerable component versions"
    destructive = False

    def __init__(self, vuln_db: Optional[dict[str, list[dict]]] = None):
        self.db = vuln_db if vuln_db is not None else load_vuln_db()

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        resp = ctx.http.get(ctx.target)
        fp = fingerprint(resp)
        signals = [s for s in (fp.server, fp.powered_by) if s] + fp.technologies
        for signal in signals:
            for product, version in self._parse(signal):
                for cve in self._match(product, version):
                    yield Finding(
                        check_id=self.check_id,
                        title=f"Vulnerable component: {product} {version} ({cve['cve']})",
                        severity=Severity(cve["severity"]),
                        target=ctx.target,
                        description=cve["summary"],
                        evidence=f"Detected '{signal}' → {product} {version}; "
                                 f"affected ≤ {cve['max_affected']}.",
                        cwe=cve.get("cwe"), cvss=cve.get("cvss"),
                        remediation=f"Upgrade {product} to {cve.get('fixed_in', 'a patched version')} or later.",
                    )

    @staticmethod
    def _parse(signal: str) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        for m in _VERSION_RE.finditer(signal):
            out.append((m.group(1).lower(), m.group(2)))
        return out

    def _match(self, product: str, version: str) -> list[dict]:
        entries = self.db.get(product, [])
        hits = []
        try:
            v = Version(version)
        except InvalidVersion:
            return hits
        for entry in entries:
            try:
                if v <= Version(entry["max_affected"]):
                    hits.append(entry)
            except InvalidVersion:
                continue
        return hits
