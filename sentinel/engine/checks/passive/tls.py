"""TLS / certificate check (passive, read-only).

Performs a single TLS handshake to the target host and inspects:

* scheme (flags plaintext HTTP),
* negotiated protocol (flags TLS < 1.2),
* certificate expiry (warns when near/after expiry),
* hostname match (flags a certificate that does not cover the host).

Read-only: it connects, reads the peer certificate, and disconnects. It
touches only the host under scan (already verified as owned by the caller).
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Iterator
from urllib.parse import urlparse

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.base import Check, CheckContext

_WEAK_PROTOCOLS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
_EXPIRY_WARN_DAYS = 30


class TLSCheck(Check):
    check_id = "passive.tls"
    name = "TLS / certificate hygiene"
    destructive = False

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        parsed = urlparse(ctx.target)
        if parsed.scheme != "https":
            yield Finding(
                check_id=self.check_id,
                title="Service not served over HTTPS",
                severity=Severity.HIGH,
                target=ctx.target,
                description="Traffic is unencrypted and open to interception/tampering.",
                evidence=f"Scheme: {parsed.scheme}",
                cwe="CWE-319", cvss=7.4,
                remediation="Serve the application exclusively over HTTPS; redirect HTTP to HTTPS.",
            )
            return

        host = parsed.hostname or ""
        port = parsed.port or 443
        try:
            info = self._handshake(host, port)
        except Exception as exc:  # noqa: BLE001 — surface as a finding, not a crash
            yield Finding(
                check_id=self.check_id,
                title="TLS handshake failed",
                severity=Severity.MEDIUM,
                target=ctx.target,
                description="Could not complete a TLS handshake to inspect the certificate.",
                evidence=str(exc),
                cwe="CWE-295",
                remediation="Verify the certificate chain and TLS configuration.",
            )
            return

        proto = info["protocol"]
        if proto in _WEAK_PROTOCOLS:
            yield Finding(
                check_id=self.check_id,
                title=f"Weak TLS protocol negotiated: {proto}",
                severity=Severity.MEDIUM,
                target=ctx.target,
                description="A deprecated TLS/SSL version was negotiated.",
                evidence=f"Negotiated protocol: {proto}",
                cwe="CWE-327", cvss=5.9,
                remediation="Disable TLS < 1.2; prefer TLS 1.3.",
            )

        not_after = info["not_after"]
        if not_after is not None:
            days = (not_after - datetime.now(timezone.utc)).days
            if days < 0:
                yield self._cert_finding(ctx, "Certificate is expired", Severity.HIGH,
                                         f"Expired {-days} day(s) ago ({not_after:%Y-%m-%d}).")
            elif days < _EXPIRY_WARN_DAYS:
                yield self._cert_finding(ctx, "Certificate expiring soon", Severity.LOW,
                                         f"Expires in {days} day(s) ({not_after:%Y-%m-%d}).")

        if info["hostname_mismatch"]:
            yield self._cert_finding(ctx, "Certificate does not match hostname", Severity.HIGH,
                                     f"Certificate CN/SAN does not cover '{host}'.")

    # ── handshake ─────────────────────────────────────────────────
    def _handshake(self, host: str, port: int) -> dict:
        ctx = ssl.create_default_context()
        # We still want to inspect a cert that fails verification, so we
        # capture details even when verification would normally raise.
        hostname_mismatch = False
        not_after = None
        try:
            with socket.create_connection((host, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    protocol = ssock.version() or "unknown"
                    cert = ssock.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            # Re-handshake without verification to read the cert details.
            protocol, cert, hostname_mismatch = self._unverified(host, port, exc)
        if cert:
            na = cert.get("notAfter")
            if na:
                not_after = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            hostname_mismatch = hostname_mismatch or not self._host_covered(host, cert)
        return {"protocol": protocol, "not_after": not_after, "hostname_mismatch": hostname_mismatch}

    @staticmethod
    def _unverified(host: str, port: int, exc: Exception):
        insecure = ssl._create_unverified_context()  # read-only cert inspection
        with socket.create_connection((host, port), timeout=10) as sock:
            with insecure.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.version() or "unknown", ssock.getpeercert(), "hostname" in str(exc).lower()

    @staticmethod
    def _host_covered(host: str, cert: dict) -> bool:
        sans = [v for (t, v) in cert.get("subjectAltName", ()) if t == "DNS"]
        candidates = set(sans)
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k == "commonName":
                    candidates.add(v)
        for pattern in candidates:
            if pattern == host:
                return True
            if pattern.startswith("*.") and host.endswith(pattern[1:]) and host.count(".") == pattern.count("."):
                return True
        return not candidates  # if we couldn't read names, don't over-report

    def _cert_finding(self, ctx: CheckContext, title: str, sev: Severity, evidence: str) -> Finding:
        return Finding(
            check_id=self.check_id, title=title, severity=sev, target=ctx.target,
            description="Certificate hygiene issue detected during TLS inspection.",
            evidence=evidence, cwe="CWE-295",
            remediation="Renew/reissue the certificate with correct SANs and a valid chain.",
        )
