"""End-to-end verification: scan the local vulnerable app for real.

Starts the deliberately-vulnerable demo app on 127.0.0.1, runs the FULL
Sentinel pipeline against it over real sockets (scope guard → crawler →
all checks → report), and asserts that each vulnerability class is found.

Run:  python examples/e2e_scan.py
Exits non-zero if any expected finding class is missing.
"""
from __future__ import annotations

import sys
import threading
from datetime import datetime, timezone
from pathlib import Path

# Make 'sentinel' importable when run from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vulnerable_app import serve
from sentinel.core.audit import AuditLog
from sentinel.core.models import Asset, AuthConfig, Environment, Ownership, OwnershipMethod
from sentinel.core.orchestrator import Orchestrator
from sentinel.core.scope_guard import ScopeGuard
from sentinel.engine.checks.registry import build_enabled_checks
from sentinel.engine.http_client import ScopedHTTPClient
from sentinel.engine.oast import Collaborator
from sentinel.reporting.report import write_reports

CHECKS_CFG = {
    "passive": {"tls": True, "security_headers": True, "cookies": True, "dependencies": True},
    "active": {"sqli": True, "xss": True, "csrf": True, "ssrf": True, "auth": True},
}


def main() -> int:
    httpd = serve(port=0)
    host, port = httpd.server_address
    base_host = f"{host}:{port}"
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    print(f"[*] Vulnerable app running on http://{base_host}")

    asset = Asset(
        name="local-lab",
        hosts=[base_host],
        cidrs=["127.0.0.0/8"],
        ownership=Ownership(method=OwnershipMethod.MANUAL, verified=True,
                            verified_at=datetime.now(timezone.utc), note="local lab"),
        environment=Environment.LAB,
    )
    guard = ScopeGuard([asset])
    out_dir = Path(__file__).resolve().parent / "e2e-reports"
    audit = AuditLog(out_dir / "audit.jsonl")

    auth = AuthConfig(enabled=True, login_url=f"http://{base_host}/login",
                      username="tester", password="pw")

    collaborator = Collaborator()
    collaborator.start()
    findings = []
    try:
        with ScopedHTTPClient(guard, audit, rate_limit_rps=50) as http:
            orch = Orchestrator(http, audit, allow_destructive=True,
                                collaborator=collaborator, auth=auth)
            enabled = [c.check_id for c in build_enabled_checks(
                CHECKS_CFG, collaborator=collaborator, auth=auth)]
            jobs = orch.build_jobs([asset], enabled, scheme="http")
            for job in jobs:
                print(f"[*] Scanning {job.target}")
                findings.extend(orch.run_job(job, asset, CHECKS_CFG))
    finally:
        collaborator.stop()
        httpd.shutdown()

    # Report
    written = write_reports(findings, out_dir, formats=["json", "html"],
                            engagement="E2E local-lab")
    print(f"\n[*] {len(findings)} findings. Reports: {[str(p) for p in written]}\n")

    by_check: dict[str, int] = {}
    for f in findings:
        by_check[f.check_id] = by_check.get(f.check_id, 0) + 1
        print(f"    - [{f.severity.value:8}] {f.check_id:24} {f.title}")

    # Assertions: each class we planted must be detected.
    expected = ["active.sqli", "active.xss", "active.csrf", "active.ssrf",
                "active.auth", "passive.security_headers", "passive.cookies", "passive.tls"]
    missing = [c for c in expected if by_check.get(c, 0) == 0]
    print()
    if missing:
        print(f"[FAIL] Missing expected finding classes: {missing}")
        return 1
    print("[PASS] All expected vulnerability classes detected end-to-end.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
