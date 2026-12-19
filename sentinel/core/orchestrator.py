"""Scan Orchestrator — turns an engagement config into scan jobs and runs them.

Responsibilities
----------------
* Build :class:`ScanJob` objects from verified assets + enabled checks.
* Instantiate and run each registered check against its target.
* Gate destructive checks: never run them against production, and only
  anywhere when ``scan.allow_destructive`` is true.
* Collect findings and hand them to the reporter.
"""
from __future__ import annotations

import uuid
from typing import Iterable, Optional

from sentinel.core.audit import AuditLog
from sentinel.core.models import Asset, AuthConfig, Environment, Finding, ScanJob
from sentinel.engine.checks.base import Check, CheckContext
from sentinel.engine.checks.registry import build_enabled_checks
from sentinel.engine.discovery.crawler import Crawler
from sentinel.engine.http_client import ScopedHTTPClient
from sentinel.engine.oast import Collaborator


class Orchestrator:
    def __init__(
        self,
        http: ScopedHTTPClient,
        audit: AuditLog,
        *,
        allow_destructive: bool = False,
        crawl: bool = True,
        collaborator: Optional[Collaborator] = None,
        auth: Optional[AuthConfig] = None,
    ):
        self.http = http
        self.audit = audit
        self.allow_destructive = allow_destructive
        self.crawl = crawl
        self.collaborator = collaborator
        self.auth = auth

    def build_jobs(
        self, assets: Iterable[Asset], enabled_checks: list[str], *, scheme: str = "https",
    ) -> list[ScanJob]:
        jobs: list[ScanJob] = []
        for asset in assets:
            for host in asset.hosts:
                if host.startswith("*."):
                    continue  # can't scan a wildcard; needs discovery
                target = f"{scheme}://{host}"
                jobs.append(
                    ScanJob(
                        job_id=uuid.uuid4().hex[:12],
                        asset_name=asset.name,
                        target=target,
                        enabled_checks=enabled_checks,
                    )
                )
        return jobs

    def run_job(self, job: ScanJob, asset: Asset, checks_cfg: dict) -> list[Finding]:
        self.audit.scan_started(job.job_id, job.asset_name, job.target)
        findings: list[Finding] = []

        # Discovery: map the attack surface once, share it with every check.
        surface = None
        if self.crawl:
            try:
                surface = Crawler(self.http).crawl(job.target)
                self.audit.record(
                    "discovery.done", job_id=job.job_id, target=job.target,
                    pages=len(surface.pages), forms=len(surface.forms),
                    params=len(surface.params),
                )
            except Exception as exc:  # noqa: BLE001 — discovery failure shouldn't kill the scan
                self.audit.record("discovery.error", job_id=job.job_id, error=str(exc))

        ctx = CheckContext(
            http=self.http,
            target=job.target,
            asset=asset,
            audit=self.audit,
            surface=surface,
        )
        for check in self._checks_for_job(checks_cfg, asset):
            if check.destructive and not self._destructive_ok(asset):
                self.audit.record(
                    "check.skipped",
                    check_id=check.check_id,
                    reason="destructive check disabled for this environment",
                    target=job.target,
                )
                continue
            try:
                for finding in check.run(ctx):
                    self.audit.finding(finding.check_id, finding.severity.value, finding.target)
                    findings.append(finding)
            except Exception as exc:  # noqa: BLE001 — one bad check shouldn't kill the scan
                self.audit.record("check.error", check_id=check.check_id, error=str(exc))
        self.audit.scan_finished(job.job_id, len(findings))
        return findings

    # ── internals ─────────────────────────────────────────────────
    def _checks_for_job(self, checks_cfg: dict, asset: Asset) -> list[Check]:
        return build_enabled_checks(
            checks_cfg, collaborator=self.collaborator, auth=self.auth,
        )

    def _destructive_ok(self, asset: Asset) -> bool:
        if asset.environment == Environment.PRODUCTION:
            return False
        return self.allow_destructive
