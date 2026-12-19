"""Sentinel command-line interface.

Commands
--------
  sentinel verify  --config config.yaml           Verify asset ownership.
  sentinel scan    --config config.yaml           Run the scan (verified only).
  sentinel checks                                 List available checks.

The scan command refuses to run against any asset that is not verified.
"""
from __future__ import annotations

import os
from pathlib import Path

import click
import yaml
from rich.console import Console
from rich.table import Table

from sentinel import __version__
from sentinel.core.asset_registry import AssetRegistry
from sentinel.core.audit import AuditLog
from sentinel.core.models import AuthConfig, Severity
from sentinel.core.orchestrator import Orchestrator
from sentinel.core.scope_guard import ScopeGuard
from sentinel.engine.checks.registry import all_check_ids, build_enabled_checks
from sentinel.engine.http_client import ScopedHTTPClient
from sentinel.engine.oast import Collaborator
from sentinel.reporting.report import write_reports


def _build_auth(config: dict) -> AuthConfig | None:
    raw = config.get("auth") or {}
    if not raw.get("enabled"):
        return None
    return AuthConfig(
        enabled=True,
        login_url=raw.get("login_url", ""),
        method=raw.get("method", "form"),
        username=os.environ.get(raw.get("username_env", ""), raw.get("username")),
        password=os.environ.get(raw.get("password_env", ""), raw.get("password")),
        username_field=raw.get("username_field", "username"),
        password_field=raw.get("password_field", "password"),
    )

console = Console()


def _load_config(path: str) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return data


@click.group()
@click.version_option(__version__, prog_name="sentinel")
def cli() -> None:
    """Sentinel — defensive vulnerability scanner for assets you own."""


@cli.command()
@click.option("--config", "config_path", required=True, type=click.Path(exists=True))
def verify(config_path: str) -> None:
    """Verify ownership of each configured asset."""
    config = _load_config(config_path)
    registry = AssetRegistry.from_config(config)
    for asset in registry.assets:
        ok, msg = registry.verify(asset)
        mark = "[green]verified[/]" if ok else "[red]NOT verified[/]"
        console.print(f"{mark}  {asset.name}: {msg}")


@cli.command()
def checks() -> None:
    """List all available checks."""
    table = Table(title="Sentinel checks")
    table.add_column("check id")
    for cid in all_check_ids():
        table.add_row(cid)
    console.print(table)


@cli.command()
@click.option("--config", "config_path", required=True, type=click.Path(exists=True))
@click.option("--dry-run", is_flag=True, help="Build jobs and show scope, but send no requests.")
def scan(config_path: str, dry_run: bool) -> None:
    """Run a scan against verified, in-scope assets only."""
    config = _load_config(config_path)
    engagement = (config.get("engagement") or {}).get("name", "unnamed engagement")
    scan_cfg = config.get("scan") or {}
    checks_cfg = config.get("checks") or {}
    reporting_cfg = config.get("reporting") or {}

    registry = AssetRegistry.from_config(config)

    # Verify every asset before it can enter scope.
    for asset in registry.assets:
        registry.verify(asset)

    guard = ScopeGuard(registry.assets)
    if not guard.verified_asset_names:
        console.print("[red]No verified assets in scope. Run 'sentinel verify' first.[/]")
        if guard.unverified_asset_names:
            console.print(f"Unverified: {', '.join(guard.unverified_asset_names)}")
        raise SystemExit(2)

    console.print(f"[bold]In scope:[/] {', '.join(guard.verified_asset_names)}")

    audit = AuditLog(Path(reporting_cfg.get("output_dir", "./reports")) / "audit.jsonl")
    audit.record("engagement.start", name=engagement,
                 authorization_ref=(config.get("engagement") or {}).get("authorization_ref"))

    verified = [registry.get(n) for n in guard.verified_asset_names]
    enabled = [c.check_id for c in build_enabled_checks(checks_cfg)]
    auth = _build_auth(config)

    # Start an OAST collaborator if SSRF is enabled.
    collaborator = None
    if (checks_cfg.get("active") or {}).get("ssrf"):
        collaborator = Collaborator()
        collaborator.start()

    try:
        with ScopedHTTPClient(
            guard, audit,
            rate_limit_rps=float(scan_cfg.get("rate_limit_rps", 5)),
            timeout_s=float(scan_cfg.get("request_timeout_s", 15)),
            user_agent=scan_cfg.get("user_agent", "Sentinel/0.1 (authorized defensive scan)"),
        ) as http:
            orch = Orchestrator(
                http, audit,
                allow_destructive=bool(scan_cfg.get("allow_destructive", False)),
                collaborator=collaborator,
                auth=auth,
            )
            jobs = orch.build_jobs(verified, enabled, scheme=scan_cfg.get("scheme", "https"))

            if dry_run:
                console.print(f"[yellow]Dry run[/]: {len(jobs)} jobs, checks: {', '.join(enabled)}")
                for j in jobs:
                    console.print(f"  • {j.asset_name} → {j.target}")
                return

            all_findings = []
            for job in jobs:
                asset = registry.get(job.asset_name)
                console.print(f"Scanning [cyan]{job.target}[/] ...")
                all_findings.extend(orch.run_job(job, asset, checks_cfg))
    finally:
        if collaborator is not None:
            collaborator.stop()

    audit.record("engagement.finish", findings=len(all_findings))

    min_sev = Severity(reporting_cfg.get("min_severity", "info"))
    written = write_reports(
        all_findings,
        reporting_cfg.get("output_dir", "./reports"),
        formats=reporting_cfg.get("formats", ["json", "html"]),
        engagement=engagement,
        min_severity=min_sev,
    )
    console.print(f"[green]Done.[/] {len(all_findings)} findings. Reports:")
    for p in written:
        console.print(f"  {p}")


def main() -> None:
    cli()


if __name__ == "__main__":
    main()
