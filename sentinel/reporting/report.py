"""Report rendering — JSON and HTML.

Takes the list of Findings from a scan and writes reports to the output
directory. JSON is the machine-readable source of truth; HTML is a simple
self-contained summary for humans.
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path

from sentinel.core.models import Finding, Severity

_SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
_SEV_COLOR = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#c2410c",
    "low": "#a16207", "info": "#334155",
}


def write_reports(
    findings: list[Finding],
    output_dir: str | Path,
    *,
    formats: list[str],
    engagement: str,
    min_severity: Severity = Severity.INFO,
) -> list[Path]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    kept = [f for f in findings if f.severity.rank >= min_severity.rank]
    kept.sort(key=lambda f: f.severity.rank, reverse=True)

    written: list[Path] = []
    if "json" in formats:
        p = out_dir / f"sentinel-{stamp}.json"
        p.write_text(
            json.dumps(
                {"engagement": engagement, "generated": stamp,
                 "findings": [f.model_dump(mode="json") for f in kept]},
                indent=2,
            ),
            encoding="utf-8",
        )
        written.append(p)
    if "html" in formats:
        p = out_dir / f"sentinel-{stamp}.html"
        p.write_text(_render_html(kept, engagement, stamp), encoding="utf-8")
        written.append(p)
    return written


def _render_html(findings: list[Finding], engagement: str, stamp: str) -> str:
    counts = {s.value: sum(1 for f in findings if f.severity == s) for s in _SEV_ORDER}
    chips = "".join(
        f'<span style="background:{_SEV_COLOR[s.value]};color:#fff;padding:2px 10px;'
        f'border-radius:12px;margin-right:6px;font-size:13px">{s.value}: {counts[s.value]}</span>'
        for s in _SEV_ORDER
    )
    rows = []
    for f in findings:
        rows.append(f"""
        <div style="border-left:5px solid {_SEV_COLOR[f.severity.value]};
             background:#fff;padding:14px 18px;margin:12px 0;border-radius:6px;
             box-shadow:0 1px 3px rgba(0,0,0,.08)">
          <div style="font-weight:600;font-size:15px">{html.escape(f.title)}</div>
          <div style="color:#64748b;font-size:13px;margin:4px 0">
            {f.severity.value.upper()} · {html.escape(f.check_id)}
            {' · ' + html.escape(f.cwe) if f.cwe else ''}
            {' · CVSS ' + str(f.cvss) if f.cvss else ''}
          </div>
          <div style="margin:6px 0">{html.escape(f.description)}</div>
          <div style="color:#475569;font-size:13px"><b>Target:</b> {html.escape(f.target)}</div>
          {f'<pre style="background:#0f172a;color:#e2e8f0;padding:10px;border-radius:5px;overflow:auto;font-size:12px">{html.escape(f.evidence)}</pre>' if f.evidence else ''}
          {f'<div style="background:#ecfdf5;border:1px solid #a7f3d0;padding:8px 10px;border-radius:5px;font-size:13px"><b>Remediation:</b> {html.escape(f.remediation)}</div>' if f.remediation else ''}
        </div>""")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Sentinel report — {html.escape(engagement)}</title></head>
<body style="font-family:system-ui,sans-serif;background:#f1f5f9;margin:0;padding:32px;color:#0f172a">
  <h1 style="margin:0 0 4px">Sentinel scan report</h1>
  <div style="color:#64748b">{html.escape(engagement)} · generated {stamp} UTC · {len(findings)} findings</div>
  <div style="margin:16px 0">{chips}</div>
  {''.join(rows) if rows else '<p>No findings at or above the configured severity.</p>'}
  <footer style="margin-top:32px;color:#94a3b8;font-size:12px">
    Authorized defensive scan. All targets verified as owned prior to scanning.
  </footer>
</body></html>"""
