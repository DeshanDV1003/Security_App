"""Audit log — an append-only record of every action Sentinel takes.

For defensive work the audit trail is as important as the findings: it
proves the scanner stayed within authorized scope. Each entry is a single
JSON line (JSONL) so the log is easy to ship to a SIEM and hard to edit
in place without detection.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def record(self, event: str, **fields: Any) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "pid": os.getpid(),
            **fields,
        }
        line = json.dumps(entry, default=str, ensure_ascii=False)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    # Convenience wrappers for the events that matter most.
    def request_allowed(self, target: str, asset: str, method: str) -> None:
        self.record("request.allowed", target=target, asset=asset, method=method)

    def request_blocked(self, target: str, reason: str) -> None:
        self.record("request.blocked", target=target, reason=reason)

    def scan_started(self, job_id: str, asset: str, target: str) -> None:
        self.record("scan.started", job_id=job_id, asset=asset, target=target)

    def scan_finished(self, job_id: str, findings: int) -> None:
        self.record("scan.finished", job_id=job_id, findings=findings)

    def finding(self, check_id: str, severity: str, target: str) -> None:
        self.record("finding", check_id=check_id, severity=severity, target=target)
