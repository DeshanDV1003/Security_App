"""Shared data models for Sentinel.

Uses pydantic for validation so malformed config is rejected early.
"""
from __future__ import annotations

import enum
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ──────────────────────────────────────────────────────────────────────
# Severity & findings
# ──────────────────────────────────────────────────────────────────────
class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Environment(str, enum.Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    LAB = "lab"


class OwnershipMethod(str, enum.Enum):
    DNS_TXT = "dns-txt"
    FILE = "file"
    MANUAL = "manual"


class Ownership(BaseModel):
    method: OwnershipMethod
    token: Optional[str] = None
    verified: bool = False
    verified_at: Optional[datetime] = None
    note: Optional[str] = None


class Asset(BaseModel):
    """An authorized target: one or more hosts/CIDRs the operator owns."""

    name: str
    hosts: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)
    ownership: Ownership
    environment: Environment = Environment.STAGING


class Finding(BaseModel):
    """A single scan result with evidence and remediation guidance."""

    check_id: str              # e.g. "passive.security_headers"
    title: str
    severity: Severity
    target: str                # the URL/host the finding applies to
    description: str
    evidence: str = ""         # request/response snippet proving the finding
    cwe: Optional[str] = None  # e.g. "CWE-79"
    cvss: Optional[float] = None
    remediation: str = ""
    found_at: datetime = Field(default_factory=_now)


class AuthConfig(BaseModel):
    """Credentials for testing the operator's OWN login flow.

    Values must be credentials the operator controls on an app they own —
    never a real user's password for a third-party service.
    """

    enabled: bool = False
    login_url: str = ""
    method: str = "form"            # form | basic | bearer
    username: Optional[str] = None
    password: Optional[str] = None
    username_field: str = "username"
    password_field: str = "password"


class ScanJob(BaseModel):
    """A unit of scanning work queued by the orchestrator."""

    job_id: str
    asset_name: str
    target: str                # base URL for this job
    enabled_checks: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=_now)
