"""Check registry — maps config flags to check instances.

Adding a new check = add its class here. The orchestrator asks this
module which checks are enabled for a given config. Optional runtime
dependencies (an OAST collaborator for SSRF, auth credentials for the
auth check) are injected via ``extras``.
"""
from __future__ import annotations

from typing import Optional

from sentinel.core.models import AuthConfig
from sentinel.engine.checks.active.auth import AuthCheck
from sentinel.engine.checks.active.csrf import CSRFCheck
from sentinel.engine.checks.active.sqli import SQLiCheck
from sentinel.engine.checks.active.ssrf import SSRFCheck
from sentinel.engine.checks.active.xss import XSSCheck
from sentinel.engine.checks.base import Check
from sentinel.engine.checks.passive.cookies import CookieFlagsCheck
from sentinel.engine.checks.passive.dependencies import DependencyCVECheck
from sentinel.engine.checks.passive.headers import SecurityHeadersCheck
from sentinel.engine.checks.passive.tls import TLSCheck
from sentinel.engine.oast import Collaborator

_PASSIVE_IDS = ["tls", "security_headers", "cookies", "dependencies"]
_ACTIVE_IDS = ["sqli", "xss", "csrf", "ssrf", "auth"]


def build_enabled_checks(
    checks_cfg: dict,
    *,
    collaborator: Optional[Collaborator] = None,
    auth: Optional[AuthConfig] = None,
) -> list[Check]:
    """Instantiate enabled checks from the 'checks' config block."""
    out: list[Check] = []
    passive = (checks_cfg or {}).get("passive", {}) or {}
    active = (checks_cfg or {}).get("active", {}) or {}

    if passive.get("tls"):
        out.append(TLSCheck())
    if passive.get("security_headers"):
        out.append(SecurityHeadersCheck())
    if passive.get("cookies"):
        out.append(CookieFlagsCheck())
    if passive.get("dependencies"):
        out.append(DependencyCVECheck())

    if active.get("sqli"):
        out.append(SQLiCheck())
    if active.get("xss"):
        out.append(XSSCheck())
    if active.get("csrf"):
        out.append(CSRFCheck())
    if active.get("ssrf"):
        out.append(SSRFCheck(collaborator=collaborator))
    if active.get("auth"):
        out.append(AuthCheck(auth=auth))

    return out


def all_check_ids() -> list[str]:
    return [f"passive.{i}" for i in _PASSIVE_IDS] + [f"active.{i}" for i in _ACTIVE_IDS]
