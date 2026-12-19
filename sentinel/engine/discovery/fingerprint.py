"""Fingerprint — infer server/framework tech from response signals.

Lightweight, header- and body-based. No active exploitation; this just
informs which checks are most relevant and enriches findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

import httpx


@dataclass
class Fingerprint:
    server: str | None = None
    powered_by: str | None = None
    technologies: list[str] = field(default_factory=list)


_BODY_SIGNATURES = {
    "WordPress": re.compile(r"/wp-(content|includes)/", re.I),
    "Django": re.compile(r"csrfmiddlewaretoken", re.I),
    "Laravel": re.compile(r"laravel_session", re.I),
    "React": re.compile(r"__REACT_DEVTOOLS|data-reactroot", re.I),
    "Vue": re.compile(r"data-v-[0-9a-f]{8}", re.I),
}


def fingerprint(resp: httpx.Response) -> Fingerprint:
    fp = Fingerprint(
        server=resp.headers.get("server"),
        powered_by=resp.headers.get("x-powered-by"),
    )
    body = resp.text if "text" in resp.headers.get("content-type", "") else ""
    for name, rx in _BODY_SIGNATURES.items():
        if rx.search(body):
            fp.technologies.append(name)
    if fp.powered_by:
        fp.technologies.append(fp.powered_by)
    return fp
