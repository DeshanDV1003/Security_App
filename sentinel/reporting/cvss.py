"""CVSS v3.1 base-score helper.

A minimal, dependency-free implementation of the CVSS v3.1 base score so
findings can carry a defensible numeric severity. Pass a vector string
or the individual metrics.
"""
from __future__ import annotations

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR = {"N": 0.85, "L": 0.62, "H": 0.27}          # when Scope unchanged
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}  # when Scope changed
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def base_score(av: str, ac: str, pr: str, ui: str, s: str, c: str, i: str, a: str) -> float:
    pr_map = _PR_CHANGED if s == "C" else _PR
    iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    if s == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * _AV[av] * _AC[ac] * pr_map[pr] * _UI[ui]
    if impact <= 0:
        return 0.0
    raw = min((impact + exploitability), 10) if s != "C" else min(1.08 * (impact + exploitability), 10)
    return _roundup(raw)


def _roundup(x: float) -> float:
    import math
    return math.ceil(x * 10) / 10


def from_vector(vector: str) -> float:
    """Parse e.g. 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' -> score."""
    parts = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/") if ":" in p)
    return base_score(
        parts["AV"], parts["AC"], parts["PR"], parts["UI"],
        parts["S"], parts["C"], parts["I"], parts["A"],
    )
