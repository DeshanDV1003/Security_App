"""SQL-injection detection (active). DETECTION ONLY — never destructive.

Three complementary, non-destructive techniques are run against each
injectable parameter discovered by the crawler:

* **Error-based** — append a benign breaking character (``'``) and look
  for database error strings that were absent from the baseline.
* **Boolean-based (blind)** — send a logically-TRUE (``' AND '1'='1``)
  and a logically-FALSE (``' AND '1'='2``) condition and compare.
* **Time-based (blind)** — a single bounded sleep (``SLEEP``/``pg_sleep``,
  capped at :data:`SLEEP_SECONDS`) and measure the response delay.

The module NEVER issues ``DROP``/``DELETE``/``UPDATE`` or stacked
destructive statements. It stops testing a parameter as soon as one
technique confirms it.
"""
from __future__ import annotations

import re
from typing import Iterator

from sentinel.core.models import Finding, Severity
from sentinel.engine.checks.active._surface import (
    InjectionPoint,
    injection_points,
    send,
    similar,
)
from sentinel.engine.checks.base import Check, CheckContext

#: Bounded sleep for the time-based technique (seconds). Small on purpose.
SLEEP_SECONDS = 3
#: A response must be at least this much slower than baseline to count.
TIME_MARGIN_SECONDS = 2.0

_DB_ERRORS = re.compile(
    r"(SQL syntax|mysql_fetch|valid MySQL result|ORA-\d{5}|"
    r"PostgreSQL.*(ERROR|query failed)|PG::SyntaxError|SQLite3?::|"
    r"SQLiteException|Unclosed quotation mark|quoted string not properly terminated|"
    r"ODBC SQL Server Driver|System\.Data\.SqlClient|JDBC|"
    r"org\.hibernate|near \".*\": syntax error)",
    re.I,
)

# Time-based payloads for the common engines. One request each, capped.
_TIME_PAYLOADS = [
    f"' AND SLEEP({SLEEP_SECONDS})-- -",           # MySQL
    f"'||pg_sleep({SLEEP_SECONDS})--",             # PostgreSQL
    f"' AND {SLEEP_SECONDS}=DBMS_PIPE.RECEIVE_MESSAGE('a',{SLEEP_SECONDS})-- -",  # Oracle
]


class SQLiCheck(Check):
    check_id = "active.sqli"
    name = "SQL injection"
    destructive = False  # detection payloads only; data is never modified

    def run(self, ctx: CheckContext) -> Iterator[Finding]:
        for point in injection_points(ctx):
            finding = self._test_point(ctx, point)
            if finding is not None:
                yield finding

    def _test_point(self, ctx: CheckContext, point: InjectionPoint) -> Finding | None:
        base_val = point.baseline_value()
        baseline = send(ctx, point, base_val)
        if baseline is None:
            return None

        # (1) Error-based
        broken = send(ctx, point, base_val + "'")
        if broken is not None and _DB_ERRORS.search(broken.body) and not _DB_ERRORS.search(baseline.body):
            match = _DB_ERRORS.search(broken.body)
            snippet = broken.body[max(0, match.start() - 30):match.end() + 30].strip()
            return self._finding(
                point, "error-based",
                f"Payload `'` on '{point.name}' triggered DB error: …{snippet}…",
            )

        # (2) Boolean-based (blind)
        truthy = send(ctx, point, f"{base_val}' AND '1'='1")
        falsy = send(ctx, point, f"{base_val}' AND '1'='2")
        if truthy is not None and falsy is not None:
            if similar(baseline, truthy) and not similar(baseline, falsy):
                return self._finding(
                    point, "boolean-based blind",
                    f"TRUE condition resembled baseline (len {truthy.length}); "
                    f"FALSE diverged (len {falsy.length}, baseline {baseline.length}).",
                )

        # (3) Time-based (blind)
        for payload in _TIME_PAYLOADS:
            probe = send(ctx, point, base_val + payload)
            if probe is not None and probe.elapsed >= baseline.elapsed + TIME_MARGIN_SECONDS:
                return self._finding(
                    point, "time-based blind",
                    f"Sleep payload delayed response to {probe.elapsed:.1f}s "
                    f"(baseline {baseline.elapsed:.1f}s) using `{payload}`.",
                )

        return None

    def _finding(self, point: InjectionPoint, technique: str, evidence: str) -> Finding:
        where = f"{point.method} {point.url} (param '{point.name}')"
        return Finding(
            check_id=self.check_id,
            title=f"SQL injection ({technique}) in parameter '{point.name}'",
            severity=Severity.CRITICAL,
            target=where,
            description="User input reaches a SQL query without safe parameterization, "
                        "allowing an attacker to alter the query's logic.",
            evidence=evidence,
            cwe="CWE-89",
            cvss=9.8,
            remediation="Use parameterized queries / prepared statements. Never build SQL "
                        "by string concatenation. Apply least-privilege DB accounts and "
                        "input validation as defense in depth.",
        )
