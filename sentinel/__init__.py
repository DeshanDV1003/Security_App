"""Sentinel — a defensive vulnerability scanner for assets you own.

Sentinel enforces a deny-by-default authorized-asset boundary: no request
is ever sent to a target that has not been registered and verified as owned
by the operator. See :mod:`sentinel.core.scope_guard`.
"""

__version__ = "0.1.0"
