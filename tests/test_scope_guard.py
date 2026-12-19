"""Tests for the scope guard — the safety-critical component.

These assert the deny-by-default contract: nothing outside a verified,
authorized asset is ever allowed.
"""
from datetime import datetime, timezone

import pytest

from sentinel.core.models import Asset, Environment, Ownership, OwnershipMethod
from sentinel.core.scope_guard import OutOfScopeError, ScopeGuard


def _asset(name, hosts=(), cidrs=(), verified=True):
    return Asset(
        name=name,
        hosts=list(hosts),
        cidrs=list(cidrs),
        ownership=Ownership(
            method=OwnershipMethod.MANUAL,
            verified=verified,
            verified_at=datetime.now(timezone.utc) if verified else None,
        ),
        environment=Environment.STAGING,
    )


def test_exact_host_allowed():
    g = ScopeGuard([_asset("a", hosts=["staging.example.com"])])
    assert g.check("https://staging.example.com/login").allowed


def test_out_of_scope_host_denied():
    g = ScopeGuard([_asset("a", hosts=["staging.example.com"])])
    d = g.check("https://evil.example.org/")
    assert not d.allowed
    assert "deny-by-default" in d.reason


def test_unverified_asset_is_out_of_scope():
    g = ScopeGuard([_asset("a", hosts=["staging.example.com"], verified=False)])
    assert not g.check("https://staging.example.com/").allowed
    assert g.verified_asset_names == []


def test_wildcard_single_level_only():
    g = ScopeGuard([_asset("a", hosts=["*.staging.example.com"])])
    assert g.check("https://api.staging.example.com/").allowed       # one label
    assert not g.check("https://a.b.staging.example.com/").allowed   # two labels
    assert not g.check("https://staging.example.com/").allowed       # apex


def test_cidr_match():
    g = ScopeGuard([_asset("a", cidrs=["10.20.0.0/24"])])
    assert g.check("http://10.20.0.5/").allowed
    assert not g.check("http://10.20.1.5/").allowed


def test_bare_host_parsed():
    g = ScopeGuard([_asset("a", hosts=["staging.example.com"])])
    assert g.check("staging.example.com").allowed
    assert g.check("staging.example.com:8443").allowed


def test_enforce_raises_out_of_scope():
    g = ScopeGuard([_asset("a", hosts=["staging.example.com"])])
    with pytest.raises(OutOfScopeError):
        g.enforce("https://not-mine.example.net/")


def test_empty_guard_denies_everything():
    g = ScopeGuard([])
    assert not g.check("https://staging.example.com/").allowed
