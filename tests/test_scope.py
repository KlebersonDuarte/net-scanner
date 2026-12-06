from __future__ import annotations

import pytest

from netscanner.scope import ScopeError, ensure_allowed, enumerate_hosts, parse_target


def test_parse_single_private_ip():
    target = parse_target("192.168.1.10")
    assert target.is_private is True
    assert target.is_cidr is False
    assert enumerate_hosts(target) == ["192.168.1.10"]


def test_parse_cidr_expands_hosts():
    target = parse_target("192.168.1.0/30")
    assert target.is_cidr is True
    assert enumerate_hosts(target) == ["192.168.1.1", "192.168.1.2"]


def test_parse_slash32_is_single_host():
    target = parse_target("10.0.0.5/32")
    assert enumerate_hosts(target) == ["10.0.0.5"]


def test_loopback_is_private():
    target = parse_target("127.0.0.1")
    assert target.is_private is True


def test_public_range_is_classified_public():
    target = parse_target("8.8.8.0/24")
    assert target.is_private is False


def test_invalid_target_raises():
    with pytest.raises(ScopeError):
        parse_target("999.999.1.1/8")


def test_cidr_expansion_limit():
    target = parse_target("10.0.0.0/8")
    with pytest.raises(ScopeError, match="above the limit"):
        enumerate_hosts(target, max_hosts=256)


def test_scope_guard_blocks_public():
    target = parse_target("8.8.8.8")
    with pytest.raises(ScopeError, match="Refusing to scan"):
        ensure_allowed(target, allow_public=False)


def test_scope_guard_allows_public_when_opted_in():
    target = parse_target("8.8.8.8")
    ensure_allowed(target, allow_public=True)  # no raise


def test_scope_guard_allows_private():
    target = parse_target("192.168.0.1")
    ensure_allowed(target, allow_public=False)  # no raise


def test_hostname_treated_as_public_by_default():
    target = parse_target("example.com")
    assert target.hostname == "example.com"
    with pytest.raises(ScopeError):
        ensure_allowed(target, allow_public=False)
