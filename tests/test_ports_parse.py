from __future__ import annotations

import pytest

from netscanner.ports import parse_ports
from netscanner.services import TOP_100_PORTS


def test_parse_top100():
    assert parse_ports("top100") == list(TOP_100_PORTS)


def test_parse_range():
    assert parse_ports("20-25") == [20, 21, 22, 23, 24, 25]


def test_parse_list():
    assert parse_ports("22,80,443") == [22, 80, 443]


def test_parse_mixed_and_dedup():
    assert parse_ports("80,80,20-22") == [20, 21, 22, 80]


def test_parse_reversed_range():
    assert parse_ports("25-20") == [20, 21, 22, 23, 24, 25]


def test_parse_out_of_range():
    with pytest.raises(ValueError, match="out of range"):
        parse_ports("70000")


def test_parse_empty():
    with pytest.raises(ValueError):
        parse_ports(" , ")
