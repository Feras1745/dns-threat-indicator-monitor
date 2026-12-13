"""Unit tests for dns_monitor.cleaning.clean_domain."""

import pytest

from dns_monitor.cleaning import clean_domain


@pytest.mark.parametrize(
    "raw, expected",
    [
        (" A.Bad.Test. ", "a.bad.test"),  # trim, lowercase, one trailing dot
        ("_sip.example", "_sip.example"),  # underscore is allowed
        ("Bad[.]Test", "bad.test"),  # defanged with [.]
        ("bad(.)test", "bad.test"),  # defanged with (.)
    ],
)
def test_valid_domains_are_cleaned(raw, expected):
    assert clean_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",  # empty text
        "   ",  # only spaces
        "bad.test..",  # only one trailing dot is removed, leaving an empty label
        "-bad.test",  # label starts with a hyphen
        "bad-.test",  # label ends with a hyphen
        "bad test",  # space inside is not allowed
        "a" * 64 + ".test",  # label longer than 63 characters
    ],
)
def test_invalid_domains_return_none(raw):
    assert clean_domain(raw) is None


def test_label_of_63_characters_is_allowed():
    label = "a" * 63
    assert clean_domain(label + ".test") == label + ".test"


def test_domain_longer_than_253_characters_is_rejected():
    long_domain = ".".join(["a" * 63] * 4)  # 255 characters
    assert len(long_domain) > 253
    assert clean_domain(long_domain) is None


def test_none_and_non_text_return_none():
    assert clean_domain(None) is None
    assert clean_domain(123) is None


def test_other_characters_are_rejected():
    assert clean_domain("bad!.test") is None
    assert clean_domain("bád.test") is None


def test_hidden_line_break_is_rejected():
    assert clean_domain("bad\n.test") is None
