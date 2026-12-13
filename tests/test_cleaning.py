import pytest

from dns_monitor.cleaning import clean_domain


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("A.Bad.Test.", "a.bad.test"),
        ("  A.Bad.Test.  ", "a.bad.test"),
        ("_sip.example", "_sip.example"),
        ("Bad[.]Test", "bad.test"),
        ("bad(.)test", "bad.test"),
        ("a" * 63 + ".example", "a" * 63 + ".example"),
    ],
)
def test_clean_domain_valid(raw, expected):
    assert clean_domain(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        123,
        "",
        "   ",
        ".",
        "bad.test..",
        "..bad.test",
        "bad..test",
        "-bad.test",
        "bad-.test",
        "bad.-test",
        "bad test",
        "bad/test",
        "a" * 64 + ".test",
        ("a" * 63 + ".") * 4 + "aa",  # 254 chars after stripping trailing dot
    ],
)
def test_clean_domain_invalid(raw):
    assert clean_domain(raw) is None
