import pytest

from radar.core.classify import classify
from radar.core.normalize import normalize_value


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("example[.]com", "example.com"),
        ("example(.)com", "example.com"),
        ("example{.}com", "example.com"),
        ("example[.com", "example.com"),
        ("example.]com", "example.com"),
    ],
)
def test_refangs_domain(value, expected):
    assert normalize_value(value) == expected
    assert classify(value).type == "domain"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("hxxps://Example[.]com/path", "https://example.com/path"),
        ("hxxp://Example[.]com/path", "http://example.com/path"),
        ("https[:]//Example[.]com/path", "https://example.com/path"),
        ("http[:]//Example[.]com/path", "http://example.com/path"),
        ("hxxps[:]//Example[.]com/path", "https://example.com/path"),
        ("https[://Example[.]com/path", "https://example.com/path"),
        ("https:]//Example[.]com/path", "https://example.com/path"),
        ("hxxps[://]Example[.]com/path", "https://example.com/path"),
    ],
)
def test_refangs_url(value, expected):
    indicator = classify(value)
    assert indicator.type == "url"
    assert indicator.normalized == expected


def test_hashes_lowercase_and_classify():
    assert classify(" A" * 32).type == "md5"
    assert classify("B" * 40).type == "sha1"
    assert classify("C" * 64).type == "sha256"
    assert normalize_value(("D" * 32) + "\n\t") == "d" * 32


def test_ip_classification():
    indicator = classify("8.8.8.8")
    assert indicator.type == "ip"
    assert indicator.normalized == "8.8.8.8"


def test_invalid_indicator():
    with pytest.raises(ValueError):
        classify("not an indicator")
