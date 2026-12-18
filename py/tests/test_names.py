import pytest

from ctwarden.names import normalize_dns_name, public_suffix, registrable_domain, reverse_labels, skeleton, to_unicode


@pytest.mark.parametrize("raw,want", [
    ("WWW.Example.COM.", "www.example.com"),
    ("*.example.com", "*.example.com"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("_dmarc.example.com", "_dmarc.example.com"),
    ("a..b", None),
    ("a.*.b", None),
    ("*", None),
    ("", None),
    ("exa mple.com", None),
    ("x" * 64 + ".com", None),
])
def test_normalize(raw, want):
    assert normalize_dns_name(raw) == want


def test_labels_and_suffixes():
    assert reverse_labels("www.example.com") == ["com", "example", "www"]
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("*.example.com") == "example.com"
    assert registrable_domain("co.uk") is None
    assert registrable_domain("user.github.io") == "user.github.io"   # private suffix section is used
    assert public_suffix("www.example.co.uk") == "co.uk"
    assert to_unicode("xn--bcher-kva") == "bücher"


def test_skeleton():
    assert skeleton("pаypal") == skeleton("paypal")          # Cyrillic а
    assert skeleton("rnicrosoft") == skeleton("microsoft")   # rn looks like m
    assert skeleton("g00gle") == skeleton("google")          # 0 -> O -> o
    assert skeleton("paypa1") == skeleton("paypal")          # 1 -> l
    assert skeleton("pay​pal") == skeleton("paypal")    # zero-width space is ignored
    assert skeleton("paypal") != skeleton("paypa")
