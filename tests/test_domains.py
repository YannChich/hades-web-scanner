"""scanner/domains.py — registrable-domain and same-site decisions."""

from __future__ import annotations

import pytest

from scanner.domains import is_ip, platform_of, registrable_domain, same_site


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("a.b.example.com", "example.com"),
        ("EXAMPLE.com.", "example.com"),
        ("example.com:8443", "example.com"),
        ("www.example.co.uk", "example.co.uk"),
        ("shop.example.com.au", "example.com.au"),
        ("me.example.id.au", "example.id.au"),
        ("mail.web.de", "web.de"),  # "web" is only a suffix in some countries
        ("x.t.co", "t.co"),
        ("deep.app.github.io", "app.github.io"),
        ("bucket.s3.amazonaws.com", "bucket.s3.amazonaws.com"),
        ("co.uk", None),
        ("github.io", None),
        ("com", None),
        ("localhost", None),
        ("10.0.0.5", None),
        ("[2001:db8::1]:443", None),
        ("", None),
    ],
)
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("www.example.com", "api.example.com", True),
        ("example.com:8443", "example.com", True),
        ("a.co.uk", "b.co.uk", False),
        ("alice.github.io", "bob.github.io", False),
        ("notexample.com", "example.com", False),
        ("10.0.0.5", "10.0.0.5", True),
        ("10.0.0.5", "192.168.0.5", False),
        ("localhost", "localhost:3000", True),
        ("", "", False),
    ],
)
def test_same_site(a, b, expected):
    assert same_site(a, b) is expected


def test_platform_and_ip_helpers():
    assert platform_of("shop.myshopify.com") == "myshopify.com"
    assert platform_of("example.com") is None
    assert is_ip("[::1]:80") and is_ip("127.0.0.1") and not is_ip("1.2.3")
