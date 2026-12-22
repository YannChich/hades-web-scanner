"""scanner/html_attrs.py — attribute values as plain strings."""
import pytest
from bs4 import BeautifulSoup

from scanner.html_attrs import attr, rel_tokens


def _tag(html: str):
    return BeautifulSoup(html, "html.parser").find(True)


@pytest.mark.parametrize(("html", "name", "expected"), [
    ('<a href="/x">', "href", "/x"),
    ('<a class="a  b">', "class", "a b"),    # BeautifulSoup splits this one into a list
    ("<input disabled>", "disabled", ""),
    ('<input value="">', "value", ""),       # present but empty: the default must not replace it
    ("<input>", "value", "fallback"),
])
def test_attr(html, name, expected):
    assert attr(_tag(html), name, "fallback") == expected


def test_attr_defaults_to_an_empty_string():
    assert attr(_tag("<input>"), "value") == ""


def test_rel_tokens():
    assert rel_tokens(_tag('<link rel="Preload STYLESHEET">')) == {"preload", "stylesheet"}
    assert rel_tokens(_tag("<link>")) == set()
