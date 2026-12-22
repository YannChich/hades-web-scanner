"""html_attrs — read HTML attributes as plain strings, whatever shape BeautifulSoup gives them."""
from __future__ import annotations

from bs4 import Tag


def attr(tag: Tag, name: str, default: str = "") -> str:
    """The value of *tag*'s attribute *name*, or *default* when it is absent.

    BeautifulSoup returns a list for the attributes HTML defines as space-separated (``rel``,
    ``class``…); those are joined back into the text the page contained.
    """
    value = tag.get(name)
    if value is None:
        return default
    return value if isinstance(value, str) else " ".join(value)


def rel_tokens(tag: Tag) -> set[str]:
    """The lowercase ``rel`` keywords of a ``<link>``."""
    return set(attr(tag, "rel").lower().split())
