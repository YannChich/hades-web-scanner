"""
csp — reads Content-Security-Policy headers the way browsers do.

Three rules that a naive ``split(";")`` gets wrong, each checked against Chromium:

* a response may carry several policies (repeated headers, or one header with commas). They all apply,
  so a script or a frame must be allowed by every one of them;
* when a policy repeats a directive, the first occurrence counts and the others are ignored;
* a directive with an empty list allows nothing, exactly like ``'none'``.
"""
from __future__ import annotations

from urllib.parse import ParseResult, urlparse

from bs4 import BeautifulSoup, NavigableString, Tag

from scanner.html_attrs import attr

Policy = dict[str, list[str]]

_DEFAULT_PORTS = {"http": 80, "https": 443}
_OUTER = frozenset({"[document]", "html", "head"})
_HEAD_TAGS = _OUTER | {"base", "link", "meta", "noscript", "script", "style", "template", "title"}


def parse_policies(header: str) -> list[Policy]:
    """The policies in a header value, each as {directive: [sources]}, lowercased except for paths."""
    policies: list[Policy] = []
    for text in header.split(","):
        policy: Policy = {}
        for part in text.split(";"):
            tokens = part.split()
            if tokens:
                policy.setdefault(tokens[0].lower(), [_normalise(token) for token in tokens[1:]])
        if policy:
            policies.append(policy)
    return policies


def sources(policy: Policy, *directives: str) -> list[str] | None:
    """The source list of the first of *directives* that the policy sets, or None if it sets none."""
    return next((policy[name] for name in directives if name in policy), None)


def _normalise(source: str) -> str:
    """Lowercase what browsers compare without case: everything but the path of a host source."""
    scheme, separator, rest = source.rpartition("://")
    host, slash, path = rest.partition("/")
    return source.lower() if source.startswith("'") else f"{scheme}{separator}{host}".lower() + slash + path


def meta_policies(html: str) -> list[Policy]:
    """The policies a page sets with ``<meta http-equiv="Content-Security-Policy">``. They apply on top of
    the header's, but browsers ignore them outside <head>, and never read these three directives there."""
    if "content-security-policy" not in html.lower():
        return []
    policies: list[Policy] = []
    for node in BeautifulSoup(html, "html.parser").descendants:
        if not isinstance(node, Tag):
            if type(node) is NavigableString and node.strip() and node.parent and node.parent.name in _OUTER:
                break                                    # text there starts the body
        elif node.name not in _HEAD_TAGS:
            break                                        # so does any other element
        elif node.name == "meta" and attr(node, "http-equiv").strip().lower() == "content-security-policy":
            policies += parse_policies(attr(node, "content"))
    for policy in policies:
        for ignored in ("frame-ancestors", "report-uri", "sandbox"):
            policy.pop(ignored, None)
    return [policy for policy in policies if policy]


def matching_source(source_list: list[str], url: str, page_url: str) -> str | None:
    """The host, scheme, ``*`` or ``'self'`` source that lets *url* load on *page_url*, or None.

    Nonces and hashes are not looked at: they allow one element, not a place to load from.
    """
    page, target = urlparse(page_url), urlparse(url)
    return next((s for s in source_list if _matches(s, target, page)), None)


def _matches(source: str, target: ParseResult, page: ParseResult) -> bool:
    if source == "'self'":
        return (target.hostname == page.hostname and _scheme_allowed(page.scheme, target.scheme)
                and _port_allowed(_port(page), page.scheme, target))
    if source.startswith("'"):
        return False
    if source == "*":
        return target.scheme in ("http", "https")
    if source.endswith(":") and "/" not in source:
        return _scheme_allowed(source[:-1], target.scheme)
    scheme, separator, rest = source.partition("://")
    if not separator:
        scheme, rest = page.scheme, source
    authority, slash, path = rest.partition("/")
    host, _, port = authority.partition(":")
    name = target.hostname or ""
    if host.startswith("*."):
        host_ok = name.endswith(host[1:])
    else:
        host_ok = host == "*" or name == host
    if port.isdigit():
        port_ok = _port_allowed(int(port), scheme, target)
    else:
        port_ok = port == "*" or _port(target) == _DEFAULT_PORTS.get(target.scheme)
    wanted, actual = slash + path.partition("?")[0], target.path or "/"
    path_ok = wanted in ("", "/") or (actual.startswith(wanted) if wanted.endswith("/") else actual == wanted)
    return host_ok and port_ok and path_ok and _scheme_allowed(scheme, target.scheme)


def _scheme_allowed(allowed: str, actual: str) -> bool:
    """An http source also covers https: browsers accept the secure version of what is allowed."""
    return allowed == actual or (allowed == "http" and actual == "https")


def _port_allowed(port: int | None, scheme: str, target: ParseResult) -> bool:
    upgraded = port == 80 and scheme == "http" and target.scheme == "https" and _port(target) == 443
    return _port(target) == port or upgraded


def _port(parts: ParseResult) -> int | None:
    try:
        return parts.port or _DEFAULT_PORTS.get(parts.scheme)
    except ValueError:
        return None
