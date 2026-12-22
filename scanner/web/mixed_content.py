"""
mixed_content — flag HTTPS pages that reference resources over cleartext ``http://``.

When a page served over HTTPS pulls in a sub-resource over plain ``http://``, the encryption of the
main document is undermined (CWE-319, *Cleartext Transmission of Sensitive Information*):

* **Active mixed content** — a ``<script>``, ``<link rel=stylesheet>``, ``<iframe>``, ``<object>`` or
  ``<embed>`` loaded over HTTP can be rewritten by a network attacker to run arbitrary code in the
  secure page's origin. Modern browsers block this outright, but its *presence* is a real
  misconfiguration (it breaks the page on a strict browser and signals an insecure dependency).
* **Form posting over HTTP** — a ``<form action="http://…">`` on a secure page submits its fields
  (credentials, tokens, personal data) in cleartext. Browsers warn but do not always block it.
* **Passive mixed content** — an ``<img>``, ``<audio>``, ``<video>`` or ``<source>`` over HTTP leaks
  the request and can be swapped by an attacker, though it cannot execute code.

This module is **detection only and passive**: it parses the HTML Hades already fetched during the
crawl and never issues a request of its own. Only pages whose *own* URL is HTTPS are inspected (a page
served over HTTP has no secure context to downgrade). Protocol-relative (``//host``) and relative
references are safe — they inherit the page scheme — so only absolute ``http://`` URLs are reported.
"""
from __future__ import annotations

from urllib.parse import urlparse

from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.html_attrs import attr, rel_tokens

MODULE = "mixed_content"

# Tag/attribute pairs that pull in a sub-resource, grouped by the risk their cleartext load carries.
# (tag, attribute, human label)
_ACTIVE: tuple[tuple[str, str, str], ...] = (
    ("script", "src", "script"),
    ("link", "href", "stylesheet/link"),      # filtered to rel=stylesheet/preload/import below
    ("iframe", "src", "iframe"),
    ("object", "data", "object"),
    ("embed", "src", "embed"),
)
_PASSIVE: tuple[tuple[str, str, str], ...] = (
    ("img", "src", "image"),
    ("audio", "src", "audio"),
    ("video", "src", "video"),
    ("source", "src", "media source"),
    ("track", "src", "track"),
)

_MAX_EXAMPLES = 8          # cap the URLs listed in one finding's evidence so a noisy page stays legible


def _is_http(url: str) -> bool:
    """True only for an absolute cleartext ``http://`` URL (not https, protocol-relative or relative)."""
    try:
        return urlparse(url.strip()).scheme == "http"
    except Exception:  # noqa: BLE001
        return False


def _is_https_page(url: str) -> bool:
    try:
        return urlparse(url).scheme == "https"
    except Exception:  # noqa: BLE001
        return False


def _collect(soup: BeautifulSoup, specs) -> list[tuple[str, str]]:
    """Return (label, url) for every cleartext http:// resource matching *specs* in the page."""
    hits: list[tuple[str, str]] = []
    for tag, name, label in specs:
        for el in soup.find_all(tag):
            # <link> only carries a sub-resource for stylesheet/preload/modulepreload/import rels.
            if tag == "link":
                rels = rel_tokens(el)
                if not rels & {"stylesheet", "preload", "modulepreload", "import", "prefetch"}:
                    continue
            val = attr(el, name)
            if val and _is_http(val):
                hits.append((label, val.strip()))
    return hits


def _collect_forms(soup: BeautifulSoup) -> list[str]:
    """Return the http:// action of every form posting over cleartext."""
    out: list[str] = []
    for form in soup.find_all("form"):
        action = attr(form, "action")
        if action and _is_http(action):
            out.append(action.strip())
    return out


def _finding(category: str, severity: Severity, hits: list[str], pages: list[str],
             title: str, impact: str, rec: str) -> Finding:
    examples = hits[:_MAX_EXAMPLES]
    more = len(hits) - len(examples)
    evidence = [ev.note(f"{len(hits)} cleartext reference(s) across {len(pages)} HTTPS page(s)")]
    evidence += [ev.note(f"http:// {u}") for u in examples]
    if more > 0:
        evidence.append(ev.note(f"… and {more} more"))
    evidence.append(ev.note(f"example secure page: {pages[0]}"))
    return Finding(
        module=MODULE,
        title=title,
        description=(f"{len(hits)} resource(s) are loaded over cleartext http:// from HTTPS page(s). "
                     f"{impact} Detection is passive — Hades parsed the already-fetched HTML and made "
                     "no request of its own."),
        severity=severity,
        recommendation=rec,
        raw={"category": category, "count": len(hits), "pages": len(pages),
             "examples": examples, "confidence": "high", "evidence": evidence},
    )


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    active_hits: list[str] = []
    passive_hits: list[str] = []
    form_hits: list[str] = []
    active_pages: list[str] = []
    passive_pages: list[str] = []
    form_pages: list[str] = []
    https_pages = 0

    for url, html in pages.items():
        if not _is_https_page(url) or not html:
            continue
        https_pages += 1
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:  # noqa: BLE001 — unparseable page is not a signal
            continue

        a = _collect(soup, _ACTIVE)
        if a:
            active_hits += [u for _, u in a]
            active_pages.append(url)
        p = _collect(soup, _PASSIVE)
        if p:
            passive_hits += [u for _, u in p]
            passive_pages.append(url)
        f = _collect_forms(soup)
        if f:
            form_hits += f
            form_pages.append(url)

    findings: list[Finding] = []

    if form_hits:
        findings.append(_finding(
            "form", Severity.HIGH, form_hits, form_pages,
            "Form Submits Over Cleartext HTTP from an HTTPS Page",
            "Form fields (which may include credentials or tokens) are sent unencrypted and can be "
            "read or altered by any network attacker on the path.",
            "Point every form 'action' on a secure page at an https:// URL (or a relative path), and "
            "serve the handling endpoint over HTTPS with HSTS."))

    if active_hits:
        findings.append(_finding(
            "active", Severity.MEDIUM, active_hits, active_pages,
            "Active Mixed Content (script/style/iframe over HTTP)",
            "A network attacker can rewrite these HTTP sub-resources to execute code in the secure "
            "page's origin; modern browsers block them, which also breaks the page.",
            "Load every script, stylesheet, iframe and object over https:// (or protocol-relative "
            "//host). Add a 'Content-Security-Policy: upgrade-insecure-requests' as a safety net."))

    if passive_hits:
        findings.append(_finding(
            "passive", Severity.LOW, passive_hits, passive_pages,
            "Passive Mixed Content (media over HTTP)",
            "These HTTP images/media leak the request and can be swapped in transit, though they "
            "cannot execute code.",
            "Serve images, audio and video over https://, and consider "
            "'Content-Security-Policy: upgrade-insecure-requests'."))

    if findings:
        logger.info(f"mixed_content: {sum(f.raw['count'] for f in findings)} cleartext reference(s)")
        return findings

    # Clean (or nothing to inspect) — report the posture so coverage is visible.
    if https_pages == 0:
        detail = ("No HTTPS pages were crawled (target served over HTTP, or no pages captured), so "
                  "there is no secure context to check for mixed content.")
    else:
        detail = (f"Inspected {https_pages} HTTPS page(s); every sub-resource and form action is "
                  "loaded over HTTPS (or a relative/protocol-relative URL). No mixed content found.")
    return [Finding(MODULE, "Mixed Content: None Detected", detail, Severity.INFO, "",
                    {"https_pages": https_pages, "confidence": "high"})]
