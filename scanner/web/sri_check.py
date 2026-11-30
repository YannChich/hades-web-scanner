"""
sri_check — flag third-party scripts/styles loaded without Subresource Integrity (CWE-353).

When a page pulls a ``<script>`` or ``<link rel=stylesheet>`` from a **third-party origin** (a CDN, an
analytics vendor, a font/host service) without a Subresource-Integrity ``integrity`` attribute, the
page trusts whatever bytes that origin returns. If the CDN is compromised, serves a tampered build, or
is taken over, arbitrary JavaScript runs in the page's origin — the classic supply-chain / Magecart
vector. OWASP files this under A08 *Software and Data Integrity Failures*; the weakness is CWE-353
*Missing Support for Integrity Check*.

SRI fixes it: the ``integrity`` attribute pins a cryptographic hash of the expected resource, and the
browser refuses to run it if the bytes don't match. This module is **passive and detection-only**: it
parses the HTML Hades already fetched and reports **cross-origin** sub-resources that have no
``integrity`` attribute. Same-origin resources are skipped (you already control those bytes), as are
relative/inline/``data:`` references. A resource that *has* ``integrity`` is treated as protected.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "sri_check"

_MAX_EXAMPLES = 8


def _origin(url: str) -> tuple[str, str]:
    """(scheme, netloc) for *url*; ('','') if unparseable."""
    try:
        p = urlparse(url)
        return p.scheme.lower(), p.netloc.lower()
    except Exception:  # noqa: BLE001
        return "", ""


def _is_cross_origin(resource_url: str, page_url: str) -> bool:
    """True when *resource_url* resolves to a different host than *page_url* over http(s)."""
    resolved = urljoin(page_url, resource_url)
    r_scheme, r_host = _origin(resolved)
    _, p_host = _origin(page_url)
    if r_scheme not in ("http", "https") or not r_host:
        return False               # data:, blob:, javascript:, mailto:, relative-with-no-host → skip
    return r_host != p_host


def _collect(soup: "BeautifulSoup", page_url: str) -> tuple[list[str], list[str]]:
    """Return (unprotected third-party scripts, unprotected third-party stylesheets) for one page."""
    scripts: list[str] = []
    styles: list[str] = []

    for el in soup.find_all("script"):
        src = el.get("src")
        if not src or el.get("integrity"):
            continue
        if _is_cross_origin(src, page_url):
            scripts.append(urljoin(page_url, src.strip()))

    for el in soup.find_all("link"):
        rels = {r.lower() for r in (el.get("rel") or [])}
        # Only rels that actually load executable/renderable sub-resources benefit from SRI.
        if not rels & {"stylesheet", "preload", "modulepreload"}:
            continue
        href = el.get("href")
        if not href or el.get("integrity"):
            continue
        if _is_cross_origin(href, page_url):
            styles.append(urljoin(page_url, href.strip()))

    return scripts, styles


def _finding(category: str, severity: Severity, urls: list[str], pages: list[str],
             title: str, impact: str) -> Finding:
    examples = urls[:_MAX_EXAMPLES]
    more = len(urls) - len(examples)
    evidence = [ev.note(f"{len(urls)} third-party {category}(s) without integrity across "
                        f"{len(pages)} page(s)")]
    evidence += [ev.note(f"no SRI: {u}") for u in examples]
    if more > 0:
        evidence.append(ev.note(f"… and {more} more"))
    evidence.append(ev.note(f"example page: {pages[0]}"))
    return Finding(
        module=MODULE,
        title=title,
        description=(
            f"{len(urls)} cross-origin {category}(s) are loaded with no Subresource-Integrity "
            f"'integrity' attribute. {impact} The page therefore trusts whatever bytes the third party "
            "returns — if that origin is compromised or serves a tampered build, the browser runs it "
            "without complaint (CWE-353, supply-chain / A08). Detection is passive — Hades parsed the "
            "already-fetched HTML."),
        severity=severity,
        recommendation=(
            "Add an 'integrity' attribute (a sha384/sha256 hash of the exact file) plus "
            "'crossorigin=\"anonymous\"' to every third-party <script> and <link rel=stylesheet>. "
            "Pin to a specific, versioned URL (not a 'latest' alias, which changes and breaks the hash) "
            "and regenerate the hash on each upgrade; prefer self-hosting the asset where practical."),
        raw={"category": category, "count": len(urls), "pages": len(pages), "examples": examples,
             "confidence": "high", "evidence": evidence},
    )


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    script_urls: list[str] = []
    style_urls: list[str] = []
    script_pages: set[str] = set()
    style_pages: set[str] = set()
    inspected = 0

    for url, html in pages.items():
        if not html:
            continue
        inspected += 1
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:  # noqa: BLE001 — unparseable page is not a signal
            continue
        s, c = _collect(soup, url)
        if s:
            script_urls += s
            script_pages.add(url)
        if c:
            style_urls += c
            style_pages.add(url)

    # Dedupe resource URLs while preserving order (one CDN script linked from 30 pages = one entry).
    script_urls = list(dict.fromkeys(script_urls))
    style_urls = list(dict.fromkeys(style_urls))

    findings: list[Finding] = []
    if script_urls:
        findings.append(_finding(
            "script", Severity.MEDIUM, script_urls, sorted(script_pages),
            "Third-Party Script Without Subresource Integrity",
            "A tampered or compromised script executes arbitrary JavaScript in your origin (session "
            "theft, form skimming, redirects)."))
    if style_urls:
        findings.append(_finding(
            "stylesheet", Severity.LOW, style_urls, sorted(style_pages),
            "Third-Party Stylesheet/Preload Without Subresource Integrity",
            "A tampered stylesheet can restyle the page for clickjacking/UI-redress or exfiltrate data "
            "via CSS selectors; lower impact than a script but still an untrusted dependency."))

    if findings:
        logger.info(f"sri_check: {len(script_urls)} script(s) + {len(style_urls)} style(s) lack SRI")
        return findings

    detail = (f"Inspected {inspected} crawled page(s); every cross-origin script and stylesheet either "
              "carries an 'integrity' attribute or is same-origin. No missing-SRI issue found."
              if inspected else
              "No pages were captured in the crawl, so there was nothing to inspect for SRI.")
    return [Finding(MODULE, "Subresource Integrity: No Missing SRI Detected", detail,
                    Severity.INFO, "", {"pages": inspected, "confidence": "high"})]
