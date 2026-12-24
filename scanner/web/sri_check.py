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
relative/inline/``data:`` references. A resource that carries ``integrity`` is treated as protected —
unless it is cross-origin and lacks a ``crossorigin`` attribute, in which case the browser cannot
validate the hash (no-cors → opaque response) and the SRI is non-functional; that case is reported
separately as an INFO "looks protected but isn't".

When the site also has a CSP that limits scripts to chosen hosts, the module checks whether it lets the
unprotected scripts in: a CSP says where a file comes from, never what it contains, so an otherwise good
policy does not help against a compromised CDN.
"""
from __future__ import annotations

from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.csp import Policy, matching_source, meta_policies, parse_policies, sources
from scanner.engine import Finding, ScanEngine, Severity
from scanner.html_attrs import attr, rel_tokens
from scanner.web.headers_check import restricts_script_hosts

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


def _collect(soup: BeautifulSoup, page_url: str) -> tuple[list[str], list[str], list[str]]:
    """Return (unprotected third-party scripts, unprotected third-party stylesheets, ineffective-SRI).

    The third list holds cross-origin resources that DO carry an ``integrity`` attribute but have no
    ``crossorigin`` attribute: a browser fetches them in no-cors mode, gets an opaque response it
    cannot hash, and the integrity check never applies — SRI that looks present but is non-functional.
    """
    scripts: list[str] = []
    styles: list[str] = []
    ineffective: list[str] = []

    def _ineffective(el, url: str) -> bool:
        # A bare `crossorigin` attribute is valid (equivalent to "anonymous") and has an empty value,
        # so presence — not truthiness — is what makes SRI effective on a cross-origin resource.
        return bool(el.get("integrity")) and not el.has_attr("crossorigin")

    for el in soup.find_all("script"):
        src = attr(el, "src")
        if not src or not _is_cross_origin(src, page_url):
            continue
        full = urljoin(page_url, src.strip())
        if el.get("integrity"):
            if _ineffective(el, full):
                ineffective.append(full)
        else:
            scripts.append(full)

    for el in soup.find_all("link"):
        rels = rel_tokens(el)
        # Only rels that actually load executable/renderable sub-resources benefit from SRI.
        if not rels & {"stylesheet", "preload", "modulepreload"}:
            continue
        href = attr(el, "href")
        if not href or not _is_cross_origin(href, page_url):
            continue
        full = urljoin(page_url, href.strip())
        if el.get("integrity"):
            if _ineffective(el, full):
                ineffective.append(full)
        else:
            styles.append(full)

    return scripts, styles, ineffective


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


def _trusting_sources(policies: list[Policy], url: str, page_url: str) -> list[str] | None:
    """The host sources through which *policies* allow the script *url*, or None when it isn't let in by
    its host (blocked, or allowed by a nonce)."""
    out: list[str] = []
    for policy in policies:
        allowed = sources(policy, "script-src-elem", "script-src", "default-src")
        if allowed is None:
            continue                                     # this policy says nothing about scripts
        if "'strict-dynamic'" in allowed:
            return None                                  # hosts are ignored: the nonce is what counts
        source = matching_source(allowed, url, page_url)
        if source is None:
            return None
        out.append(source)
    return out or None


def _csp_trust_finding(engine: ScanEngine, loads: list[tuple[str, str]], pages: dict[str, str]) -> Finding | None:
    """Unprotected scripts (as (page, url)) that a restrictive CSP lets in on the strength of their host."""
    try:
        header = parse_policies(engine.get().headers.get("content-security-policy", ""))
    except httpx.HTTPError:
        header = []
    trusted: dict[str, list[str]] = {}
    for page, url in loads:
        policies = header + meta_policies(pages[page])
        if url not in trusted and restricts_script_hosts(policies):
            allowed_by = _trusting_sources(policies, url, page)
            if allowed_by:
                trusted[url] = allowed_by
    if not trusted:
        return None
    evidence = [ev.note(f"script-src {' + '.join(dict.fromkeys(by))} lets in {url}")
                for url, by in list(trusted.items())[:_MAX_EXAMPLES]]
    if len(trusted) > _MAX_EXAMPLES:
        evidence.append(ev.note(f"… and {len(trusted) - _MAX_EXAMPLES} more"))
    return Finding(
        MODULE, "CSP Trusts Third-Party Scripts Without Integrity",
        f"The Content-Security-Policy limits scripts to chosen hosts, but {len(trusted)} script(s) from those "
        "hosts carry no 'integrity' attribute. A CSP checks where a file comes from, not what it contains: "
        "if the host is compromised, the altered script is allowed to run (CWE-353). The policy of the home "
        "page was used for every page.",
        Severity.INFO,
        "Add 'integrity' and 'crossorigin=\"anonymous\"' to these scripts or host them yourself, then narrow "
        "the CSP source to the exact file or folder instead of the whole host.",
        {"category": "csp_trust", "count": len(trusted), "examples": list(trusted)[:_MAX_EXAMPLES],
         "confidence": "high", "evidence": evidence})


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    script_urls: list[str] = []
    script_loads: list[tuple[str, str]] = []
    style_urls: list[str] = []
    ineffective_urls: list[str] = []
    script_pages: set[str] = set()
    style_pages: set[str] = set()
    ineffective_pages: set[str] = set()
    inspected = 0

    for url, html in pages.items():
        if not html:
            continue
        inspected += 1
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:  # noqa: BLE001 — unparseable page is not a signal
            continue
        s, c, ineff = _collect(soup, url)
        if s:
            script_urls += s
            script_loads += [(url, script) for script in s]
            script_pages.add(url)
        if c:
            style_urls += c
            style_pages.add(url)
        if ineff:
            ineffective_urls += ineff
            ineffective_pages.add(url)

    # Dedupe resource URLs while preserving order (one CDN script linked from 30 pages = one entry).
    script_urls = list(dict.fromkeys(script_urls))
    style_urls = list(dict.fromkeys(style_urls))
    ineffective_urls = list(dict.fromkeys(ineffective_urls))

    findings: list[Finding] = []
    if script_urls:
        findings.append(_finding(
            "script", Severity.MEDIUM, script_urls, sorted(script_pages),
            "Third-Party Script Without Subresource Integrity",
            "A tampered or compromised script executes arbitrary JavaScript in your origin (session "
            "theft, form skimming, redirects)."))
        trust = _csp_trust_finding(engine, script_loads, pages)
        if trust:
            findings.append(trust)
    if style_urls:
        findings.append(_finding(
            "stylesheet", Severity.LOW, style_urls, sorted(style_pages),
            "Third-Party Stylesheet/Preload Without Subresource Integrity",
            "A tampered stylesheet can restyle the page for clickjacking/UI-redress or exfiltrate data "
            "via CSS selectors; lower impact than a script but still an untrusted dependency."))

    if ineffective_urls:
        examples = ineffective_urls[:_MAX_EXAMPLES]
        more = len(ineffective_urls) - len(examples)
        evidence = [ev.note(f"{len(ineffective_urls)} cross-origin resource(s) with 'integrity' but no "
                            f"'crossorigin' across {len(ineffective_pages)} page(s)")]
        evidence += [ev.note(f"ineffective SRI: {u}") for u in examples]
        if more > 0:
            evidence.append(ev.note(f"… and {more} more"))
        findings.append(Finding(
            MODULE, "Ineffective Subresource Integrity (Missing crossorigin)",
            f"{len(ineffective_urls)} cross-origin resource(s) carry a Subresource-Integrity "
            "'integrity' attribute but no 'crossorigin' attribute. A browser fetches a cross-origin "
            "sub-resource without 'crossorigin' in no-cors mode, receives an opaque response it cannot "
            "read, and therefore cannot validate the hash — so the integrity check never applies. The "
            "SRI looks present but is non-functional: the page either silently fails to load the "
            "resource or runs it unverified, and the supply-chain protection the developer intended is "
            "absent (CWE-353, A08). Detection is passive — Hades parsed the already-fetched HTML.",
            Severity.INFO,
            "Add 'crossorigin=\"anonymous\"' alongside the existing 'integrity' attribute so the "
            "browser fetches the resource with CORS and can actually verify the hash. Ensure the "
            "third-party origin returns a permissive 'Access-Control-Allow-Origin' for the asset.",
            {"category": "ineffective_sri", "count": len(ineffective_urls),
             "pages": len(ineffective_pages), "examples": examples,
             "confidence": "high", "evidence": evidence}))

    if findings:
        logger.info(
            f"sri_check: {len(script_urls)} script(s) + {len(style_urls)} style(s) lack SRI, "
            f"{len(ineffective_urls)} ineffective")
        return findings

    detail = (f"Inspected {inspected} crawled page(s); every cross-origin script and stylesheet either "
              "carries an 'integrity' attribute or is same-origin. No missing-SRI issue found."
              if inspected else
              "No pages were captured in the crawl, so there was nothing to inspect for SRI.")
    return [Finding(MODULE, "Subresource Integrity: No Missing SRI Detected", detail,
                    Severity.INFO, "", {"pages": inspected, "confidence": "high"})]
