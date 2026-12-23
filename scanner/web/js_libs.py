"""
js_libs — flag known-vulnerable front-end JavaScript libraries by version (retire.js-style).

``tech_stack`` already *detects* which JS libraries and versions a page ships, but reports them only
as INFO context. This module takes the next step: it compares the detected version of a set of very
widely used libraries (jQuery, jQuery UI, jQuery Validation, AngularJS, Vue 2, Bootstrap, Lodash,
Underscore, Moment.js, Handlebars, DOMPurify, Select2, TinyMCE, Axios, SWFObject) against a curated
table of **documented vulnerable version ranges** and raises a finding when the shipped version is
known to be affected — the same idea as OWASP *retire.js* / Dependency-Check, reimplemented natively
for Hades' crawl.

OWASP files outdated, vulnerable client-side dependencies under **A06:2021 — Vulnerable and Outdated
Components** (CWE-1104 *Use of Unmaintained Third Party Components*, with the per-CVE weakness, usually
XSS/CWE-79 or prototype pollution/CWE-1321, named in the finding).

The module is **passive and detection-only**: it parses the HTML Hades already fetched, extracts the
library + version from ``<script src>`` and ``<link rel=stylesheet>`` URLs (filenames, CDN path
segments including the ``@version`` form, WordPress ``?ver=``) and from the version banner at the top of
the site's own script files, and never sends an exploit. To stay low-false-positive it reports **only**
a version it confidently extracted that falls inside a documented vulnerable range — a library whose
version can't be read is left unreported.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.html_attrs import attr, rel_tokens

MODULE = "js_libs"

_MAX_PAGES = 8  # example pages listed per finding


@dataclass(frozen=True)
class _Vuln:
    """A documented vulnerable range: versions ``< below`` (and ``>= at_least`` when set) are affected."""

    below: str
    cve: str
    severity: Severity
    summary: str
    at_least: str | None = None


@dataclass(frozen=True)
class _Lib:
    """A tracked library: how to read its version from a ``src`` URL, and its vulnerable ranges."""

    name: str
    patterns: list[str]
    vulns: list[_Vuln] = field(default_factory=list)


# Curated, conservative table. Each range is tied to a well-known CVE so a finding is defensible.
# Ranges are ordered most-severe first within a library; the first matching range wins.
_LIBS: list[_Lib] = [
    _Lib(
        "jQuery",
        [r"(?:^|/)jquery[-.@](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js",
         r"/jquery/(\d+\.\d+(?:\.\d+)?)/",
         # Tight ?ver= form: the filename must BE jquery(.slim)(.min).js, so a plug-in such as
         # jquery.validate.min.js?ver=… is never misattributed to jQuery itself.
         r"jquery(?:\.slim)?(?:\.min)?\.js[?&]ver=(\d+\.\d+(?:\.\d+)?)"],
        [_Vuln("3.5.0", "CVE-2020-11022 / CVE-2020-11023", Severity.MEDIUM,
               "passing untrusted HTML to a jQuery DOM method (.html()/.append()/…) can execute script"),
         _Vuln("1.9.0", "CVE-2012-6708 / CVE-2015-9251", Severity.MEDIUM,
               "cross-site scripting via jQuery selector/ajax handling in very old 1.x")],
    ),
    _Lib(
        "jQuery UI",
        [r"jquery[-.]ui[-.](\d+\.\d+(?:\.\d+)?)", r"/jqueryui/(\d+\.\d+(?:\.\d+)?)/"],
        [_Vuln("1.13.2", "CVE-2022-31160", Severity.MEDIUM,
               "XSS in the checkboxradio widget when a crafted value is rendered as a label")],
    ),
    _Lib(
        "AngularJS",
        [r"(?:^|/)angular(?:js)?[-.](\d+\.\d+\.\d+)", r"/angular(?:js|\.js)?/(\d+\.\d+\.\d+)/"],
        [_Vuln("1.8.0", "CVE-2020-7676 / CVE-2019-10768", Severity.MEDIUM,
               "XSS and prototype pollution in AngularJS (end-of-life since 2022 — unmaintained)",
               at_least="1.0.0")],
    ),
    _Lib(
        "Bootstrap",
        [r"(?:^|/)bootstrap[-.@](\d+\.\d+\.\d+)", r"/(?:twitter-)?bootstrap/(\d+\.\d+\.\d+)/",
         r"bootstrap(?:\.min)?\.css[^\"'?]*[?&]ver=(\d+\.\d+\.\d+)"],
        [_Vuln("4.3.1", "CVE-2019-8331", Severity.MEDIUM,
               "XSS via the data-template / data-content tooltip & popover attributes", at_least="4.0.0"),
         _Vuln("3.4.1", "CVE-2019-8331 / CVE-2018-14041", Severity.MEDIUM,
               "XSS via data-* attributes in the 3.x tooltip/popover/scrollspy components",
               at_least="3.0.0")],
    ),
    _Lib(
        "Lodash",
        [r"(?:^|/)lodash[-.](\d+\.\d+\.\d+)", r"/lodash\.js/(\d+\.\d+\.\d+)/"],
        [_Vuln("4.17.21", "CVE-2021-23337 / CVE-2020-8203", Severity.MEDIUM,
               "command injection via _.template and prototype pollution via _.set/_.merge")],
    ),
    _Lib(
        "Moment.js",
        [r"(?:^|/)moment[-.](\d+\.\d+\.\d+)", r"/moment\.js/(\d+\.\d+\.\d+)/"],
        [_Vuln("2.29.4", "CVE-2022-31129 / CVE-2022-24785", Severity.MEDIUM,
               "ReDoS and path traversal (locale loading) — also deprecated/maintenance-only")],
    ),
    _Lib(
        "Handlebars",
        [r"(?:^|/)handlebars[-.@](\d+\.\d+\.\d+)", r"/handlebars\.js/(\d+\.\d+\.\d+)/"],
        [_Vuln("4.7.7", "CVE-2021-23369 / CVE-2021-23383", Severity.HIGH,
               "remote code execution via prototype pollution when compiling a template with options")],
    ),
    _Lib(
        "jQuery Validation",
        [r"jquery[-.]validat(?:e|ion)[-.@](\d+\.\d+\.\d+)",
         r"/jquery-validation/(\d+\.\d+\.\d+)/",
         r"jquery\.validate(?:\.min)?\.js[?&]ver=(\d+\.\d+\.\d+)"],
        [_Vuln("1.19.5", "CVE-2021-43306 / CVE-2022-31147", Severity.MEDIUM,
               "regular-expression denial of service (ReDoS) in the URL/e-mail validators")],
    ),
    _Lib(
        "Vue",
        [r"(?:^|/)vue[-.@](\d+\.\d+\.\d+)", r"/vue(?:js)?/(\d+\.\d+\.\d+)/"],
        [_Vuln("3.0.0", "Vue 2.x end-of-life (2023-12-31)", Severity.LOW,
               "Vue 2 reached end-of-life on 2023-12-31 and no longer receives security fixes; "
               "known issues (e.g. the vue-template-compiler XSS surface) will not be patched",
               at_least="2.0.0")],
    ),
    _Lib(
        "DOMPurify",
        [r"(?:^|/)dompurify[-.@](\d+\.\d+\.\d+)", r"/dompurify/(\d+\.\d+\.\d+)/"],
        [_Vuln("2.5.0", "CVE-2024-45801 / CVE-2024-47875", Severity.MEDIUM,
               "mutation-XSS sanitiser bypass — crafted markup survives sanitisation and executes"),
         _Vuln("3.1.3", "CVE-2024-45801 / CVE-2024-47875", Severity.MEDIUM,
               "mutation-XSS sanitiser bypass — crafted markup survives sanitisation and executes",
               at_least="3.0.0")],
    ),
    _Lib(
        "Underscore",
        [r"(?:^|/)underscore[-.@](\d+\.\d+\.\d+)", r"/underscore\.js/(\d+\.\d+\.\d+)/",
         r"/underscore/(\d+\.\d+\.\d+)/"],
        [_Vuln("1.12.1", "CVE-2021-23358", Severity.MEDIUM,
               "arbitrary code injection via the _.template function when a property name is "
               "attacker-controlled", at_least="1.3.2")],
    ),
    _Lib(
        "Select2",
        [r"(?:^|/)select2[-.@](\d+\.\d+\.\d+)", r"/select2/(\d+\.\d+\.\d+)/"],
        [_Vuln("4.0.8", "CVE-2016-10744", Severity.MEDIUM,
               "cross-site scripting: option text is rendered as HTML in the results dropdown")],
    ),
    _Lib(
        "TinyMCE",
        [r"(?:^|/)tinymce[-.@](\d+\.\d+\.\d+)", r"/tinymce/(\d+\.\d+\.\d+)/"],
        [_Vuln("5.10.7", "CVE-2022-23494", Severity.MEDIUM,
               "mutation-XSS in the editor's content handling (5.x)"),
         _Vuln("6.3.1", "CVE-2022-23494", Severity.MEDIUM,
               "mutation-XSS in the editor's content handling (6.x)", at_least="6.0.0")],
    ),
    _Lib(
        "Axios",
        [r"(?:^|/)axios[-.@](\d+\.\d+\.\d+)", r"/axios/(\d+\.\d+\.\d+)/"],
        [_Vuln("0.21.1", "CVE-2020-28168", Severity.MEDIUM,
               "server-side request forgery: a redirect to an internal address bypasses the proxy "
               "configuration and is followed"),
         _Vuln("0.28.0", "CVE-2023-45857", Severity.MEDIUM,
               "the XSRF-TOKEN cookie is attached to cross-site requests, leaking the CSRF token to a "
               "third-party host", at_least="0.8.1"),
         _Vuln("1.6.0", "CVE-2023-45857", Severity.MEDIUM,
               "the XSRF-TOKEN cookie is attached to cross-site requests, leaking the CSRF token to a "
               "third-party host", at_least="1.0.0")],
    ),
    _Lib(
        "SWFObject",
        [r"(?:^|/)swfobject[-.@](\d+\.\d+(?:\.\d+)?)", r"/swfobject/(\d+\.\d+(?:\.\d+)?)/"],
        [_Vuln("999.0.0", "SWFObject / Adobe Flash end-of-life", Severity.LOW,
               "SWFObject embeds Adobe Flash, which reached end-of-life on 2020-12-31 and is blocked by "
               "all modern browsers; the library itself is unmaintained since 2.2 (2010)",
               at_least="0.0.0")],
    ),
]

# Pre-compile every pattern once.
_COMPILED: list[tuple[_Lib, list[re.Pattern[str]]]] = [
    (lib, [re.compile(p, re.IGNORECASE) for p in lib.patterns]) for lib in _LIBS
]

# Distinctive version banners printed at the top of the (minified) library files. When a library is
# inlined into the page, bundled, or self-hosted as a plain ``jquery.min.js``, the ``src`` URL carries
# no version but the banner still does. Only unambiguous banners are listed, and each must *open* its
# comment line: a plug-in saying "Requires jQuery v1.7.2" does not ship jQuery 1.7.2.
_BANNER_START = r"(?:^[ \t]*\*?|/[/*][*!]*)[ \t]*(?:@license[ \t]+)?"
_BANNERS: list[tuple[str, re.Pattern[str]]] = [
    (name, re.compile(_BANNER_START + banner + r"(\d+\.\d+\.\d+)(?![\d.]*\+)", re.IGNORECASE | re.MULTILINE))
    for name, banner in (
        ("jQuery UI", r"jQuery UI[ \-]+v?"),
        ("jQuery", r"jQuery(?: JavaScript Library)? v"),
        ("jQuery Validation", r"jQuery Validation Plugin[ \-]+v?"),
        ("AngularJS", r"AngularJS v"),
        ("Vue", r"Vue\.js v"),
        ("Bootstrap", r"Bootstrap v"),
        ("Underscore", r"Underscore\.js "),
        ("Handlebars", r"handlebars v"),
        ("DOMPurify", r"DOMPurify "),
        ("Select2", r"Select2 "),
        ("TinyMCE", r"TinyMCE version "),
        ("TinyMCE", r"Copyright \(c\) Tiny Technologies, Inc\.(?:(?!\*/)[\s\S]){0,400}?\* Version: "),   # 5.x
        ("Moment.js", r"moment\.js\s+//! version : "),
        ("Axios", r"axios v"),
    )
]


def _parse(version: str) -> tuple[int, ...]:
    """Parse a dotted version into an int tuple, ignoring any non-numeric suffix (``1.2.3`` → (1,2,3))."""
    parts: list[int] = []
    for chunk in version.split("."):
        m = re.match(r"\d+", chunk)
        if not m:
            break
        parts.append(int(m.group()))
    return tuple(parts)


def _lt(a: str, b: str) -> bool:
    """True when version *a* is strictly older than version *b* (zero-padded component compare)."""
    pa, pb = _parse(a), _parse(b)
    if not pa or not pb:
        return False
    width = max(len(pa), len(pb))
    pa += (0,) * (width - len(pa))
    pb += (0,) * (width - len(pb))
    return pa < pb


def _match_vuln(lib: _Lib, version: str) -> _Vuln | None:
    """Return the first (most-severe) vulnerable range *version* falls into, or None."""
    for v in lib.vulns:
        if v.at_least is not None and _lt(version, v.at_least):
            continue
        if _lt(version, v.below):
            return v
    return None


def _extract(src: str) -> tuple[str, str] | None:
    """Return (library name, version) if *src* identifies a tracked library with a readable version."""
    for lib, patterns in _COMPILED:
        for pat in patterns:
            m = pat.search(src)
            if m:
                return lib.name, m.group(1)
    return None


def _extract_banners(text: str) -> list[tuple[str, str]]:
    """Return the distinct (library, version) pairs announced by version banners in *text*."""
    return list(dict.fromkeys((name, m.group(1)) for name, pat in _BANNERS for m in pat.finditer(text)))


def _scripts(soup: BeautifulSoup) -> list[str]:
    out: list[str] = []
    for el in soup.find_all("script"):
        src = attr(el, "src")
        if src:
            out.append(src.strip())
    return out


# ``rel`` values on a <link> that point at a library asset worth version-reading. Some libraries
# (Bootstrap, Select2) ship their recognisable version only in a CSS URL, not a <script> src.
_STYLE_RELS = {"stylesheet", "preload", "prefetch", "modulepreload"}


def _stylesheets(soup: BeautifulSoup) -> list[str]:
    """Return href URLs of <link> elements that reference a stylesheet/preloaded asset."""
    out: list[str] = []
    for el in soup.find_all("link"):
        if not rel_tokens(el) & _STYLE_RELS:
            continue
        href = attr(el, "href")
        if href:
            out.append(href.strip())
    return out


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    lib_by_name = {lib.name: lib for lib in _LIBS}
    seen: dict[tuple[str, str], tuple[set[str], str]] = {}    # (library, version) → (page urls, example src)
    detected_versions: set[tuple[str, str]] = set()
    inspected = 0

    for url, html in pages.items():
        if not html:
            continue
        inspected += 1
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:  # noqa: BLE001 — an unparseable page is not a signal
            continue
        for src in _scripts(soup) + _stylesheets(soup):
            hit = _extract(src)
            if not hit:
                continue
            detected_versions.add(hit)
            seen.setdefault(hit, (set(), urljoin(url, src)))[0].add(url)

        # Also read version banners of libraries inlined in the page.
        for hit in _extract_banners(html):
            detected_versions.add(hit)
            seen.setdefault(hit, (set(), f"inline banner on {url}"))[0].add(url)

    # …and those of the site's own script files, whose name often says nothing about the version.
    for script_url, script in engine.get_scripts().items():
        for hit in _extract_banners(script.text):
            detected_versions.add(hit)
            seen.setdefault(hit, (set(), f"{script_url} (version banner)"))[0].add(script.page)

    findings: list[Finding] = []
    for (name, version), (seen_on, example_src) in sorted(seen.items(), key=lambda item: item[0]):
        lib = lib_by_name[name]
        vuln = _match_vuln(lib, version)
        if vuln is None:
            continue
        example_pages = sorted(seen_on)[:_MAX_PAGES]
        more = len(seen_on) - len(example_pages)
        evidence = [
            ev.note(f"{name} {version} is vulnerable ({vuln.cve}); fixed in {vuln.below}"),
            ev.note(f"script: {example_src}"),
        ]
        evidence += [ev.note(f"seen on: {p}") for p in example_pages]
        if more > 0:
            evidence.append(ev.note(f"… and {more} more page(s)"))
        findings.append(Finding(
            module=MODULE,
            title=f"Vulnerable JavaScript Library: {name} {version}",
            description=(
                f"The page loads {name} {version}, which is affected by {vuln.cve}: {vuln.summary}. "
                f"The issue is fixed in {name} {vuln.below} or later. Outdated, vulnerable client-side "
                "components are OWASP A06:2021; the shipped version was read passively from the "
                "file's URL or version banner (detection-only, no exploit sent). Whether the flaw is reachable depends "
                "on how the application uses the library, so confirm against the specific CVE."),
            severity=vuln.severity,
            recommendation=(
                f"Upgrade {name} to {vuln.below} or later (ideally the current release) and re-test. "
                "Pin third-party libraries to a specific, supported version, track them with an SCA tool "
                "(OWASP Dependency-Check / retire.js) in CI, and drop end-of-life libraries that no "
                "longer receive security fixes."),
            raw={"library": name, "version": version, "fixed_in": vuln.below, "cve": vuln.cve,
                 "pages": len(seen_on), "confidence": "high", "evidence": evidence},
        ))

    if findings:
        logger.info(f"js_libs: {len(findings)} vulnerable JS library version(s) detected")
        return findings

    if detected_versions:
        libs_desc = ", ".join(f"{n} {v}" for n, v in sorted(detected_versions))
        detail = (f"Inspected {inspected} crawled page(s) and read these library versions: {libs_desc}. "
                  "None falls in a known-vulnerable range tracked by Hades.")
    elif inspected:
        detail = (f"Inspected {inspected} crawled page(s); no tracked JavaScript library with a readable "
                  "version was found.")
    else:
        detail = "No pages were captured in the crawl, so there was nothing to inspect for JS libraries."
    return [Finding(MODULE, "JavaScript Libraries: No Known-Vulnerable Version Detected", detail,
                    Severity.INFO, "", {"pages": inspected, "confidence": "high"})]
