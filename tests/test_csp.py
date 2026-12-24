"""CSP and framing rules (scanner/csp.py, headers_check, clickjacking).

The expected results marked "browser" were observed in Chromium with the same headers.
"""
from __future__ import annotations

import httpx
import pytest
from _support import ScanEngine, Severity

from scanner.csp import matching_source, meta_policies, parse_policies
from scanner.web import clickjacking, headers_check
from scanner.web.headers_check import _csp_bypassable_sources, _csp_weaknesses

INLINE = "script-src allows 'unsafe-inline'"
EVAL = "script-src allows 'unsafe-eval'"
WILDCARD = "script-src is wildcard (*)"
SCHEME = "script-src allows a scheme-wide source (https:/http:)"
BYPASS = "script-src allowlists a JSONP/AngularJS-capable host"


def _labels(value: str) -> set[str]:
    return {label for _, label, _ in _csp_weaknesses(value)}


class TestParsePolicies:
    def test_commas_separate_policies_and_first_directive_wins(self):
        assert parse_policies("Script-Src 'self'; script-src *; ,, frame-ancestors") == [
            {"script-src": ["'self'"]}, {"frame-ancestors": []}]

    def test_empty(self):
        assert parse_policies("") == []

    def test_only_paths_keep_their_case(self):
        assert parse_policies("Script-Src 'SELF' HTTPS://CDN.test/Lib/ CDN.test:443/A Https:") == [
            {"script-src": ["'self'", "https://cdn.test/Lib/", "cdn.test:443/A", "https:"]}]


class TestScriptControl:
    def test_recommended_strict_policy_is_clean(self):  # browser: only the nonced script runs
        value = ("script-src 'nonce-r4nd0m' 'strict-dynamic' https: http: * 'unsafe-inline'; "
                 "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
                 "require-trusted-types-for 'script'")
        assert _labels(value) == set()

    @pytest.mark.parametrize("value, expected", [
        ("script-src 'none'; script-src *", set()),                                          # browser
        ("script-src 'none'; script-src-elem 'unsafe-inline' *", {INLINE, WILDCARD}),        # browser
        ("script-src 'unsafe-inline' 'self'; script-src-attr 'none'", {INLINE}),             # browser
        ("script-src 'self'; script-src-attr 'unsafe-inline'", {INLINE}),
        ("script-src * 'unsafe-inline', script-src 'nonce-n'", set()),                       # browser
        ("script-src 'unsafe-inline', frame-ancestors 'none'", {INLINE}),
        ("script-src 'unsafe-inline', script-src https:", set()),
        ("default-src 'unsafe-inline' https:", {INLINE, SCHEME}),
        ("script-src 'nonce-n' 'strict-dynamic' 'unsafe-eval'", {EVAL}),
        ("script-src https://*", {WILDCARD}),
    ])
    def test_what_the_browser_lets_through(self, value, expected):
        assert _labels(value) & {INLINE, EVAL, WILDCARD, SCHEME, BYPASS} == expected


class TestBypassableHosts:
    @pytest.mark.parametrize("source", [
        "https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/", "https://unpkg.com/vue@3.4.0/",
        "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js",
        "googleapis.com", "fonts.gstatic.com", "https://apis.google.com/js/platform.js", "'self'",
    ])
    def test_source_that_reaches_no_gadget(self, source):
        assert _csp_bypassable_sources([source]) == []

    @pytest.mark.parametrize("source", [
        "cdnjs.cloudflare.com", "https://cdnjs.cloudflare.com/ajax/libs/", "https://cdn.jsdelivr.net/npm/",
        "*.googleapis.com", "https://ajax.googleapis.com/ajax/libs/angularjs/1.6.0/angular.min.js",
        "//unpkg.com", "https://www.google.com:443/", "https://apis.google.com",
    ])
    def test_source_that_reaches_one(self, source):
        assert _csp_bypassable_sources([source]) == [source]


class TestOtherDirectives:
    def test_object_src_falls_back_to_default_src(self):
        assert "object-src is not 'none'" not in _labels("default-src 'none'")
        assert "object-src is not 'none'" in _labels("default-src 'self'")
        assert "object-src is not 'none'" in _labels("default-src 'none'; object-src 'self'")

    def test_directive_set_by_any_policy_counts(self):
        assert "no base-uri directive" not in _labels("default-src 'self', base-uri 'none'")

    def test_trusted_types_may_come_from_another_policy(self):
        strict = "default-src 'none'; script-src 'nonce-n'"
        assert "no Trusted Types enforcement" in _labels(strict)
        assert "no Trusted Types enforcement" not in _labels(f"{strict}, require-trusted-types-for 'script'")

    def test_unsafe_inline_style_is_ignored_next_to_a_nonce(self):
        label = "style-src allows 'unsafe-inline'"
        assert label in _labels("style-src 'unsafe-inline'")
        assert label not in _labels("style-src 'unsafe-inline' 'nonce-n'")


class TestFraming:
    def _run(self, *headers: tuple[str, str]):
        eng = ScanEngine("https://t", rate_delay=0)
        eng._client = httpx.Client(transport=httpx.MockTransport(
            lambda _: httpx.Response(200, text="<form></form>", headers=list(headers))))
        finding, = clickjacking.run(eng)
        return finding

    @pytest.mark.parametrize("headers, protected", [                            # all observed in Chromium
        ([("X-Frame-Options", "SAMEORIGIN"), ("X-Frame-Options", "SAMEORIGIN")], True),
        ([("X-Frame-Options", "DENY"), ("X-Frame-Options", "SAMEORIGIN")], True),
        ([("X-Frame-Options", "SAMEORIGIN, foo")], True),
        ([("X-Frame-Options", "foo, bar")], False),
        ([("X-Frame-Options", "DENY"), ("Content-Security-Policy", "frame-ancestors *")], False),
        ([("X-Frame-Options", "ALLOWALL"), ("Content-Security-Policy", "frame-ancestors 'none'")], True),
        ([("Content-Security-Policy", "frame-ancestors")], True),
        ([("Content-Security-Policy", "frame-ancestors *"),
          ("Content-Security-Policy", "frame-ancestors 'none'")], True),
        ([("Content-Security-Policy", "default-src 'self', frame-ancestors 'none'")], True),
        ([("Content-Security-Policy", "frame-ancestors 'none'; frame-ancestors *")], True),
    ])
    def test_same_verdict_as_the_browser(self, headers, protected):
        assert self._run(*headers).raw["protected"] is protected

    def test_cancelled_x_frame_options_is_explained(self):
        finding = self._run(("X-Frame-Options", "DENY"), ("Content-Security-Policy", "frame-ancestors https:"))
        assert finding.severity is Severity.MEDIUM and finding.raw["xfo_overridden"]
        assert "'frame-ancestors https:' replaces it" in finding.description
        assert "IGNORED" in finding.raw["evidence"][0]
        assert "frame-ancestors" in finding.recommendation


PAGE = "https://page.test/dir/"


class TestMatchingSource:
    """Every row was compared with Chromium loading (or refusing) the script."""

    @pytest.mark.parametrize("source, url", [
        ("'self'", "https://page.test/lib/a.js"),
        ("cdn.test", "https://cdn.test/lib/a.js"),
        ("http://cdn.test", "https://cdn.test/lib/a.js"),            # the secure version is accepted
        ("http://cdn.test:80", "https://cdn.test/lib/a.js"),
        ("*.cdn.test", "https://sub.cdn.test/lib/a.js"),
        ("cdn.test:*", "https://cdn.test:8443/lib/a.js"),
        ("cdn.test:8443", "https://cdn.test:8443/lib/a.js"),
        ("https://cdn.test/lib/", "https://cdn.test/lib/a.js"),
        ("https://cdn.test/lib/a.js?x", "https://cdn.test/lib/a.js?v=1"),
        ("https://cdn.test/", "https://cdn.test/lib/a.js"),
        ("https:", "https://cdn.test/lib/a.js"),
        ("*", "https://cdn.test:8443/lib/a.js"),
    ])
    def test_allowed(self, source, url):
        assert matching_source(["'none'", source], url, PAGE) == source

    @pytest.mark.parametrize("source, url", [
        ("'self'", "https://page.test:8443/a.js"), ("'self'", "https://cdn.test/a.js"),
        ("*.cdn.test", "https://cdn.test/lib/a.js"), ("cdn.test", "https://cdn.test:8443/a.js"),
        ("cdn.test:80", "https://cdn.test/a.js"), ("cdn.test", "http://cdn.test/a.js"),
        ("https://cdn.test/LIB/", "https://cdn.test/lib/a.js"),
        ("https://cdn.test/lib", "https://cdn.test/lib/a.js"), ("'nonce-x'", "https://cdn.test/a.js"),
        ("wss:", "https://cdn.test/a.js"), ("cdn.test:443", "https://cdn.test:bad/a.js"),
    ])
    def test_refused(self, source, url):
        assert matching_source([source], url, PAGE) is None

    def test_self_on_http_covers_https(self):
        assert matching_source(["'self'"], "https://page.test/a.js", "http://page.test/") == "'self'"


META = """<meta http-equiv="Content-Security-Policy" content="script-src 'self'; frame-ancestors 'none'">"""


class TestMetaPolicies:
    @pytest.mark.parametrize("html", [
        f"<html><head><title>x</title>{META}</head><body></body>", META + "<p>no head tag</p>",
        f"<!doctype html><!-- c -->\n<html>\n{META.replace('Content-Security', 'CONTENT-SECURITY')}",
    ])
    def test_enforced_in_the_head(self, html):                                               # browser
        assert meta_policies(html) == [{"script-src": ["'self'"]}]

    @pytest.mark.parametrize("html", [
        f"<head></head><body>{META}</body>", f"<div>{META}</div>", f"<p>hi</p>{META}", f"hello {META}", "",
        '<meta http-equiv="Content-Security-Policy" content="frame-ancestors \'none\'">',
    ])
    def test_ignored_elsewhere(self, html):                                                  # browser
        assert meta_policies(html) == []

    @staticmethod
    def _run(header: str | None, html: str) -> list:
        headers = {"content-security-policy": header} if header else {}
        eng = ScanEngine("https://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=httpx.MockTransport(
            lambda request: httpx.Response(200, html=html, headers=headers)))
        return headers_check.run(eng)

    def test_a_page_with_only_a_meta_policy_is_not_reported_as_missing_one(self):
        titles = {f.title for f in self._run(None, META)}
        assert "Content-Security-Policy: Set by a <meta> Tag" in titles
        assert "Content-Security-Policy: Missing" not in titles
        assert "CSP Weakness: no frame-ancestors directive" in titles
        assert "X-Frame-Options: Missing" in titles                 # frame-ancestors is ignored in a tag

    def test_the_tag_tightens_the_header(self):
        weak = "default-src 'self'; script-src 'unsafe-inline'"
        assert f"CSP Weakness: {INLINE}" in {f.title for f in self._run(weak, "")}
        assert f"CSP Weakness: {INLINE}" not in {f.title for f in self._run(weak, META)}


@pytest.mark.parametrize("header, html, expected", [
    ("no-referrer-when-downgrade, strict-origin-when-cross-origin", "", "strict-origin-when-cross-origin"),
    ("strict-origin, unsafe-url", "", "unsafe-url"),
    ("same-origin, from-the-future", "", "same-origin"),
    ("nonsense", "", ""), ("", "", ""),
    ("", '<meta name="referrer" content="same-origin">', "same-origin"),
    ("same-origin", '<meta name="Referrer" content="always">', "unsafe-url"),
    ("same-origin", '<meta name="referrer" content="nonsense">', "same-origin"),
    ("same-origin", "<p>referrer</p>", "same-origin"),
])
def test_referrer_policy_in_force(header, html, expected):
    assert headers_check._effective_referrer_policy(header, html) == expected


class TestCspAcrossPages:
    @staticmethod
    def _run(home: str, other: str, body: str = "") -> list:
        def handle(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(200, html='<a href="/old">x</a>', headers={"content-security-policy": home})
            if request.url.path == "/old":
                return httpx.Response(200, html=body, headers={"content-security-policy": other} if other else {})
            return httpx.Response(404)

        eng = ScanEngine("https://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=httpx.MockTransport(handle))
        return [f for f in headers_check.run(eng) if "Other Pages" in f.title]

    @pytest.mark.parametrize("other", ["", "script-src * 'unsafe-inline'", "frame-ancestors 'none'"])
    def test_a_forgotten_page_is_reported(self, other):
        finding, = self._run("script-src 'self'", other)
        assert finding.severity is Severity.LOW and finding.raw["pages"] == ["https://t.test/old"]
        assert "1 of the 2" in finding.description

    @pytest.mark.parametrize("home, other, body", [
        ("script-src 'self'", "script-src 'none'", ""), ("script-src 'self'", "", META),
        ("script-src *", "", ""), ("frame-ancestors 'none'", "", ""),
    ])
    def test_nothing_to_report(self, home, other, body):
        assert self._run(home, other, body) == []
