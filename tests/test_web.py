"""test_web — WebScan unit tests.

Part of the split of the former monolithic tests/test_modules.py.
"""

from __future__ import annotations

import json  # noqa: F401
import os  # noqa: F401
import sys  # noqa: F401
from datetime import datetime, timedelta, timezone  # noqa: F401
from unittest.mock import MagicMock  # noqa: F401
from urllib.parse import parse_qs, urlparse  # noqa: F401

import httpx  # noqa: F401
import pytest  # noqa: F401
from _support import (  # noqa: F401
    _GOBUSTER_OUT,
    _MOCK_EPSS,
    _MOCK_KEV,
    _MOCK_NVD,
    _NMAP_XML,
    _NS,
    _REAL_AWS_META,
    _REFLECTED_PAGE,
    MockTransport,
    _All404,
    _att,
    _BoomTransport,
    _CacheTransport,
    _cipher,
    _ciphers,
    _CountingTransport,
    _FakeContext,
    _FakeCrawlEngine,
    _FakeF,
    _FakeField,
    _FakePage,
    _FakePageEval,
    _FreshTransport,
    _functools,
    _HPPReflect,
    _html,
    _inj_engine,
    _make_finding,
    _make_jwt,
    _re_domxss,
    _RecordTransport,
    _resp,
    _rsa_jwks_and_token,
    main_login_flags_registered,
)

from scanner.engine import Finding, ScanEngine, Severity  # noqa: F401
from scanner.output.scorer import calculate_score  # noqa: F401


class TestHeadersCheck:
    def test_missing_csp_is_medium(self, engine_factory, base_url):
        """Missing CSP is a hardening gap (defence-in-depth), not a Critical — it is Medium."""
        from scanner.web.headers_check import run

        # Provide all headers EXCEPT CSP
        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "strict-transport-security": "max-age=31536000",
                        "x-frame-options": "DENY",
                        "x-content-type-options": "nosniff",
                        "referrer-policy": "strict-origin-when-cross-origin",
                        "permissions-policy": "camera=()",
                    },
                ),
            }
        )

        findings = run(eng)

        assert not [f for f in findings if f.severity == Severity.CRITICAL]
        csp = [f for f in findings if "content-security-policy" in f.title.lower() and "missing" in f.title.lower()]
        assert csp and csp[0].severity == Severity.MEDIUM

    def test_csp_unsafe_inline_is_medium(self, engine_factory, base_url):
        """CSP with 'unsafe-inline' must produce a Medium weakness finding."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'",
                        "strict-transport-security": "max-age=31536000",
                        "x-frame-options": "DENY",
                        "x-content-type-options": "nosniff",
                        "referrer-policy": "strict-origin-when-cross-origin",
                        "permissions-policy": "camera=()",
                    },
                ),
            }
        )

        findings = run(eng)

        medium = [f for f in findings if f.severity == Severity.MEDIUM]
        assert any("unsafe-inline" in f.title.lower() for f in medium), (
            "Expected a Medium finding for 'unsafe-inline' in CSP"
        )

    def test_all_headers_present_no_critical(self, engine_factory, base_url):
        """A fully-configured response should produce no Critical or High findings."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                        "strict-transport-security": "max-age=31536000; includeSubDomains",
                        "x-frame-options": "DENY",
                        "x-content-type-options": "nosniff",
                        "referrer-policy": "strict-origin-when-cross-origin",
                        "permissions-policy": "camera=()",
                    },
                ),
            }
        )

        findings = run(eng)

        severe = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        assert not severe, f"Unexpected severe findings: {[f.title for f in severe]}"

    def test_permissions_policy_wildcard_feature_is_medium(self):
        from scanner.web.headers_check import _check_permissions_policy

        fs = _check_permissions_policy("geolocation=*, camera=(self), microphone=()")
        weak = [f for f in fs if f.raw.get("weakness") == "feature_allowed_all_origins"]
        assert weak and weak[0].severity is Severity.MEDIUM
        assert weak[0].raw["over_permissive"] == ["geolocation"]

    def test_clear_site_data_misuse_on_normal_page(self):
        from scanner.web.headers_check import _check_clear_site_data_misuse

        f = _check_clear_site_data_misuse("https://site.test/dashboard", '"cache", "storage"')
        assert f is not None
        assert f.title == "Clear-Site-Data on a Non-Logout Response"
        assert f.severity is Severity.INFO
        assert f.raw["directives"] == ["cache", "storage"]

    def test_clear_site_data_wildcard_on_normal_page(self):
        from scanner.web.headers_check import _check_clear_site_data_misuse

        f = _check_clear_site_data_misuse("https://site.test/", '"*"')
        assert f is not None and f.raw["directives"] == ["*"]

    def test_clear_site_data_not_flagged_on_logout(self):
        from scanner.web.headers_check import _check_clear_site_data_misuse

        # The header belongs on a logout route — that case must not fire here (cache_audit owns it).
        assert _check_clear_site_data_misuse("https://site.test/logout", '"*"') is None
        assert _check_clear_site_data_misuse("https://site.test/?action=signout", '"cookies"') is None

    def test_clear_site_data_absent_or_unknown_directive(self):
        from scanner.web.headers_check import _check_clear_site_data_misuse

        assert _check_clear_site_data_misuse("https://site.test/", "") is None
        # A non-wiping / unrecognised directive is not flagged.
        assert _check_clear_site_data_misuse("https://site.test/", '"clientHints"') is None

    def test_clear_site_data_misuse_via_run(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(
                200, text="<html></html>",
                headers={
                    "content-security-policy": "default-src 'self'",
                    "strict-transport-security": "max-age=31536000",
                    "clear-site-data": '"cache"',
                }),
        })
        findings = run(eng)
        csd = [f for f in findings if f.title == "Clear-Site-Data on a Non-Logout Response"]
        assert len(csd) == 1 and csd[0].severity is Severity.INFO

    def test_permissions_policy_wildcard_in_list_detected(self):
        from scanner.web.headers_check import _check_permissions_policy

        fs = _check_permissions_policy('camera=(*), payment=(self "https://pay.test")')
        weak = [f for f in fs if f.raw.get("weakness") == "feature_allowed_all_origins"]
        assert weak and weak[0].raw["over_permissive"] == ["camera"]

    def test_permissions_policy_locked_down_not_flagged(self):
        from scanner.web.headers_check import _check_permissions_policy

        fs = _check_permissions_policy("camera=(), microphone=(), geolocation=(self)")
        assert not [f for f in fs if f.raw.get("weakness") == "feature_allowed_all_origins"]

    def test_permissions_policy_nonsensitive_wildcard_ignored(self):
        from scanner.web.headers_check import _check_permissions_policy

        # fullscreen is not in the sensitive set -> a '*' grant is not flagged.
        fs = _check_permissions_policy("fullscreen=*")
        assert not [f for f in fs if f.raw.get("weakness") == "feature_allowed_all_origins"]

    def test_permissions_policy_absent_is_low_missing(self):
        from scanner.web.headers_check import _check_permissions_policy

        fs = _check_permissions_policy("")
        assert len(fs) == 1 and "missing" in fs[0].title.lower() and fs[0].severity is Severity.LOW

    def test_coop_unsafe_none_flagged_low(self, engine_factory, base_url):
        """An explicit Cross-Origin-Opener-Policy: unsafe-none is a LOW isolation-disabled gap."""
        from scanner.web.headers_check import run

        eng = engine_factory({base_url: httpx.Response(
            200, text="<html></html>",
            headers={"cross-origin-opener-policy": "unsafe-none"})})
        coop = [f for f in run(eng) if "Cross-Origin-Opener-Policy" in f.title and "Weak" in f.title]
        assert coop and coop[0].severity is Severity.LOW
        assert coop[0].cwe == "CWE-693" and "isolation disabled" in coop[0].title.lower()

    def test_coop_same_origin_not_flagged_weak(self, engine_factory, base_url):
        """A COOP of 'same-origin' is correct and raises no weakness finding."""
        from scanner.web.headers_check import run

        eng = engine_factory({base_url: httpx.Response(
            200, text="<html></html>",
            headers={"cross-origin-opener-policy": "same-origin"})})
        assert not any("Cross-Origin-Opener-Policy" in f.title and "Weak" in f.title for f in run(eng))

    def test_coep_absent_is_info_not_low(self, engine_factory, base_url):
        """COEP absence is an INFO hardening note (enabling it has real compat cost), never LOW/higher."""
        from scanner.web.headers_check import run

        eng = engine_factory({base_url: httpx.Response(200, text="<html></html>", headers={})})
        coep = [f for f in run(eng) if "Cross-Origin-Embedder-Policy" in f.title and "Missing" in f.title]
        assert coep and coep[0].severity is Severity.INFO and coep[0].cwe == "CWE-693"

    def test_coep_present_reported_info(self, engine_factory, base_url):
        """A present COEP value is reported as INFO (present), not flagged as a gap."""
        from scanner.web.headers_check import run

        eng = engine_factory({base_url: httpx.Response(
            200, text="<html></html>",
            headers={"cross-origin-embedder-policy": "require-corp"})})
        coep = [f for f in run(eng) if "Cross-Origin-Embedder-Policy" in f.title]
        assert coep and all(f.severity is Severity.INFO for f in coep)
        assert any("Present" in f.title for f in coep)

    def test_referrer_policy_unsafe_url_is_medium(self):
        from scanner.engine import Severity as _S
        from scanner.web.headers_check import _check_simple

        fs = _check_simple(
            "Referrer-Policy", "referrer-policy", "unsafe-url", _S.LOW, "rec",
            weak=(r"unsafe-url|no-referrer-when-downgrade", _S.MEDIUM, "leaks full URL cross-origin", "fix"))
        assert any(f.severity is _S.MEDIUM and "leaks" in f.title.lower() for f in fs)

    def test_csp_missing_directives_flagged(self, engine_factory, base_url):
        """A minimal CSP still flags missing object-src / base-uri / frame-ancestors."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                    },
                ),
            }
        )
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "object-src" in titles and "base-uri" in titles and "frame-ancestors" in titles

    def test_csp_jsonp_allowlist_is_bypassable(self):
        """A strict-looking CSP that allowlists a JSONP/AngularJS host is flagged bypassable."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "script-src 'self' https://ajax.googleapis.com/ajax/libs/angularjs/1.6.0/angular.min.js"
        )
        titles = " ".join(f.title.lower() for f in _check_csp(csp))
        assert "jsonp" in titles or "angularjs-capable" in titles, (
            "Expected a bypassable-allowlist finding for an AngularJS CDN in script-src"
        )

    def test_csp_wildcard_cdn_subdomain_is_bypassable(self):
        """A *.googleapis.com wildcard covers the bypassable ajax.googleapis.com host → flagged."""
        from scanner.web.headers_check import _check_csp

        csp = "default-src 'self'; script-src 'self' *.googleapis.com"
        assert any("allowlists a jsonp" in f.title.lower() for f in _check_csp(csp))

    def test_csp_strict_dynamic_suppresses_allowlist_bypass(self):
        """'strict-dynamic' makes browsers ignore the host allowlist → no bypass finding."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "script-src 'nonce-abc' 'strict-dynamic' https://cdnjs.cloudflare.com; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        )
        assert not any("jsonp" in f.title.lower() for f in _check_csp(csp))

    def test_csp_trusted_cdn_not_bypassable(self):
        """A self-hosted allowlist with no JSONP/Angular host must not raise the bypass finding."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
            "script-src 'self' https://assets.example.com"
        )
        assert not any("jsonp" in f.title.lower() for f in _check_csp(csp))

    def test_csp_host_of_normalisation(self):
        """_csp_host_of strips scheme/path/port/wildcard and rejects keywords/scheme sources."""
        from scanner.web.headers_check import _csp_host_of

        assert _csp_host_of("https://ajax.googleapis.com/x/y") == "ajax.googleapis.com"
        assert _csp_host_of("*.googleapis.com") == "googleapis.com"
        assert _csp_host_of("cdn.jsdelivr.net:443") == "cdn.jsdelivr.net"
        assert _csp_host_of("'self'") is None
        assert _csp_host_of("https:") is None
        assert _csp_host_of("data:") is None
        assert _csp_host_of("*") is None

    def test_csp_strong_policy_missing_trusted_types_is_flagged(self):
        """A strong nonce-based CSP with no Trusted Types enforcement gets a LOW hardening note."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        )
        tt = [f for f in _check_csp(csp) if "trusted types" in f.title.lower()]
        assert len(tt) == 1 and tt[0].severity.name == "LOW"

    def test_csp_with_require_trusted_types_not_flagged(self):
        """A strong CSP that already enforces require-trusted-types-for 'script' raises no note."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "default-src 'self'; script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
            "require-trusted-types-for 'script'; trusted-types myPolicy"
        )
        assert not any("trusted types" in f.title.lower() for f in _check_csp(csp))

    def test_csp_weak_policy_not_nagged_about_trusted_types(self):
        """A weak CSP (a MEDIUM weakness present) is NOT nagged about Trusted Types — stays low-FP."""
        from scanner.web.headers_check import _check_csp

        # Missing default-src is a MEDIUM weakness, so the strong-policy gate must not open.
        csp = "script-src 'nonce-abc123' 'strict-dynamic'; object-src 'none'"
        assert not any("trusted types" in f.title.lower() for f in _check_csp(csp))

    def test_csp_plain_self_policy_not_flagged_for_trusted_types(self):
        """A plain 'self' script-src (no nonce/hash/strict-dynamic) is not 'strong' → no TT note."""
        from scanner.web.headers_check import _check_csp

        csp = (
            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        assert not any("trusted types" in f.title.lower() for f in _check_csp(csp))

    def test_hsts_missing_includesubdomains_and_preload(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'; object-src 'none'; "
                        "base-uri 'none'; frame-ancestors 'none'",
                        "strict-transport-security": "max-age=31536000",
                    },
                ),
            }
        )
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "includesubdomains" in titles and "preload" in titles

    def test_csp_report_only_is_not_enforced(self, engine_factory, base_url):
        """A Report-Only CSP is not enforced → Medium, and must not also be reported as 'Missing'."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy-report-only": "default-src 'self'",
                        "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                        "x-frame-options": "DENY",
                        "x-content-type-options": "nosniff",
                    },
                ),
            }
        )
        findings = run(eng)
        ro = [f for f in findings if "report-only" in f.title.lower()]
        assert ro and ro[0].severity == Severity.MEDIUM
        assert not any("content-security-policy: missing" in f.title.lower() for f in findings)

    def test_csp_enforcing_weaker_than_report_only_is_flagged(self, engine_factory, base_url):
        """An enforcing CSP that allows 'unsafe-inline' while Report-Only forbids it → LOW split finding."""
        from scanner.web.headers_check import run

        strong = ("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
                  "form-action 'self'; frame-ancestors 'none'")
        weak = ("default-src 'self'; script-src 'self' 'unsafe-inline'; object-src 'none'; "
                "base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": weak,
                        "content-security-policy-report-only": strong,
                    },
                ),
            }
        )
        split = [f for f in run(eng) if "weaker than report-only" in f.title.lower()]
        assert split and split[0].severity == Severity.LOW
        assert "unsafe-inline" in split[0].raw["weaker_directives"][0]
        assert split[0].raw["report_only"] == strong

    def test_csp_report_only_split_not_flagged_when_identical(self, engine_factory, base_url):
        """Identical enforcing and Report-Only policies → no split finding (low-FP)."""
        from scanner.web.headers_check import run

        policy = "default-src 'self'; script-src 'self' 'unsafe-inline'"
        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": policy,
                        "content-security-policy-report-only": policy,
                    },
                ),
            }
        )
        assert not any("weaker than report-only" in f.title.lower() for f in run(eng))

    def test_csp_report_only_split_not_flagged_when_enforcing_stronger(self, engine_factory, base_url):
        """A stronger enforcing policy than Report-Only is fine — only enforcing-weaker is flagged."""
        from scanner.web.headers_check import run

        strong = ("default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
                  "form-action 'self'; frame-ancestors 'none'")
        weak = "default-src 'self'; script-src 'self' 'unsafe-inline'"
        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": strong,
                        "content-security-policy-report-only": weak,
                    },
                ),
            }
        )
        assert not any("weaker than report-only" in f.title.lower() for f in run(eng))

    def test_csp_report_only_split_absent_without_report_only(self, engine_factory, base_url):
        """With no Report-Only header there is nothing to compare — no split finding."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={"content-security-policy": "default-src 'self'; script-src 'unsafe-inline'"},
                ),
            }
        )
        assert not any("weaker than report-only" in f.title.lower() for f in run(eng))

    def test_csp_scheme_wide_script_src_is_flagged(self, engine_factory, base_url):
        """script-src with a scheme-wide source (https:) is a Medium CSP weakness."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'; script-src https:",
                    },
                ),
            }
        )
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "scheme-wide" in titles

    def test_csp_missing_form_action_flagged(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'; object-src 'none'; "
                        "base-uri 'none'; frame-ancestors 'none'",
                    },
                ),
            }
        )
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "form-action" in titles

    def test_server_version_disclosure_is_low(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                        "server": "nginx/1.18.0",
                        "x-powered-by": "PHP/8.1.2",
                    },
                ),
            }
        )
        findings = run(eng)
        disclosure = [f for f in findings if "disclosure" in f.title.lower()]
        assert any("server" in f.raw.get("header", "") for f in disclosure)
        assert any(f.raw.get("header") == "x-powered-by" for f in disclosure)
        assert all(f.severity == Severity.LOW for f in disclosure)
        # A version/banner leak is an information-exposure issue (CWE-200), not a protection gap.
        assert all(f.cwe == "CWE-200" for f in disclosure)

    def test_via_product_version_disclosure_is_flagged(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                        "via": "1.1 varnish/6.0",
                    },
                ),
            }
        )
        via = [f for f in run(eng) if f.raw.get("header") == "via"]
        assert via and via[0].severity == Severity.LOW and via[0].cwe == "CWE-200"
        assert "varnish/6.0" in via[0].description

    def test_via_in_comment_disclosure_is_flagged(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                        "via": "1.1 edge.example.com (Apache/2.4.49)",
                    },
                ),
            }
        )
        via = [f for f in run(eng) if f.raw.get("header") == "via"]
        assert via and "Apache/2.4.49" in via[0].description

    def test_hsts_present_over_http_is_flagged_ignored(self):
        """An HSTS header on a plain-HTTP response is ignored by browsers → flag it LOW, not INFO."""
        from scanner.engine import ScanEngine
        from scanner.web.headers_check import run

        eng = ScanEngine("http://example.com", rate_delay=0)
        eng._client = httpx.Client(
            transport=MockTransport(
                {
                    "http://example.com": httpx.Response(
                        200,
                        text="<html></html>",
                        headers={"strict-transport-security": "max-age=31536000"},
                    )
                }
            ),
            follow_redirects=True,
            verify=False,
        )
        hsts = [f for f in run(eng) if f.raw.get("header") == "strict-transport-security"]
        assert hsts and hsts[0].severity == Severity.LOW
        assert hsts[0].raw.get("hsts_over_http") is True
        assert "ignore" in hsts[0].description.lower()

    def test_hsts_absent_over_http_is_info(self):
        """No HSTS header over HTTP stays an INFO 'not applicable' note (no false LOW)."""
        from scanner.engine import ScanEngine
        from scanner.web.headers_check import run

        eng = ScanEngine("http://example.com", rate_delay=0)
        eng._client = httpx.Client(
            transport=MockTransport({"http://example.com": httpx.Response(200, text="<html></html>")}),
            follow_redirects=True,
            verify=False,
        )
        hsts = [f for f in run(eng) if f.raw.get("header") == "strict-transport-security"]
        assert hsts and hsts[0].severity == Severity.INFO
        assert not hsts[0].raw.get("hsts_over_http")

    def test_via_without_version_not_flagged(self, engine_factory, base_url):
        """A Via header carrying only the HTTP protocol version + a bare pseudonym is not a leak."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'",
                        "via": "1.1 vegur",
                    },
                ),
            }
        )
        assert not [f for f in run(eng) if f.raw.get("header") == "via"]

    def test_xfo_covered_by_csp_frame_ancestors(self, engine_factory, base_url):
        """Missing X-Frame-Options is only Info when CSP frame-ancestors is set."""
        from scanner.web.headers_check import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={
                        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                    },
                ),
            }
        )
        xfo = [f for f in run(eng) if f.raw.get("header") == "x-frame-options"]
        assert xfo and all(f.severity == Severity.INFO for f in xfo)


class TestSslCheck:
    def _make_cert(self, days_until_expiry: int) -> MagicMock:
        now = datetime.now(timezone.utc)
        cert = MagicMock()
        cert.not_valid_before_utc = now - timedelta(days=365)
        cert.not_valid_after_utc = now + timedelta(days=days_until_expiry)
        return cert

    def test_expired_cert_is_critical(self):
        """A certificate expired 10 days ago must produce a Critical finding."""
        from scanner.recon.ssl_check import _check_expiry

        cert = self._make_cert(days_until_expiry=-10)
        findings = _check_expiry(cert, "example.com")

        assert any(f.severity == Severity.CRITICAL for f in findings), (
            "Expected Critical finding for expired certificate"
        )

    def test_expiring_in_3_days_is_high(self):
        """A certificate expiring in 3 days must produce a High finding."""
        from scanner.recon.ssl_check import _check_expiry

        cert = self._make_cert(days_until_expiry=3)
        findings = _check_expiry(cert, "example.com")

        assert any(f.severity == Severity.HIGH for f in findings), (
            "Expected High finding for certificate expiring in < 7 days"
        )

    def test_expiring_in_20_days_is_medium(self):
        """A certificate expiring in 20 days must produce a Medium finding."""
        from scanner.recon.ssl_check import _check_expiry

        cert = self._make_cert(days_until_expiry=20)
        findings = _check_expiry(cert, "example.com")

        assert any(f.severity == Severity.MEDIUM for f in findings), (
            "Expected Medium finding for certificate expiring in < 30 days"
        )

    def test_valid_cert_only_info(self):
        """A certificate with 180 days remaining must produce only Info findings."""
        from scanner.recon.ssl_check import _check_expiry

        cert = self._make_cert(days_until_expiry=180)
        findings = _check_expiry(cert, "example.com")

        non_info = [f for f in findings if f.severity != Severity.INFO]
        assert not non_info, f"Unexpected non-Info findings: {[f.title for f in non_info]}"

    def test_plain_http_is_high(self, engine_factory):
        """An http:// target must produce a High finding (no TLS)."""
        from scanner.recon.ssl_check import run

        eng = ScanEngine("http://example.com", rate_delay=0)
        findings = run(eng)

        assert any(f.severity == Severity.HIGH for f in findings)
        assert any("plain http" in f.title.lower() or "no tls" in f.title.lower() for f in findings)

    @staticmethod
    def _self_signed(key, sig_hash):
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.x509.oid import NameOID

        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=90))
            .sign(key, sig_hash)
        )

    def test_weak_sha1_signature_flagged(self):
        # OpenSSL refuses to *sign* with SHA-1, so model a received SHA-1 cert with a mock.
        from scanner.recon.ssl_check import _check_signature_algorithm

        cert = MagicMock()
        cert.signature_hash_algorithm.name = "sha1"
        f = _check_signature_algorithm(cert)
        assert f and f.severity == Severity.MEDIUM and "SHA1" in f.title

    def test_strong_sha256_signature_not_flagged(self):
        from scanner.recon.ssl_check import _check_signature_algorithm

        cert = MagicMock()
        cert.signature_hash_algorithm.name = "sha256"
        assert _check_signature_algorithm(cert) is None

    def test_weak_1024_bit_rsa_key_flagged(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa

        from scanner.recon.ssl_check import _check_key_strength

        cert = self._self_signed(rsa.generate_private_key(public_exponent=65537, key_size=1024), hashes.SHA256())
        f = _check_key_strength(cert)
        assert f and f.severity == Severity.HIGH and f.raw["key_size"] == 1024

    def test_strong_2048_bit_rsa_key_not_flagged(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa

        from scanner.recon.ssl_check import _check_key_strength

        cert = self._self_signed(rsa.generate_private_key(public_exponent=65537, key_size=2048), hashes.SHA256())
        assert _check_key_strength(cert) is None


class TestGraphqlDetect:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    @staticmethod
    def _query_of(req) -> str:
        import json as _j

        try:
            return _j.loads(req.content.decode()).get("query", "")
        except Exception:
            return ""

    def test_endpoint_and_introspection_detected(self, base_url):
        from scanner.web.graphql_detect import run

        schema = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "User", "kind": "OBJECT"}, {"name": "Query", "kind": "OBJECT"}],
                }
            }
        }

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                # JSON-POST only: isolates the introspection check from the CSRF/batch probes.
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "__schema" in q:
                    return httpx.Response(200, json=schema)
                if "__typenamee" in q:
                    return httpx.Response(200, json={"errors": [{"message": "Cannot query field"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert any(f.severity == Severity.INFO and "Endpoint Found" in f.title for f in findings)
        med = [f for f in findings if f.severity == Severity.MEDIUM]
        assert med and "Introspection Enabled" in med[0].title and med[0].raw["verified"] is True
        # POST-only introspection (the GET probe hits the 400) → no "Reachable over GET" finding.
        assert not any("Reachable over GET" in f.title for f in findings)

    def test_uncalled_mutations_cross_checked_with_client(self, base_url):
        """Schema mutations the client never calls are surfaced as privileged-op leads."""
        from scanner.js_endpoints import GraphQLOperation
        from scanner.web.graphql_detect import run

        schema = {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation", "fields": [
                {"name": "login"}, {"name": "deleteUser"}, {"name": "promoteUser"}]},
            "types": [{"name": "Query", "kind": "OBJECT"}]}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "__schema" in q:
                    return httpx.Response(200, json=schema)
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        eng = self._eng(base_url, _T())
        # The client's JS calls only the `login` mutation.
        eng.get_graphql_ops = lambda: [GraphQLOperation("mutation", "Login", ("login",), ("email",))]
        findings = run(eng)
        f = next(f for f in findings if "Mutations Not Used by the Client" in f.title)
        assert f.severity == Severity.INFO and f.cwe == "CWE-862" and f.owasp.startswith("A01")
        assert f.raw["uncalled_mutations"] == ["deleteUser", "promoteUser"]
        assert f.raw["schema_mutations"] == 3 and f.raw["client_mutations"] == 1

    def test_uncalled_mutations_silent_without_client_mutations(self, base_url):
        """No client-mined mutations → the join has no signal → no cross-check finding."""
        from scanner.web.graphql_detect import run

        schema = {"data": {"__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation", "fields": [{"name": "deleteUser"}]},
            "types": [{"name": "Query", "kind": "OBJECT"}]}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "__schema" in q:
                    return httpx.Response(200, json=schema)
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        eng = self._eng(base_url, _T())   # get_crawl is empty → no client ops
        assert not any("Mutations Not Used by the Client" in f.title for f in run(eng))

    def test_introspection_over_get_flagged_low(self, base_url):
        """Schema returned over a GET ?query= request → LOW (CORS simple request / cacheable)."""
        from scanner.web.graphql_detect import run

        schema = {"data": {"__schema": {"queryType": {"name": "Query"},
                                         "types": [{"name": "User", "kind": "OBJECT"}]}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                q = TestGraphqlDetect._query_of(req) or req.url.params.get("query", "")
                if "__schema" in q:                 # answer introspection over POST *and* GET
                    return httpx.Response(200, json=schema)
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        get_hit = [f for f in findings if "Reachable over GET" in f.title]
        assert get_hit and get_hit[0].severity == Severity.LOW
        assert get_hit[0].cwe == "CWE-200" and get_hit[0].raw["transport"] == "GET"
        # The MEDIUM schema-disclosure finding is still present alongside it.
        assert any("Introspection Enabled" in f.title for f in findings)

    def test_introspection_disabled_only_reports_endpoint(self, base_url):
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "__schema" in q:
                    return httpx.Response(200, json={"errors": [{"message": "introspection is disabled"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert any("Endpoint Found" in f.title for f in findings)
        assert not any(f.severity == Severity.MEDIUM for f in findings)

    def test_field_suggestions_flagged_low(self, base_url):
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "__typenamee" in q:
                    return httpx.Response(200, json={"errors": [{"message": "Did you mean \"__typename\"?"}]})
                if "__schema" in q:
                    return httpx.Response(200, json={"errors": [{"message": "disabled"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert any(f.severity == Severity.LOW and "Field Suggestions" in f.title for f in findings)

    def test_query_batching_flagged(self, base_url):
        """A JSON-array POST answered in full → batching/amplification indicator (LOW, CWE-770)."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only json POST")
                import json as _j
                body = _j.loads(req.content.decode())
                if isinstance(body, list):                       # batch → answer every operation
                    return httpx.Response(200, json=[{"data": {f"b{i}": "Query"}} for i in range(len(body))])
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        batch = [f for f in findings if "Query Batching" in f.title]
        assert batch and batch[0].severity == Severity.LOW and batch[0].cwe == "CWE-770"
        assert batch[0].raw["batch_answered"] == 5 and batch[0].raw["verified"] is True

    def test_batching_not_flagged_when_only_first_answered(self, base_url):
        """A server that ignores the array (returns a single object) is not flagged for batching."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only json POST")
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert not any("Query Batching" in f.title for f in findings)

    def test_missing_depth_limit_flagged(self, base_url):
        """A server that resolves the bounded nested probe → missing depth limit (LOW, CWE-770)."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "ofType" in q:                       # the depth probe → resolved, not rejected
                    return httpx.Response(200, json={"data": {"__type": {"ofType": None}}})
                if "__schema" in q:                     # keep introspection out of the picture
                    return httpx.Response(200, json={"errors": [{"message": "disabled"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        depth = [f for f in findings if "Missing Query-Depth Limit" in f.title]
        assert depth and depth[0].severity == Severity.LOW and depth[0].cwe == "CWE-770"
        assert depth[0].raw["probe_depth"] == 6

    def test_depth_limit_present_not_flagged(self, base_url):
        """A server that rejects the nested probe with a depth/complexity error is not flagged."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "ofType" in q:
                    return httpx.Response(
                        200, json={"errors": [{"message": "Query depth 7 exceeds maximum depth 5"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert not any("Missing Query-Depth Limit" in f.title for f in findings)

    def test_depth_probe_is_bounded_and_nonmutating(self):
        """The depth probe is a shallow, read-only introspection chain — never deep or mutating."""
        from scanner.web import graphql_detect as g

        assert g._DEPTH_Q.count("ofType") == g._DEPTH == 6
        assert "mutation" not in g._DEPTH_Q and "__type(" in g._DEPTH_Q
        assert g._depth_limit_missing.__doc__  # documented three-state return

    def test_missing_alias_cap_flagged(self, base_url):
        """A server resolving all aliases of a repeated scalar → missing alias/complexity cap (LOW)."""
        from scanner.web import graphql_detect as g
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "a0:__typename" in q:            # the alias probe → resolve every alias
                    return httpx.Response(
                        200, json={"data": {f"a{i}": "Query" for i in range(g._ALIAS_N)}})
                if "__schema" in q:                 # keep introspection out of the picture
                    return httpx.Response(200, json={"errors": [{"message": "disabled"}]})
                if "ofType" in q:                   # keep the depth probe out of the picture
                    return httpx.Response(200, json={"errors": [{"message": "depth exceeds maximum"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        alias = [f for f in findings if "Missing Alias/Complexity Limit" in f.title]
        assert alias and alias[0].severity == Severity.LOW and alias[0].cwe == "CWE-770"
        assert alias[0].raw["aliases_sent"] == g._ALIAS_N

    def test_alias_cap_present_not_flagged(self, base_url):
        """A server rejecting the aliased probe (or resolving only some aliases) is not flagged."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                q = TestGraphqlDetect._query_of(req)
                if "a0:__typename" in q:
                    return httpx.Response(
                        200, json={"errors": [{"message": "Query exceeds maximum complexity"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert not any("Missing Alias/Complexity Limit" in f.title for f in findings)

    def test_alias_probe_is_bounded_and_nonmutating(self):
        """The alias probe is a flat, read-only, bounded (≤10) chain of __typename aliases."""
        from scanner.web import graphql_detect as g

        assert g._ALIAS_N <= 10
        assert g._ALIAS_Q.count("__typename") == g._ALIAS_N
        assert "mutation" not in g._ALIAS_Q and "{" in g._ALIAS_Q and "ofType" not in g._ALIAS_Q
        assert g._alias_cap_missing.__doc__  # documented three-state return

    def test_csrf_missing_defence_flagged(self, base_url):
        """Endpoint resolving a form-POST and a GET query → missing CSRF defence (MEDIUM, CWE-352)."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                # Accept JSON POST, form POST and GET alike (the vulnerable config); the batch array
                # POST gets a single object back (not an array), so batching is not flagged here.
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        csrf = [f for f in findings if "Missing CSRF Defence" in f.title]
        assert csrf and csrf[0].severity == Severity.MEDIUM and csrf[0].cwe == "CWE-352"
        assert "form-POST" in csrf[0].raw["csrf_vectors"] and "GET" in csrf[0].raw["csrf_vectors"]

    def test_csrf_not_flagged_for_json_only_endpoint(self, base_url):
        """A JSON-only endpoint (rejects form/GET) is CSRF-safe and not flagged."""
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
                if req.method != "POST" or "json" not in req.headers.get("content-type", ""):
                    return httpx.Response(400, text="only application/json POST")
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert not any("Missing CSRF Defence" in f.title for f in findings)

    def test_no_graphql_endpoint_returns_info(self, base_url):
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="<html>nope</html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No Endpoint" in findings[0].title

    def test_client_operations_reported_with_mutations_highlighted(self, base_url):
        """Operations mined statically from JS are reported even when no live endpoint answers."""
        from scanner.js_endpoints import GraphQLOperation
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="nope")

        eng = self._eng(base_url, _T())
        eng.get_graphql_ops = MagicMock(return_value=[
            GraphQLOperation("query", "GetUser", ("user",), ("id",), "app.js"),
            GraphQLOperation("mutation", "SetRole", ("setRole",), ("uid", "role"), "app.js"),
        ])
        findings = run(eng)
        ops = [f for f in findings if "Operations Referenced in JavaScript" in f.title]
        assert ops and ops[0].severity == Severity.INFO
        assert ops[0].raw["count"] == 2 and ops[0].raw["mutations"] == 1
        assert ops[0].cwe == "CWE-915"                     # a mutation present → mass-assignment surface
        assert "mass-assignment" in ops[0].description
        # The mutation is ordered first and its variables are listed.
        first = ops[0].raw["operations"][0]
        assert first["operation"] == "mutation" and first["variables"] == ["uid", "role"]
        # A live endpoint was never found, but the static finding keeps "No Endpoint" from firing.
        assert not any("No Endpoint" in f.title for f in findings)

    def test_client_operations_no_mutations_uses_cwe_200(self, base_url):
        from scanner.js_endpoints import GraphQLOperation
        from scanner.web.graphql_detect import _client_operations

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404)

        eng = self._eng(base_url, _T())
        eng.get_graphql_ops = MagicMock(return_value=[
            GraphQLOperation("query", "Me", ("me",), (), "app.js")])
        findings = _client_operations(eng)
        assert len(findings) == 1 and findings[0].cwe == "CWE-200"
        assert findings[0].raw["mutations"] == 0 and "mass-assignment" not in findings[0].description

    def test_client_operations_empty_when_none_found(self, base_url):
        from scanner.web.graphql_detect import _client_operations

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404)

        eng = self._eng(base_url, _T())
        eng.get_graphql_ops = MagicMock(return_value=[])
        assert _client_operations(eng) == []

    def test_client_operations_best_effort_on_error(self, base_url):
        """A failure mining the static operations must not break the module."""
        from scanner.web.graphql_detect import _client_operations

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404)

        eng = self._eng(base_url, _T())
        eng.get_graphql_ops = MagicMock(side_effect=RuntimeError("boom"))
        assert _client_operations(eng) == []

    def test_client_operations_evidence_is_truncated(self, base_url):
        from scanner.js_endpoints import GraphQLOperation
        from scanner.web.graphql_detect import _MAX_OPS_EVIDENCE, _client_operations

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404)

        eng = self._eng(base_url, _T())
        many = [GraphQLOperation("query", f"Op{i}", (f"f{i}",), (), "app.js")
                for i in range(_MAX_OPS_EVIDENCE + 5)]
        eng.get_graphql_ops = MagicMock(return_value=many)
        finding, = _client_operations(eng)
        assert finding.raw["evidence"][-1] == f"… and {5} more"


class TestGraphqlDetectHelpers:
    """Direct, offline coverage of the live-probe helpers' parse/error/edge branches."""

    def _eng(self, transport):
        eng = ScanEngine("http://gql.test", rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    @staticmethod
    def _resp(status=200, *, json_body=None, text="", ctype="application/json"):
        if json_body is not None:
            return httpx.Response(status, json=json_body)
        return httpx.Response(status, text=text, headers={"content-type": ctype})

    class _Raise(httpx.BaseTransport):
        def handle_request(self, req):
            raise httpx.ConnectError("boom")

    # --- _as_json / _as_json_any parse guards ---

    def test_as_json_none_and_bad(self):
        from scanner.web.graphql_detect import _as_json
        assert _as_json(None) is None
        assert _as_json(self._resp(text="not json", ctype="text/html")) is None
        # JSON content-type but a body that does not parse → None
        assert _as_json(self._resp(text="{bad", ctype="application/json")) is None
        # valid JSON but a top-level array (not a dict) → None
        assert _as_json(self._resp(json_body=[1, 2])) is None

    def test_as_json_any_shapes(self):
        from scanner.web.graphql_detect import _as_json_any
        assert _as_json_any(None) is None
        assert _as_json_any(self._resp(text="<html>", ctype="text/html")) is None
        assert _as_json_any(self._resp(text="[oops", ctype="application/json")) is None
        assert _as_json_any(self._resp(json_body=[{"a": 1}])) == [{"a": 1}]

    # --- _is_graphql: error-hint and raw-text paths ---

    def test_is_graphql_from_error_hint(self):
        from scanner.web.graphql_detect import _is_graphql
        data = {"errors": [{"message": "Cannot query field foo"}]}
        assert _is_graphql(None, data) is True

    def test_is_graphql_error_without_hint(self):
        from scanner.web.graphql_detect import _is_graphql
        assert _is_graphql(None, {"errors": [{"message": "nope"}]}) is False

    def test_is_graphql_from_response_text(self):
        from scanner.web.graphql_detect import _is_graphql
        resp = self._resp(text="Must provide query string", ctype="text/plain")
        assert _is_graphql(resp, None) is True

    def test_is_graphql_false_when_nothing(self):
        from scanner.web.graphql_detect import _is_graphql
        assert _is_graphql(None, None) is False

    # --- engine helpers hitting their transport-error branches ---

    def test_post_query_transport_error(self):
        from scanner.web.graphql_detect import _post_query
        assert _post_query(self._eng(self._Raise()), "http://gql.test/graphql", "{__typename}") is None

    def test_batch_answered_transport_error(self):
        from scanner.web.graphql_detect import _batch_answered
        assert _batch_answered(self._eng(self._Raise()), "http://gql.test/graphql") is None

    def test_batch_answered_not_an_array(self):
        from scanner.web.graphql_detect import _batch_answered

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, json={"data": {"__typename": "Q"}})

        assert _batch_answered(self._eng(_T()), "http://gql.test/graphql") is None

    def test_introspection_over_get_transport_error(self):
        from scanner.web.graphql_detect import _introspection_over_get
        assert _introspection_over_get(self._eng(self._Raise()), "http://gql.test/graphql") is False

    def test_csrf_vectors_transport_error_is_empty(self):
        from scanner.web.graphql_detect import _csrf_vectors
        assert _csrf_vectors(self._eng(self._Raise()), "http://gql.test/graphql") == []

    # --- depth / alias three-state helpers, None branches ---

    def test_depth_limit_missing_non_json_is_none(self):
        from scanner.web.graphql_detect import _depth_limit_missing

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>", headers={"content-type": "text/html"})

        assert _depth_limit_missing(self._eng(_T()), "http://gql.test/graphql") is None

    def test_alias_cap_missing_partial_is_none(self):
        from scanner.web.graphql_detect import _ALIAS_N, _alias_cap_missing

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # resolve only some aliases → inconclusive (None), not flagged
                data = {f"a{i}": "Q" for i in range(_ALIAS_N - 1)}
                return httpx.Response(200, json={"data": data})

        assert _alias_cap_missing(self._eng(_T()), "http://gql.test/graphql") is None

    def test_alias_cap_missing_inner_not_dict_is_none(self):
        from scanner.web.graphql_detect import _alias_cap_missing

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, json={"data": "scalar"})

        assert _alias_cap_missing(self._eng(_T()), "http://gql.test/graphql") is None

    def test_alias_cap_missing_non_json_is_none(self):
        from scanner.web.graphql_detect import _alias_cap_missing

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>", headers={"content-type": "text/html"})

        assert _alias_cap_missing(self._eng(_T()), "http://gql.test/graphql") is None

    # --- schema / client mutation helpers ---

    def test_schema_mutation_names_no_fields(self):
        from scanner.web.graphql_detect import _schema_mutation_names
        assert _schema_mutation_names({"mutationType": {"name": "M"}}) == []
        assert _schema_mutation_names({"mutationType": "nope"}) == []
        assert _schema_mutation_names({}) == []

    def test_client_mutation_fields_best_effort(self):
        from scanner.web.graphql_detect import _client_mutation_fields
        eng = self._eng(self._Raise())
        eng.get_graphql_ops = MagicMock(side_effect=RuntimeError("x"))
        assert _client_mutation_fields(eng) == set()

    def test_uncalled_mutations_none_when_all_called(self):
        from scanner.js_endpoints import GraphQLOperation
        from scanner.web.graphql_detect import _uncalled_mutations_finding
        schema = {"mutationType": {"name": "M", "fields": [{"name": "login"}]}}
        eng = self._eng(self._Raise())
        eng.get_graphql_ops = lambda: [GraphQLOperation("mutation", "Login", ("login",), ())]
        assert _uncalled_mutations_finding(eng, "http://gql.test/graphql", schema) is None

    def test_candidates_includes_crawled_graphql_url(self):
        from scanner.crawler import CrawlResult
        from scanner.web.graphql_detect import _candidates
        eng = self._eng(self._Raise())
        cr = CrawlResult()
        cr.pages = ["http://gql.test/hidden/graphql-api"]
        eng.get_crawl = MagicMock(return_value=cr)
        assert "http://gql.test/hidden/graphql-api" in _candidates(eng)

    def test_candidates_tolerates_crawl_error(self):
        from scanner.web.graphql_detect import _candidates
        eng = self._eng(self._Raise())
        eng.get_crawl = MagicMock(side_effect=RuntimeError("no crawl"))
        # still returns the conventional path list without raising
        assert any(u.endswith("/graphql") for u in _candidates(eng))


class TestCookieAnalysis:
    @staticmethod
    def _run(set_cookies, scheme="https"):
        import scanner.web.cookie_analysis as ca

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                headers = [("content-type", "text/html")] + [("set-cookie", c) for c in set_cookies]
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(f"{scheme}://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return ca.run(eng)

    def test_session_cookie_missing_secure_is_high(self):
        f = [x for x in self._run(["sessionid=abc; Path=/"]) if x.raw.get("issue") == "missing_secure"]
        assert f and f[0].severity == Severity.HIGH

    def test_tracking_cookie_missing_secure_is_low(self):
        f = [x for x in self._run(["_ga=GA1.2.3; Path=/"]) if x.raw.get("issue") == "missing_secure"]
        assert f and f[0].severity == Severity.LOW  # non-session cookie -> not High

    def test_missing_samesite_calibrated_by_session(self):
        out = self._run(["sessionid=abc; Secure", "_ga=GA1; Secure"])
        sev = {x.raw["cookie"]: x.severity for x in out if x.raw.get("issue") == "missing_samesite"}
        assert sev.get("sessionid") == Severity.MEDIUM and sev.get("_ga") == Severity.LOW

    def test_host_prefix_violation_flagged(self):
        """A __Host- cookie with a Domain / non-root Path is silently rejected by the browser."""
        out = self._run(["__Host-sid=abc; Secure; Path=/accounts; Domain=t.test"])
        f = [x for x in out if x.raw.get("issue") == "host_prefix_violated"]
        assert f and f[0].severity == Severity.MEDIUM
        assert "Path is not '/'" in f[0].raw["problems"]
        assert "Domain attribute present (must be absent)" in f[0].raw["problems"]

    def test_host_prefix_compliant_not_flagged(self):
        out = self._run(["__Host-sid=abc; Secure; Path=/"])
        assert not [x for x in out if x.raw.get("issue") == "host_prefix_violated"]

    def test_secure_prefix_without_secure_flagged(self):
        out = self._run(["__Secure-sid=abc; Path=/"])
        f = [x for x in out if x.raw.get("issue") == "secure_prefix_violated"]
        assert f and f[0].severity == Severity.MEDIUM

    def test_samesite_none_without_secure_flagged(self):
        out = self._run(["tracker=abc; SameSite=None"])  # SameSite=None requires Secure
        f = [x for x in out if x.raw.get("issue") == "samesite_none_without_secure"]
        assert f and f[0].severity == Severity.MEDIUM

    def test_samesite_none_with_secure_not_flagged(self):
        out = self._run(["tracker=abc; Secure; SameSite=None"])
        assert not [x for x in out if x.raw.get("issue") == "samesite_none_without_secure"]

    def test_broad_domain_session_cookie_flagged_low(self):
        out = self._run(["sessionid=abc; Secure; SameSite=Lax; Domain=t.test"])
        f = [x for x in out if x.raw.get("issue") == "broad_domain_scope"]
        assert f and f[0].severity == Severity.LOW
        assert f[0].raw["domain"] == "t.test" and f[0].raw["registrable"] is True

    def test_broad_domain_leading_dot_normalised(self):
        out = self._run(["sessionid=abc; Secure; Domain=.sub.t.test"])
        f = [x for x in out if x.raw.get("issue") == "broad_domain_scope"]
        assert f and f[0].raw["domain"] == "sub.t.test" and f[0].raw["registrable"] is False

    def test_host_only_session_cookie_not_flagged_for_domain(self):
        out = self._run(["sessionid=abc; Secure; SameSite=Lax; Path=/"])
        assert not [x for x in out if x.raw.get("issue") == "broad_domain_scope"]

    def test_persistent_session_cookie_maxage_flagged_low(self):
        out = self._run(["sessionid=abc; Secure; SameSite=Lax; Path=/; Max-Age=2592000"])
        f = [x for x in out if x.raw.get("issue") == "persistent_session"]
        assert f and f[0].severity == Severity.LOW and f[0].cwe == "CWE-539"
        assert f[0].raw["lifetime_seconds"] == 2592000

    def test_persistent_session_cookie_expires_flagged(self):
        out = self._run(["sid=abc; Secure; Path=/; Expires=Wed, 09 Jun 2099 10:18:14 GMT"])
        assert [x for x in out if x.raw.get("issue") == "persistent_session"]

    def test_browser_session_cookie_not_flagged_persistent(self):
        """No Max-Age/Expires → a browser-session cookie, which is the safe default."""
        out = self._run(["sessionid=abc; Secure; SameSite=Lax; Path=/"])
        assert not [x for x in out if x.raw.get("issue") == "persistent_session"]

    def test_short_lived_session_cookie_not_flagged_persistent(self):
        """A short Max-Age (under the 1-day threshold) is a deliberate choice, not flagged."""
        out = self._run(["sessionid=abc; Secure; SameSite=Lax; Path=/; Max-Age=600"])
        assert not [x for x in out if x.raw.get("issue") == "persistent_session"]

    def test_persistent_non_session_cookie_not_flagged(self):
        out = self._run(["prefs=dark; Secure; Path=/; Max-Age=31536000"])
        assert not [x for x in out if x.raw.get("issue") == "persistent_session"]

    def test_tracking_cookie_with_domain_not_flagged(self):
        # Broad scope on a non-session cookie is negligible -> stays low-FP, no finding.
        out = self._run(["_ga=GA1; Secure; SameSite=Lax; Domain=t.test"])
        assert not [x for x in out if x.raw.get("issue") == "broad_domain_scope"]

    def test_host_prefix_domain_not_double_reported_as_broad(self):
        # A __Host- cookie with Domain is owned by the prefix check, not the broad-domain check.
        out = self._run(["__Host-sid=abc; Secure; Path=/; Domain=t.test"])
        assert not [x for x in out if x.raw.get("issue") == "broad_domain_scope"]
        assert [x for x in out if x.raw.get("issue") == "host_prefix_violated"]

    def test_too_many_cookies_flagged_as_bloat(self):
        """A response setting more than the cookie-count threshold raises an INFO bloat finding."""
        cookies = [f"c{i}=v{i}; Secure; SameSite=Lax" for i in range(20)]
        f = [x for x in self._run(cookies) if x.raw.get("issue") == "cookie_bloat"]
        assert f and f[0].severity == Severity.INFO and f[0].raw["cookie_count"] == 20

    def test_oversized_cookie_value_flagged_as_bloat(self):
        """A single cookie value over ~4 KB is flagged as header bloat with its byte size."""
        big = "pref=" + ("A" * 5000) + "; Secure; SameSite=Lax"
        f = [x for x in self._run([big]) if x.raw.get("issue") == "cookie_bloat"]
        assert f and f[0].raw["large_cookies"]
        assert f[0].raw["large_cookies"][0]["name"] == "pref"
        assert f[0].raw["large_cookies"][0]["value_bytes"] >= 5000

    def test_normal_cookie_jar_not_flagged_as_bloat(self):
        """A handful of small cookies does not trigger the bloat note (low-FP)."""
        out = self._run(["sessionid=abc; Secure; HttpOnly; SameSite=Lax",
                         "_ga=GA1.2.3; Secure; SameSite=Lax"])
        assert not [x for x in out if x.raw.get("issue") == "cookie_bloat"]


class TestClickjacking:
    def test_framable_login_page_is_high(self, engine_factory, base_url):
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(200, text="<html><form><input type=password></form></html>"),
            }
        )
        findings = run(eng)
        assert findings[0].severity == Severity.HIGH and "framable" in findings[0].title.lower()

    def test_xfo_deny_is_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(200, text="<html></html>", headers={"x-frame-options": "DENY"}),
            }
        )
        findings = run(eng)
        assert findings[0].severity == Severity.INFO and findings[0].raw["protected"] is True

    def test_csp_frame_ancestors_none_is_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200, text="<html></html>", headers={"content-security-policy": "frame-ancestors 'none'"}
                ),
            }
        )
        assert run(eng)[0].raw["protected"] is True

    def test_framable_finding_carries_evidence(self, engine_factory, base_url):
        """A framable verdict must ship a non-empty evidence proof block."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(200, text="<html><form><input type=password></form></html>"),
            }
        )
        assert run(eng)[0].raw.get("evidence")

    def test_scheme_wide_frame_ancestors_is_not_protected(self, engine_factory, base_url):
        """frame-ancestors with a scheme-wide source (https:) lets any HTTPS origin frame → framable."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html><form><input type=password></form></html>",
                    headers={"content-security-policy": "frame-ancestors https:"},
                ),
            }
        )
        findings = run(eng)
        assert findings[0].raw["protected"] is False and findings[0].severity == Severity.HIGH

    def test_concrete_frame_ancestors_allowlist_is_protected(self, engine_factory, base_url):
        """A concrete host allowlist (no wildcard/scheme) genuinely protects."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text="<html></html>",
                    headers={"content-security-policy": "frame-ancestors 'self' https://trusted.example"},
                ),
            }
        )
        assert run(eng)[0].raw["protected"] is True

    def test_wildcard_subdomain_frame_ancestors_not_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200, text="<html></html>", headers={"content-security-policy": "frame-ancestors *.example.com"}
                ),
            }
        )
        assert run(eng)[0].raw["protected"] is False

    def test_xfo_allow_from_is_framable_and_flagged_ineffective(self, engine_factory, base_url):
        """ALLOW-FROM is ignored by modern browsers → framable, with the misleading header called out."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200, text="<html><form></form></html>",
                    headers={"x-frame-options": "ALLOW-FROM https://trusted.example"},
                ),
            }
        )
        f = run(eng)[0]
        assert f.raw["protected"] is False and f.raw["xfo_ineffective"] is True
        assert "ALLOW-FROM" in f.raw["xfo_value"]
        assert any("IGNORED" in e for e in f.raw["evidence"])
        assert "ignore" in f.description.lower()

    def test_xfo_garbage_value_is_framable_and_ineffective(self, engine_factory, base_url):
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200, text="<html></html>", headers={"x-frame-options": "ALLOWALL"}
                ),
            }
        )
        f = run(eng)[0]
        assert f.raw["protected"] is False and f.raw["xfo_ineffective"] is True

    def test_xfo_absent_not_marked_ineffective(self, engine_factory, base_url):
        """No XFO header at all → framable but NOT flagged as an ineffective-header case."""
        from scanner.web.clickjacking import run

        eng = engine_factory({base_url: httpx.Response(200, text="<html></html>")})
        f = run(eng)[0]
        assert f.raw["protected"] is False and f.raw["xfo_ineffective"] is False
        assert f.raw["xfo_value"] is None

    def test_meta_only_frame_ancestors_is_framable_and_flagged(self, engine_factory, base_url):
        """frame-ancestors in a <meta> CSP is ignored by browsers → framable, meta policy called out."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text=(
                        "<html><head>"
                        "<meta http-equiv=\"Content-Security-Policy\" "
                        "content=\"frame-ancestors 'none'\">"
                        "</head><body></body></html>"
                    ),
                ),
            }
        )
        f = run(eng)[0]
        assert f.raw["protected"] is False
        assert f.raw["meta_frame_ancestors_ineffective"] is True
        assert "'none'" in f.raw["meta_frame_ancestors"]
        assert any("meta-tag CSP frame-ancestors" in e and "IGNORED" in e for e in f.raw["evidence"])
        assert "meta" in f.description.lower()
        assert "meta" in f.recommendation.lower()

    def test_meta_frame_ancestors_ignored_when_header_csp_present(self, engine_factory, base_url):
        """A real header CSP frame-ancestors takes precedence; the meta duplicate is not called out."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text=(
                        "<html><head><meta http-equiv=\"Content-Security-Policy\" "
                        "content=\"frame-ancestors 'none'\"></head></html>"
                    ),
                    headers={"content-security-policy": "frame-ancestors https:"},
                ),
            }
        )
        f = run(eng)[0]
        # Header CSP is scheme-wide → still framable, but the finding is about the header, not the meta.
        assert f.raw["protected"] is False
        assert f.raw["meta_frame_ancestors_ineffective"] is False

    def test_meta_frame_ancestors_permissive_not_flagged(self, engine_factory, base_url):
        """A meta frame-ancestors that would not protect anyway is not reported as the lost defence."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text=(
                        "<html><head><meta http-equiv='content-security-policy' "
                        "content='frame-ancestors *'></head></html>"
                    ),
                ),
            }
        )
        f = run(eng)[0]
        assert f.raw["protected"] is False
        assert f.raw["meta_frame_ancestors_ineffective"] is False

    def test_meta_csp_without_frame_ancestors_not_flagged(self, engine_factory, base_url):
        """A meta CSP carrying other directives but no frame-ancestors must not false-positive."""
        from scanner.web.clickjacking import run

        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text=(
                        "<html><head><meta http-equiv=\"Content-Security-Policy\" "
                        "content=\"default-src 'self'; script-src 'self'\"></head></html>"
                    ),
                ),
            }
        )
        f = run(eng)[0]
        assert f.raw["meta_frame_ancestors_ineffective"] is False


class TestBlacklistCheck:
    def test_listed_ip_is_flagged(self, base_url, monkeypatch):
        from scanner.web import blacklist_check

        monkeypatch.setattr(blacklist_check, "_resolve", lambda h: "203.0.113.7")
        # Listed on two IP DNSBLs, clean elsewhere.
        monkeypatch.setattr(
            blacklist_check, "_is_listed", lambda q: q.startswith("7.113.0.203.") and "spamhaus" in q or "spamcop" in q
        )

        findings = blacklist_check.run(ScanEngine(base_url, rate_delay=0))
        assert findings[0].severity in (Severity.MEDIUM, Severity.HIGH)
        assert "blocklist" in findings[0].title.lower()

    def test_clean_ip_is_info(self, base_url, monkeypatch):
        from scanner.web import blacklist_check

        monkeypatch.setattr(blacklist_check, "_resolve", lambda h: "203.0.113.7")
        monkeypatch.setattr(blacklist_check, "_is_listed", lambda q: False)

        findings = blacklist_check.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1 and "clean" in findings[0].title.lower()

    def test_resolution_failure_skips_gracefully(self, base_url, monkeypatch):
        """When the hostname does not resolve, the module emits a single INFO skip, not an error."""
        import socket

        from scanner.web import blacklist_check

        def _boom(host):
            raise OSError("NXDOMAIN")

        monkeypatch.setattr(socket, "gethostbyname", _boom)
        assert blacklist_check._resolve("nope.invalid") is None
        findings = blacklist_check.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "DNS Resolution Failed" in findings[0].title

    def test_domain_blocklists_queried_for_registrable_domain(self, monkeypatch):
        """A host with a registrable domain is also checked against the domain-based DNSBLs."""
        from scanner.web import blacklist_check

        queried: list[str] = []

        monkeypatch.setattr(blacklist_check, "_resolve", lambda h: "203.0.113.7")

        def _record(q):
            queried.append(q)
            return False

        monkeypatch.setattr(blacklist_check, "_is_listed", _record)
        blacklist_check.run(ScanEngine("https://shop.example.com", rate_delay=0))
        # Reversed-IP IP-DNSBL queries AND a domain-based query for the registrable domain.
        assert any(q.startswith("7.113.0.203.") for q in queried)
        assert any(q == "example.com.dbl.spamhaus.org" for q in queried)

    def test_dnsbl_error_codes_are_not_listings(self, monkeypatch):
        import socket

        from scanner.web import blacklist_check

        answers = {
            "a.bl": "127.0.0.2",  # genuine listing
            "b.bl": "127.255.255.254",  # Spamhaus "public resolver" error code
            "c.bl": "127.255.255.252",  # config-error code
            "d.bl": "9.9.9.9",
        }  # not a 127.x answer

        def fake_resolve(query: str) -> str:
            if query in answers:
                return answers[query]
            raise OSError("NXDOMAIN")

        monkeypatch.setattr(socket, "gethostbyname", fake_resolve)

        assert blacklist_check._is_listed("a.bl") is True
        assert blacklist_check._is_listed("b.bl") is False  # error code, not a real listing
        assert blacklist_check._is_listed("c.bl") is False
        assert blacklist_check._is_listed("d.bl") is False
        assert blacklist_check._is_listed("missing.bl") is False


class TestCorsCheck:
    @staticmethod
    def _run(base_url: str, acao_mode: str, creds: bool):
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html"}
                if acao_mode == "reflect":
                    headers["access-control-allow-origin"] = origin
                elif acao_mode == "wildcard":
                    headers["access-control-allow-origin"] = "*"
                if creds:
                    headers["access-control-allow-credentials"] = "true"
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return cors.run(eng)

    def test_wildcard_no_creds_is_low(self, base_url):
        f = [x for x in self._run(base_url, "wildcard", False) if "Wildcard Origin (" in x.title]
        assert f and f[0].severity == Severity.LOW  # public CDN/API config — not HIGH

    def test_wildcard_with_creds_is_critical(self, base_url):
        assert any(x.severity == Severity.CRITICAL for x in self._run(base_url, "wildcard", True))

    def test_reflected_no_creds_is_medium(self, base_url):
        f = [x for x in self._run(base_url, "reflect", False) if "No Credentials" in x.title]
        assert f and f[0].severity == Severity.MEDIUM  # readable but unauthenticated → not HIGH

    def test_reflected_with_creds_is_critical(self, base_url):
        assert any(x.severity == Severity.CRITICAL for x in self._run(base_url, "reflect", True))

    def test_reflected_with_creds_confirmed_verified(self, base_url):
        """Blanket reflection + credentials reproduced by a distinct second origin → verified=True."""
        out = self._run(base_url, "reflect", True)
        crit = [x for x in out if "Reflected with Allow-Credentials" in x.title]
        assert crit and crit[0].raw["verified"] is True and crit[0].raw["reproduced"] is True
        assert "distinct" in crit[0].raw["verification"].lower()

    def test_reflected_with_creds_single_probe_not_verified(self, base_url):
        """A server reflecting ONLY the first attacker origin is still flagged but not verified."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html"}
                if origin == cors._EVIL_ORIGIN:          # reflects only this one, not the confirm origin
                    headers["access-control-allow-origin"] = origin
                    headers["access-control-allow-credentials"] = "true"
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        crit = [x for x in cors.run(eng) if "Reflected with Allow-Credentials" in x.title]
        assert crit and crit[0].severity == Severity.CRITICAL      # still flagged
        assert crit[0].raw["verified"] is False and crit[0].raw["reproduced"] is False

    def test_reflected_no_creds_escalates_to_high_on_credentialed_reproduction(self, base_url):
        """First probe reflects without creds; a distinct origin reproduces WITH creds → HIGH."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html", "access-control-allow-origin": origin}
                if origin == cors._CONFIRM_ORIGIN:       # credentials only appear on the confirm probe
                    headers["access-control-allow-credentials"] = "true"
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        refl = [x for x in cors.run(eng) if "No Credentials" in x.title]
        assert refl and refl[0].severity == Severity.HIGH and refl[0].raw["verified"] is True

    def test_reflected_without_vary_origin_flagged_low(self, base_url):
        """A reflected ACAO with no 'Vary: Origin' header → cacheable-CORS LOW finding."""
        out = self._run(base_url, "reflect", False)   # mock sets no Vary header
        vary = [x for x in out if "Vary: Origin" in x.title]
        assert vary and vary[0].severity == Severity.LOW

    def test_reflected_with_vary_origin_not_flagged(self, base_url):
        """When the server DOES send 'Vary: Origin', the cacheable-CORS finding is suppressed."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                return httpx.Response(200, text="<html></html>", headers={
                    "access-control-allow-origin": origin, "vary": "Accept-Encoding, Origin"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not any("Vary: Origin" in x.title for x in cors.run(eng))

    def test_vary_has_origin_parsing(self):
        """_vary_has_origin is case-insensitive and tolerant of a comma-separated list."""
        import scanner.web.cors_check as cors

        assert cors._vary_has_origin(httpx.Response(200, headers={"vary": "accept-encoding, ORIGIN"}))
        assert not cors._vary_has_origin(httpx.Response(200, headers={"vary": "Accept-Encoding"}))
        assert not cors._vary_has_origin(httpx.Response(200, headers={}))

    def test_preflight_wildcard_methods_flagged(self, base_url):
        """A preflight returning Allow-Methods: * for a cross-origin OPTIONS → over-permissive finding."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html"}
                if request.method == "OPTIONS":
                    headers.update({"access-control-allow-origin": origin,
                                    "access-control-allow-methods": "*",
                                    "access-control-allow-headers": "*",
                                    "access-control-allow-credentials": "true"})
                return httpx.Response(204 if request.method == "OPTIONS" else 200,
                                     text="", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        pf = [x for x in cors.run(eng) if "Over-Permissive Preflight" in x.title]
        assert pf and pf[0].severity == Severity.MEDIUM          # reflected + credentials → MEDIUM
        assert any("every method" in i for i in pf[0].raw["issues"])

    def test_preflight_reflects_requested_header_flagged(self, base_url):
        """A preflight that echoes the requested header verbatim into Allow-Headers → over-permissive."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                headers = {"content-type": "text/html"}
                if request.method == "OPTIONS":
                    requested = request.headers.get("access-control-request-headers", "")
                    headers.update({"access-control-allow-origin": request.headers.get("Origin", ""),
                                    "access-control-allow-methods": "GET, POST",
                                    # Reflect the requested header back verbatim (not '*').
                                    "access-control-allow-headers": requested})
                return httpx.Response(204 if request.method == "OPTIONS" else 200, text="", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        pf = [x for x in cors.run(eng) if "Over-Permissive Preflight" in x.title]
        assert pf and any("reflects the requested header verbatim" in i for i in pf[0].raw["issues"])

    def test_preflight_state_changing_method_flagged_low(self, base_url):
        """A preflight allowing DELETE (no credentials) is a LOW hygiene finding."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                headers = {"content-type": "text/html"}
                if request.method == "OPTIONS":
                    headers.update({"access-control-allow-origin": "*",
                                    "access-control-allow-methods": "GET, POST, DELETE"})
                return httpx.Response(204 if request.method == "OPTIONS" else 200, text="", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        pf = [x for x in cors.run(eng) if "Over-Permissive Preflight" in x.title]
        assert pf and pf[0].severity == Severity.LOW
        assert any("DELETE" in i for i in pf[0].raw["issues"])

    def test_preflight_tight_policy_not_flagged(self, base_url):
        """A preflight allowing only GET/POST with no wildcard headers is not flagged."""
        import scanner.web.cors_check as cors

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                headers = {"content-type": "text/html"}
                if request.method == "OPTIONS":
                    headers.update({"access-control-allow-origin": "https://app.test",
                                    "access-control-allow-methods": "GET, POST",
                                    "access-control-allow-headers": "content-type"})
                return httpx.Response(204 if request.method == "OPTIONS" else 200, text="", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not any("Over-Permissive Preflight" in x.title for x in cors.run(eng))

    def test_prefix_match_allowlist_bypass_detected(self, base_url):
        """A naive `origin.startswith('https://'+host)` allowlist is bypassed by host.evil.example."""
        from urllib.parse import urlparse

        import scanner.web.cors_check as cors

        host = urlparse(base_url).netloc

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html"}
                if origin.startswith(f"https://{host}"):  # vulnerable prefix check
                    headers["access-control-allow-origin"] = origin
                    headers["access-control-allow-credentials"] = "true"
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        out = cors.run(eng)
        crit = [x for x in out if x.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["probe_origin"].endswith(".evil.example")


class TestHephaestusTls:
    def test_profile_registered_and_menu(self):
        from config import PROFILE_MODULES

        assert PROFILE_MODULES["tls_scan"] == ["scanner.tls.hephaestus_tls"]

    def test_host_port_parsing(self):
        from scanner.tls.hephaestus_tls import _host_port

        assert _host_port("https://example.com") == ("example.com", 443)
        assert _host_port("https://example.com:8443/x") == ("example.com", 8443)
        assert _host_port("example.com") == ("example.com", 443)

    def test_protocol_severity_mapping(self):
        from scanner.tls.hephaestus_tls import _analyze_protocols

        sr = _NS(
            ssl_3_0_cipher_suites=_ciphers(["DES-CBC3-SHA"]),
            tls_1_0_cipher_suites=_ciphers(["AES128-SHA"]),
            tls_1_2_cipher_suites=_ciphers([("ECDHE-RSA-AES128-GCM-SHA256", False, 128, object())]),
        )
        findings, supported = _analyze_protocols(sr, "t.test", 443)
        sev = {f.title: f.severity for f in findings}
        assert sev.get("SSL 3.0 Enabled") == Severity.HIGH
        assert sev.get("TLS 1.0 Enabled") == Severity.MEDIUM
        assert sev.get("TLS 1.3 Not Supported") == Severity.LOW  # 1.2 present, 1.3 absent
        assert "SSL 3.0" in supported and "TLS 1.2" in supported

    def test_weak_and_anonymous_ciphers(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers

        sr = _NS(
            tls_1_2_cipher_suites=_ciphers(
                [
                    ("RC4-MD5", False, 128, None),  # weak
                    ("ADH-AES128-SHA", True, 128, object()),  # anonymous
                    ("ECDHE-RSA-AES256-GCM-SHA384", False, 256, object()),
                ]
            )
        )
        titles = {f.title: f.severity for f in _analyze_ciphers(sr, "t.test", 443)}
        assert titles.get("Anonymous/NULL Cipher Suites Accepted") == Severity.HIGH
        assert titles.get("Weak Cipher Suites Accepted") == Severity.MEDIUM

    def test_no_forward_secrecy(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers

        sr = _NS(tls_1_2_cipher_suites=_ciphers([("AES256-SHA", False, 256, None)]))  # static RSA only
        titles = [f.title for f in _analyze_ciphers(sr, "t.test", 443)]
        assert "No Forward Secrecy" in titles

    def test_forward_secrecy_present_not_flagged(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers

        sr = _NS(tls_1_2_cipher_suites=_ciphers([("ECDHE-RSA-AES128-GCM-SHA256", False, 128, object())]))
        assert "No Forward Secrecy" not in [f.title for f in _analyze_ciphers(sr, "t.test", 443)]

    def test_known_tls_vulnerabilities(self):
        from scanner.tls.hephaestus_tls import _analyze_vulns

        sr = _NS(
            heartbleed=_att(_NS(is_vulnerable_to_heartbleed=True)),
            openssl_ccs_injection=_att(_NS(is_vulnerable_to_ccs_injection=True)),
            robot=_att(_NS(robot_result=_NS(name="VULNERABLE_STRONG_ORACLE"))),
            tls_compression=_att(_NS(supports_compression=True)),
            session_renegotiation=_att(_NS(supports_secure_renegotiation=False)),
        )
        sev = {f.title.split(" (")[0]: f.severity for f in _analyze_vulns(sr, "t.test", 443)}
        assert sev.get("Heartbleed") == Severity.CRITICAL
        assert sev.get("OpenSSL CCS Injection") == Severity.HIGH
        assert sev.get("ROBOT Attack Exposure") == Severity.HIGH
        assert sev.get("TLS Compression Enabled") == Severity.MEDIUM
        assert sev.get("Insecure Renegotiation Supported") == Severity.MEDIUM

    def test_certificate_findings(self):
        from scanner.tls.hephaestus_tls import _cert_findings

        # expired (also fails chain validation) + hostname mismatch — must NOT double-report untrusted
        exp = {
            "days_left": -5,
            "expiry": "2020-01-01",
            "subject": "CN=old",
            "hostname_match": False,
            "self_signed": False,
            "trusted": False,
            "weak_sig": False,
        }
        sev = {f.title: f.severity for f in _cert_findings(exp, "t.test", 443)}
        assert sev.get("Certificate Expired") == Severity.HIGH
        assert sev.get("Certificate Hostname Mismatch") == Severity.HIGH
        assert "Untrusted Certificate Chain" not in sev  # expiry already explains the untrust
        # genuinely untrusted (unknown CA) but valid dates and not self-signed -> still reported
        unk = {
            "days_left": 200,
            "expiry": "x",
            "subject": "CN=ok",
            "hostname_match": True,
            "self_signed": False,
            "trusted": False,
            "weak_sig": False,
        }
        assert any(f.title == "Untrusted Certificate Chain" for f in _cert_findings(unk, "t.test", 443))
        # self-signed
        ss = {
            "days_left": 200,
            "expiry": "x",
            "subject": "CN=self",
            "hostname_match": True,
            "self_signed": True,
            "trusted": False,
            "weak_sig": False,
        }
        assert any(
            f.title == "Self-Signed / Untrusted Certificate" and f.severity == Severity.HIGH
            for f in _cert_findings(ss, "t.test", 443)
        )
        # weak signature -> MEDIUM
        ws = {
            "days_left": 200,
            "expiry": "x",
            "subject": "CN=ok",
            "hostname_match": True,
            "self_signed": False,
            "trusted": True,
            "weak_sig": True,
            "sig": "sha1",
        }
        assert any(
            f.title == "Weakly Signed Certificate" and f.severity == Severity.MEDIUM
            for f in _cert_findings(ws, "t.test", 443)
        )
        # all good -> INFO valid chain
        ok = {
            "days_left": 200,
            "expiry": "x",
            "subject": "CN=ok",
            "hostname_match": True,
            "self_signed": False,
            "trusted": True,
            "weak_sig": False,
        }
        valid = _cert_findings(ok, "t.test", 443)
        assert valid and valid[0].severity == Severity.INFO

    def test_finding_carries_offensive_schema(self):
        from scanner.tls.hephaestus_tls import _analyze_vulns

        f = _analyze_vulns(_NS(heartbleed=_att(_NS(is_vulnerable_to_heartbleed=True))), "t.test", 443)[0]
        assert f.module == "hephaestus_tls" and f.cwe and f.owasp.startswith("A02:2021")
        assert f.raw["offensive_impact"] and f.raw["evidence"] and f.raw["references"]
        assert f.raw["affected_component"] == "TLS/SSL endpoint (t.test:443)"
        assert "T1557" in f.mitre

    def test_run_graceful_when_host_unresolvable(self, monkeypatch):
        import socket

        from scanner.tls import hephaestus_tls

        monkeypatch.setattr(socket, "getaddrinfo", MagicMock(side_effect=socket.gaierror("no such host")))
        eng = _NS(url="https://nonexistent.invalid.host.local")
        fs = hephaestus_tls.run(eng)
        assert len(fs) == 1 and fs[0].severity == Severity.INFO and "Skipped" in fs[0].title


class TestHostHeader:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_host_reflected_in_body_low(self, base_url):
        """The injected Host sentinel echoed into the body → LOW cache-poisoning indicator."""
        from scanner.web.host_header import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                host = req.headers.get("host", "")
                return httpx.Response(200, text=f"<link rel=canonical href=https://{host}/>")

        findings = run(self._eng(base_url, _T()))
        hits = [f for f in findings if f.raw.get("vector") == "Host"]
        assert hits and hits[0].severity == Severity.LOW
        assert hits[0].raw["reflected_in"] == "response body" and hits[0].raw["verified"] is True

    def test_xforwarded_host_in_location_medium(self, base_url):
        """X-Forwarded-Host steering a redirect Location → MEDIUM indicator."""
        from scanner.web.host_header import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                xfh = req.headers.get("x-forwarded-host")
                if xfh:
                    return httpx.Response(302, headers={"location": f"https://{xfh}/reset"}, text="")
                return httpx.Response(200, text="<html>plain</html>")  # Host-override req: no reflection

        findings = run(self._eng(base_url, _T()))
        hits = [f for f in findings if f.raw.get("vector") == "X-Forwarded-Host"]
        assert hits and hits[0].severity == Severity.MEDIUM
        assert hits[0].raw["reflected_in"] == "redirect Location"

    def test_no_reflection_returns_info(self, base_url):
        from scanner.web.host_header import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>static, no host echo</html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No Reflection" in findings[0].title

    def test_block_page_echo_not_flagged(self, base_url):
        """A WAF 403 that echoes the sentinel must not be read as a reflection (anti-FP)."""
        from scanner.web.host_header import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                host = req.headers.get("host", "")
                return httpx.Response(403, text=f"Access denied for {host} — request blocked")

        findings = run(self._eng(base_url, _T()))
        assert all(f.severity == Severity.INFO for f in findings)

    class _CacheTransport(httpx.BaseTransport):
        """Reflects X-Forwarded-Host into the body; when poisonable, caches that body per URL (unkeyed)."""

        def __init__(self, poisonable=True):
            self.cache = {}
            self.poisonable = poisonable

        def handle_request(self, req):
            xfh = req.headers.get("x-forwarded-host")
            key = str(req.url)                      # includes the ?hades_cb cache buster
            if xfh:
                body = f"<link rel=canonical href=https://{xfh}/>"
                if self.poisonable:
                    self.cache[key] = body          # the unkeyed header value lands in the cache
                return httpx.Response(200, headers={"x-cache": "MISS"}, text=body)
            if self.poisonable and key in self.cache:
                return httpx.Response(200, headers={"x-cache": "HIT"}, text=self.cache[key])
            host = req.headers.get("host", "")      # clean response: only the real host echoes
            return httpx.Response(200, headers={"x-cache": "MISS"},
                                 text=f"<link rel=canonical href=https://{host}/>")

    def test_cache_poisoning_confirmed_under_exploit(self, base_url):
        """--exploit: marker served from cache on a header-less re-request → poisoning confirmed HIGH."""
        from scanner.web.host_header import run

        eng = self._eng(base_url, self._CacheTransport(poisonable=True))
        eng.exploit = True
        findings = run(eng)
        xfh = next(f for f in findings if f.raw.get("vector") == "X-Forwarded-Host")
        assert xfh.severity == Severity.HIGH
        assert "Web-Cache Poisoning Confirmed" in xfh.title
        assert xfh.raw["cache_poisoning_confirmed"] is True
        assert xfh.raw["cache_marker"].endswith(".invalid") and xfh.raw["cache_buster"]

    def test_cache_poisoning_not_confirmed_stays_indicator(self, base_url):
        """--exploit but the reflection is not cached → stays a LOW body-reflection indicator."""
        from scanner.web.host_header import run

        eng = self._eng(base_url, self._CacheTransport(poisonable=False))
        eng.exploit = True
        findings = run(eng)
        xfh = next(f for f in findings if f.raw.get("vector") == "X-Forwarded-Host")
        assert xfh.severity == Severity.LOW
        assert "cache_poisoning_confirmed" not in xfh.raw
        assert xfh.raw["reflected_in"] == "response body"

    def test_cache_poisoning_not_probed_without_exploit(self, base_url):
        """Default (no --exploit): the body reflection is a LOW indicator; no confirmation is attempted."""
        from scanner.web.host_header import run

        findings = run(self._eng(base_url, self._CacheTransport(poisonable=True)))
        xfh = next(f for f in findings if f.raw.get("vector") == "X-Forwarded-Host")
        assert xfh.severity == Severity.LOW
        assert "cache_poisoning_confirmed" not in xfh.raw

    def test_cache_buster_adds_unique_param(self):
        from scanner.web import host_header

        out = host_header._with_cache_buster("https://t.example/path?a=1", "deadbeef")
        assert "hades_cb=deadbeef" in out and "a=1" in out and out.startswith("https://t.example/path?")


class TestSecurityTxt:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    @staticmethod
    def _future(days: int = 90) -> str:
        return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    @staticmethod
    def _past(days: int = 30) -> str:
        return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _serve(self, body: str, *, canonical: bool = True, legacy: bool = False):
        parent = self

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/.well-known/security.txt" and canonical:
                    return httpx.Response(200, text=body, headers={"content-type": "text/plain"})
                if p == "/security.txt" and legacy:
                    return httpx.Response(200, text=body, headers={"content-type": "text/plain"})
                return httpx.Response(404, text="not found")

        return _T()

    def test_absent_returns_info(self, base_url):
        from scanner.web.security_txt import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No security.txt" in findings[0].title and findings[0].raw["present"] is False

    def test_valid_canonical_file_info_only(self, base_url):
        from scanner.web.security_txt import run

        body = f"Contact: mailto:security@example.com\nExpires: {self._future()}\nPolicy: https://example.com/policy\n"
        findings = run(self._eng(base_url, self._serve(body)))
        assert findings[0].severity == Severity.INFO and "Found" in findings[0].title
        assert findings[0].raw["canonical"] is True and findings[0].raw["contacts"]
        # A well-formed, current file raises no LOW/MEDIUM posture findings.
        assert all(f.severity == Severity.INFO for f in findings)

    def test_expired_file_medium(self, base_url):
        from scanner.web.security_txt import run

        body = f"Contact: mailto:security@example.com\nExpires: {self._past()}\n"
        findings = run(self._eng(base_url, self._serve(body)))
        expired = [f for f in findings if "Expired" in f.title]
        assert expired and expired[0].severity == Severity.MEDIUM and expired[0].raw["expired"] is True

    def test_missing_contact_medium(self, base_url):
        from scanner.web.security_txt import run

        body = f"Expires: {self._future()}\nPolicy: https://example.com/policy\n"
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Missing Mandatory Contact" in f.title]
        assert hit and hit[0].severity == Severity.MEDIUM

    def test_missing_expires_low(self, base_url):
        from scanner.web.security_txt import run

        body = "Contact: mailto:security@example.com\n"
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Missing Mandatory Expires" in f.title]
        assert hit and hit[0].severity == Severity.LOW

    def test_expires_too_far_low(self, base_url):
        from scanner.web.security_txt import run

        body = f"Contact: mailto:security@example.com\nExpires: {self._future(800)}\n"
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Too Far" in f.title]
        assert hit and hit[0].severity == Severity.LOW

    def test_legacy_location_only_low(self, base_url):
        from scanner.web.security_txt import run

        body = f"Contact: mailto:security@example.com\nExpires: {self._future()}\n"
        findings = run(self._eng(base_url, self._serve(body, canonical=False, legacy=True)))
        assert findings[0].raw["canonical"] is False
        hit = [f for f in findings if "Legacy Location" in f.title]
        assert hit and hit[0].severity == Severity.LOW

    def test_html_error_page_not_treated_as_file(self, base_url):
        """A SPA that serves index.html (200) for unknown paths must not be read as a security.txt."""
        from scanner.web.security_txt import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<!DOCTYPE html><html><body>app</body></html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and findings[0].raw["present"] is False

    def test_malformed_expires_low(self, base_url):
        from scanner.web.security_txt import run

        body = "Contact: mailto:security@example.com\nExpires: not-a-date\n"
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Malformed Expires" in f.title]
        assert hit and hit[0].severity == Severity.LOW

    def test_non_https_contact_url_low(self, base_url):
        from scanner.web.security_txt import run

        body = f"Contact: http://example.com/report\nExpires: {self._future()}\n"
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Non-HTTPS" in f.title]
        assert hit and hit[0].severity == Severity.LOW
        assert hit[0].raw["insecure_fields"] == ["contact"]
        assert "http://example.com/report" in hit[0].raw["insecure_urls"]

    def test_non_https_canonical_url_low(self, base_url):
        from scanner.web.security_txt import run

        body = (f"Contact: mailto:security@example.com\nExpires: {self._future()}\n"
                "Canonical: http://example.com/.well-known/security.txt\n")
        findings = run(self._eng(base_url, self._serve(body)))
        hit = [f for f in findings if "Non-HTTPS" in f.title]
        assert hit and hit[0].severity == Severity.LOW
        assert hit[0].raw["insecure_fields"] == ["canonical"]

    def test_https_and_mailto_contact_not_flagged(self, base_url):
        """mailto:/tel: and https:// web URIs are compliant — no Non-HTTPS finding."""
        from scanner.web.security_txt import run

        body = (f"Contact: mailto:security@example.com\nContact: https://example.com/report\n"
                f"Contact: tel:+1-201-555-0123\nExpires: {self._future()}\n"
                "Canonical: https://example.com/.well-known/security.txt\n")
        findings = run(self._eng(base_url, self._serve(body)))
        assert not [f for f in findings if "Non-HTTPS" in f.title]
        assert all(f.severity == Severity.INFO for f in findings)


class TestWellKnown:
    """`.well-known` posture breadth (scanner/web/wellknown.py): change-password / mta-sts / OIDC."""

    def _eng(self, base_url, routes: dict):
        """routes: path -> (status, text). Any unlisted path returns 404."""

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                st, txt = routes.get(req.url.path, (404, "not found"))
                return httpx.Response(st, text=txt)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return eng

    def test_absent_everything_is_silent(self, base_url):
        from scanner.web.wellknown import run

        assert run(self._eng(base_url, {})) == []

    def test_change_password_present_info(self, base_url):
        from scanner.web.wellknown import run

        fs = run(self._eng(base_url, {"/.well-known/change-password": (200, "ok")}))
        assert len(fs) == 1 and fs[0].severity == Severity.INFO
        assert "change-password" in fs[0].title.lower()

    def test_mta_sts_enforce_is_info(self, base_url):
        from scanner.web.wellknown import run

        policy = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800"
        fs = run(self._eng(base_url, {"/.well-known/mta-sts.txt": (200, policy)}))
        assert len(fs) == 1 and fs[0].severity == Severity.INFO and fs[0].raw["mode"] == "enforce"

    def test_mta_sts_testing_is_low(self, base_url):
        from scanner.web.wellknown import run

        policy = "version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 604800"
        fs = run(self._eng(base_url, {"/.well-known/mta-sts.txt": (200, policy)}))
        assert len(fs) == 1 and fs[0].severity == Severity.LOW and "Not Enforcing" in fs[0].title

    def test_mta_sts_html_error_page_ignored(self, base_url):
        from scanner.web.wellknown import run

        fs = run(self._eng(base_url, {"/.well-known/mta-sts.txt": (200, "<html><body>404</body></html>")}))
        assert fs == []

    def test_oidc_discovery_info(self, base_url):
        from scanner.web.wellknown import run

        doc = (
            '{"issuer":"https://idp.example.com","authorization_endpoint":"https://idp.example.com/auth",'
            '"id_token_signing_alg_values_supported":["RS256","ES256"]}'
        )
        fs = run(self._eng(base_url, {"/.well-known/openid-configuration": (200, doc)}))
        assert len(fs) == 1 and fs[0].severity == Severity.INFO
        assert fs[0].raw["issuer"] == "https://idp.example.com"
        assert "authorization_endpoint" in fs[0].raw["endpoints"]

    def test_oidc_alg_none_is_medium_verified(self, base_url):
        from scanner.web.wellknown import run

        doc = '{"issuer":"https://idp.example.com","id_token_signing_alg_values_supported":["RS256","none"]}'
        fs = run(self._eng(base_url, {"/.well-known/openid-configuration": (200, doc)}))
        alg = [f for f in fs if "none" in f.title.lower()]
        assert alg and alg[0].severity == Severity.MEDIUM
        assert alg[0].verified is True and alg[0].cwe == "CWE-347"

    def test_oidc_non_json_ignored(self, base_url):
        from scanner.web.wellknown import run

        fs = run(self._eng(base_url, {"/.well-known/openid-configuration": (200, "<html>login</html>")}))
        assert fs == []


class TestCsrfDetect:
    """csrf_detect reads crawl-discovered forms and flags POST forms with no synchroniser token.

    Detection-only: the module never submits a form. HTTP is mocked to the homepage only (for the
    SameSite cookie posture); forms are injected via a mocked get_crawl.
    """

    def _engine(self, base_url, forms, set_cookie=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=forms))
        headers = []
        for c in set_cookie or []:
            headers.append(("set-cookie", c))
        eng.get = MagicMock(
            return_value=httpx.Response(
                200, headers=headers, text="<html></html>", request=httpx.Request("GET", base_url)
            )
        )
        return eng

    def _form(self, base_url, fields, method="post", action="/account/update"):
        from scanner.crawler import Form

        return Form(action=f"{base_url}{action}", method=method, fields=dict(fields), source_url=f"{base_url}/account")

    def test_post_form_without_token_is_low_indicator(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(base_url, [self._form(base_url, {"email": "a@b.c", "bio": "x"})])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap, [f.title for f in fs]
        assert gap[0].severity is Severity.LOW
        assert gap[0].cwe == "CWE-352"
        assert gap[0].owasp.startswith("A01:2021")
        assert gap[0].raw["action"].endswith("/account/update")
        assert gap[0].raw.get("evidence")
        assert gap[0].verified is False  # token-absence is an indicator, not active proof

    @pytest.mark.parametrize(
        "token",
        [
            "csrfmiddlewaretoken",
            "_token",
            "authenticity_token",
            "__RequestVerificationToken",
            "_wpnonce",
            "form_key",
            "X-CSRF-Token",
        ],
    )
    def test_recognised_token_makes_form_clean(self, base_url, token):
        from scanner.web.csrf_detect import run

        eng = self._engine(base_url, [self._form(base_url, {"email": "a@b.c", token: "deadbeef"})])
        fs = run(eng)
        assert not any(f.title.startswith("Missing Anti-CSRF Token") for f in fs)
        assert fs and fs[0].severity is Severity.INFO
        assert fs[0].raw["post_forms"] == 1

    def test_get_form_is_not_a_csrf_gap(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(base_url, [self._form(base_url, {"q": "x"}, method="get", action="/search")])
        fs = run(eng)
        assert not any(f.title.startswith("Missing Anti-CSRF Token") for f in fs)
        assert fs and fs[0].severity is Severity.INFO
        assert fs[0].raw["post_forms"] == 0

    def test_samesite_none_session_cookie_upgrades_to_medium(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(
            base_url,
            [self._form(base_url, {"amount": "100"})],
            set_cookie=["sessionid=abc; Path=/; Secure; SameSite=None", "theme=dark; SameSite=Lax"],
        )
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.MEDIUM
        assert gap[0].raw["samesite_none_cookies"] == ["sessionid"]
        # the non-session cookie must not drive the upgrade
        assert "theme" not in gap[0].raw["samesite_none_cookies"]

    def test_samesite_lax_session_cookie_stays_low(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(
            base_url,
            [self._form(base_url, {"amount": "100"})],
            set_cookie=["sessionid=abc; Path=/; Secure; SameSite=Lax"],
        )
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.LOW
        assert gap[0].raw["samesite_none_cookies"] == []

    def test_login_form_flagged_as_login_csrf(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(base_url, [self._form(base_url, {"username": "u", "password": "p"}, action="/login")])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].raw["auth_form"] is True
        assert "login" in gap[0].title.lower() or "login csrf" in gap[0].description.lower()

    def test_duplicate_action_reported_once(self, base_url):
        from scanner.web.csrf_detect import run

        f1 = self._form(base_url, {"email": "a@b.c"})
        f2 = self._form(base_url, {"email": "a@b.c"})  # same action, found on another page
        eng = self._engine(base_url, [f1, f2])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert len(gap) == 1

    def test_no_forms_returns_info(self, base_url):
        from scanner.web.csrf_detect import run

        eng = self._engine(base_url, [])
        fs = run(eng)
        assert fs and fs[0].severity is Severity.INFO
        assert fs[0].raw["post_forms"] == 0

    def test_homepage_fetch_failure_is_non_fatal(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.web.csrf_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[self._form(base_url, {"x": "1"})]))
        eng.get = MagicMock(side_effect=httpx.ConnectError("boom"))
        fs = run(eng)  # must not raise
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.LOW

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.csrf_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["csrf_detect"]["cwe"] == "CWE-352"
        assert config.MODULE_SKILL_MAP["csrf_detect"] == ["performing-csrf-attack-simulation"]


class TestMixedContent:
    """mixed_content parses crawl-fetched HTML; it must never issue a request of its own."""

    def _engine(self, pages):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("https://secure.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages))
        # A real HTTP call would blow up: the module must stay purely on the crawl.
        eng.get = MagicMock(side_effect=AssertionError("mixed_content must not make requests"))
        eng.request = MagicMock(side_effect=AssertionError("mixed_content must not make requests"))
        return eng

    def test_active_mixed_content_is_medium(self):
        from scanner.web.mixed_content import run

        html = '<html><head><script src="http://cdn.evil/a.js"></script></head></html>'
        fs = run(self._engine({"https://secure.test/": html}))
        active = [f for f in fs if f.raw.get("category") == "active"]
        assert active and active[0].severity is Severity.MEDIUM
        assert active[0].cwe == "CWE-319"
        assert active[0].owasp.startswith("A02:2021")
        assert "http://cdn.evil/a.js" in active[0].raw["examples"]

    def test_form_over_http_is_high(self):
        from scanner.web.mixed_content import run

        html = '<form action="http://login.test/submit"><input name="pwd" type="password"></form>'
        fs = run(self._engine({"https://secure.test/login": html}))
        form = [f for f in fs if f.raw.get("category") == "form"]
        assert form and form[0].severity is Severity.HIGH

    def test_passive_mixed_content_is_low(self):
        from scanner.web.mixed_content import run

        html = '<img src="http://img.test/a.png"><video src="http://v.test/b.mp4"></video>'
        fs = run(self._engine({"https://secure.test/": html}))
        passive = [f for f in fs if f.raw.get("category") == "passive"]
        assert passive and passive[0].severity is Severity.LOW
        assert passive[0].raw["count"] == 2

    def test_protocol_relative_and_https_are_safe(self):
        from scanner.web.mixed_content import run

        html = (
            '<script src="//cdn.test/a.js"></script>'
            '<script src="https://cdn.test/b.js"></script>'
            '<img src="/local/c.png">'
        )
        fs = run(self._engine({"https://secure.test/": html}))
        assert not any(f.raw.get("category") in ("active", "passive", "form") for f in fs)
        assert fs and fs[0].severity is Severity.INFO
        assert fs[0].raw["https_pages"] == 1

    def test_http_page_is_ignored(self):
        from scanner.web.mixed_content import run

        # resources on an HTTP page carry no mixed-content risk (no secure context to downgrade)
        html = '<script src="http://cdn.test/a.js"></script>'
        fs = run(self._engine({"http://plain.test/": html}))
        assert fs and fs[0].severity is Severity.INFO
        assert fs[0].raw["https_pages"] == 0

    def test_link_non_subresource_rel_ignored(self):
        from scanner.web.mixed_content import run

        # <link rel="dns-prefetch"/"canonical"> is not a sub-resource load -> not mixed content
        html = '<link rel="canonical" href="http://secure.test/"><link rel="dns-prefetch" href="http://cdn.test">'
        fs = run(self._engine({"https://secure.test/": html}))
        assert not any(f.raw.get("category") == "active" for f in fs)

    def test_examples_capped(self):
        from scanner.web.mixed_content import run

        imgs = "".join(f'<img src="http://img.test/{i}.png">' for i in range(20))
        fs = run(self._engine({"https://secure.test/": f"<html>{imgs}</html>"}))
        passive = [f for f in fs if f.raw.get("category") == "passive"][0]
        assert passive.raw["count"] == 20
        assert len(passive.raw["examples"]) == 8  # _MAX_EXAMPLES

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.mixed_content" in config.PROFILE_MODULES["passive"]
        assert "scanner.web.mixed_content" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["mixed_content"]["cwe"] == "CWE-319"


class TestDebugEndpoints:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def _single(self, base_url, path, text, headers=None, status=200, home="<html>home</html>"):
        """Engine that serves *text* at exactly *path* and a plain homepage everywhere else."""
        want_path, want_text, want_headers, want_status = path, text, headers or {}, status

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == want_path:
                    return httpx.Response(want_status, text=want_text, headers=want_headers)
                if req.url.path == "/":
                    return httpx.Response(200, text=home)
                return httpx.Response(404, text="nope")

        return self._eng(base_url, _T())

    def _services(self, findings):
        return {f.raw.get("service") for f in findings if f.raw.get("service")}

    # ── Spring Boot Actuator surfaces ──
    def test_actuator_base_is_low(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator",
            '{"_links":{"self":{"href":"/actuator"},"health":{"href":"/actuator/health"}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if x.raw.get("service") == "Spring Boot Actuator"]
        assert f and f[0].severity == Severity.LOW

    def test_actuator_beans_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/beans",
            '{"beans":{"myBean":{"scope":"singleton","type":"com.x.Y","dependencies":[]}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "beans" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_actuator_health_is_info(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/health",
            '{"status":"UP","components":{"db":{"status":"UP"}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "health" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.INFO

    def test_actuator_httpexchanges_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/httpexchanges",
            '{"exchanges":[{"timeTaken":"PT0.1S","request":{"uri":"/x","headers":{}}}]}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "httpexchanges" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_actuator_configprops_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/configprops",
            '{"contexts":{"app":{"beans":{"x":{"configurationProperties":{}}}}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "configprops" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_legacy_env_at_root_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/env", '{"propertySources":[{"name":"applicationConfig"}]}', {"content-type": "application/json"}
        )
        f = [x for x in run(eng) if x.raw.get("endpoint") == "/env"]
        assert f and f[0].severity == Severity.HIGH

    # ── Jolokia (JMX over HTTP) ──
    def test_jolokia_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/jolokia",
            '{"request":{"type":"version"},"value":{"agent":"1.6.2"},"status":200}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "jolokia" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    # ── Symfony / Go ──
    def test_symfony_profiler_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/_profiler", "<html><title>Symfony Profiler</title><div class='sf-toolbar'></div></html>"
        )
        f = [x for x in run(eng) if "symfony" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_go_pprof_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/debug/pprof/",
            "<html>/debug/pprof/<br>Types of profiles available:<a href='heap'>heap</a> goroutine</html>",
        )
        f = [x for x in run(eng) if "pprof" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_go_expvar_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/debug/vars",
            '{"cmdline":["/app"],"memstats":{"Alloc":123,"GC":{}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "expvar" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    # ── Rails / Laravel ──
    def test_rails_routes_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/rails/info/routes", "<table><tr><th>Helper</th><th>HTTP Verb</th><th>Path</th></tr></table>"
        )
        f = [x for x in run(eng) if "rails" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_laravel_telescope_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/telescope/requests", '{"entries":[],"telescope":true}', {"content-type": "application/json"}
        )
        f = [x for x in run(eng) if "telescope" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_laravel_debugbar_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/_debugbar/open",
            '{"phpdebugbar":{"id":"abc"},"messages":[]}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "debugbar" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_actuator_loggers_is_low(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/loggers",
            '{"levels":["OFF","ERROR"],"loggers":{"ROOT":{"configuredLevel":"INFO"}}}',
            {"content-type": "application/json"},
        )
        f = [x for x in run(eng) if "loggers" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.LOW

    def test_clean_target_reports_none(self, base_url):
        """A target that 404s every probe path (and a plain homepage) exposes nothing."""
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="not found")

        findings = run(self._eng(base_url, _T()))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "None Exposed" in findings[0].title

    # ── False-positive guards ──
    def test_phpinfo_signature_requires_more_than_version_string(self, base_url):
        """A page that merely says 'PHP Version 8.1' (a changelog/footer) is NOT phpinfo()."""
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/info.php", "<html><body>Changelog: upgraded to PHP Version 8.1 last week.</body></html>"
        )
        assert not [f for f in run(eng) if f.raw.get("service") == "phpinfo()"]

    def test_waf_block_page_with_signature_is_not_flagged(self, base_url):
        """A WAF 403 block page that happens to echo a signature word must not be a finding."""
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url,
            "/actuator/env",
            "<html>Request blocked. Generated by cloudfront. propertySources</html>",
            status=403,
        )
        assert not [f for f in run(eng) if f.raw.get("endpoint") == "/actuator/env"]

    def test_heapdump_via_hprof_disposition_is_critical(self, base_url):
        from scanner.web.debug_endpoints import run

        eng = self._single(
            base_url, "/actuator/heapdump", "", {"content-disposition": 'attachment; filename="heapdump.hprof"'}
        )
        hd = [f for f in run(eng) if "heapdump" in f.title.lower()]
        assert hd and hd[0].severity == Severity.CRITICAL

    def test_actuator_env_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/actuator/env":
                    return httpx.Response(
                        200,
                        text='{"propertySources":[{"name":"systemEnvironment"}]}',
                        headers={"content-type": "application/json"},
                    )
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        env = [f for f in findings if "/env" in f.title]
        assert env and env[0].severity == Severity.HIGH
        assert env[0].cwe == "CWE-215"

    def test_heapdump_is_critical_via_head(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/actuator/heapdump":
                    # HEAD returns octet-stream with no body (must never be downloaded).
                    return httpx.Response(200, headers={"content-type": "application/octet-stream"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        hd = [f for f in findings if "heapdump" in f.title.lower()]
        assert hd and hd[0].severity == Severity.CRITICAL

    def test_phpinfo_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("/phpinfo.php", "/info.php", "/phpinfo"):
                    return httpx.Response(200, text="<html><title>phpinfo()</title>PHP Version 8.1.2</html>")
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        php = [f for f in findings if f.raw.get("service") == "phpinfo()"]
        assert php and php[0].severity == Severity.HIGH
        assert len(php) == 1  # deduped across the several phpinfo paths

    def test_werkzeug_debugger_is_critical(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Any unknown path triggers the Werkzeug interactive debugger page.
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(500, text="<html><title>Werkzeug Debugger</title>Traceback</html>")

        findings = run(self._eng(base_url, _T()))
        wz = [f for f in findings if "werkzeug" in f.title.lower()]
        assert wz and wz[0].severity == Severity.CRITICAL

    def test_django_debug_page_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(
                    404,
                    text=(
                        "<html>Page not found (404). Using the URLconf defined in myproj.urls. "
                        "You're seeing this error because you have DEBUG = True. Request Method: GET</html>"
                    ),
                )

        findings = run(self._eng(base_url, _T()))
        dj = [f for f in findings if "django" in f.title.lower()]
        assert dj and dj[0].severity == Severity.HIGH

    def test_catch_all_homepage_is_not_flagged(self, base_url):
        """A server that returns the homepage for every path (soft-404 router) must not fingerprint
        any debug endpoint."""
        from scanner.web.debug_endpoints import run

        home = "<html><body>" + ("welcome " * 100) + "</body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=home)

        findings = run(self._eng(base_url, _T()))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "None Exposed" in findings[0].title

    def test_prometheus_metrics_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/metrics":
                    return httpx.Response(
                        200,
                        text="# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 5",
                        headers={"content-type": "text/plain"},
                    )
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        assert any(
            f.raw.get("service", "").startswith("Prometheus") and f.severity == Severity.MEDIUM for f in findings
        )

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.debug_endpoints" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["debug_endpoints"]["cwe"] == "CWE-215"


class TestOpenapiDiscovery:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    _SPEC = {
        "openapi": "3.0.1",
        "info": {"title": "Acme API", "version": "1.0"},
        "servers": [{"url": "/api/v1"}],
        "paths": {
            "/users": {"get": {}, "post": {}},
            "/users/{id}": {"get": {}, "delete": {}},
            "/admin/reset": {"post": {}},
            "/health": {"get": {}},
        },
    }

    def test_spec_is_parsed_and_enumerated(self, base_url):
        from scanner.web.openapi_discovery import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/openapi.json":
                    return httpx.Response(
                        200, text=json.dumps(TestOpenapiDiscovery._SPEC), headers={"content-type": "application/json"}
                    )
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        spec = [f for f in findings if f.raw.get("spec_url") == "/openapi.json"]
        assert spec and spec[0].severity == Severity.LOW
        f = spec[0]
        assert f.raw["operation_count"] == 6  # 2 + 2 + 1 + 1
        assert f.raw["write_operations"] == 3  # post, delete, post
        assert "/admin/reset" in f.raw["admin_endpoints"]
        assert f.raw["api_title"] == "Acme API"
        assert any("POST /users" in e for e in f.raw["endpoints"])

    def test_non_spec_json_is_not_flagged(self, base_url):
        """A plain JSON API response (not an OpenAPI doc) at a spec path must not be flagged."""
        from scanner.web.openapi_discovery import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("/openapi.json", "/swagger.json", "/api-docs"):
                    return httpx.Response(
                        200, text='{"message":"not a spec","data":[]}', headers={"content-type": "application/json"}
                    )
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        assert findings and findings[0].severity == Severity.INFO
        assert "None Found" in findings[0].title

    def test_duplicate_spec_served_at_several_paths_reported_once(self, base_url):
        from scanner.web.openapi_discovery import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # The same spec is served at both /openapi.json and /swagger.json.
                if req.url.path in ("/openapi.json", "/swagger.json"):
                    return httpx.Response(
                        200, text=json.dumps(TestOpenapiDiscovery._SPEC), headers={"content-type": "application/json"}
                    )
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        specs = [f for f in findings if f.raw.get("spec_url")]
        assert len(specs) == 1  # deduped by endpoint signature

    def test_swagger_ui_only_is_info(self, base_url):
        """A Swagger-UI page with no parseable spec is an INFO note, not a LOW finding."""
        from scanner.web.openapi_discovery import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/swagger-ui.html":
                    return httpx.Response(200, text="<html><div id='swagger-ui'></div></html>")
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        assert findings and findings[0].severity == Severity.INFO
        assert "Documentation UI" in findings[0].title

    def test_swagger2_host_basepath_and_unauth_operations(self, base_url):
        """Swagger 2.0: base is host+basePath; operations with no security scheme are counted."""
        from scanner.web.openapi_discovery import run

        spec = {
            "swagger": "2.0",
            "info": {"title": "Legacy API"},
            "host": "api.corp",
            "basePath": "/v1",
            "paths": {"/pay": {"post": {}}, "/me": {"get": {}}},
        }

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/v2/api-docs":
                    return httpx.Response(200, text=json.dumps(spec), headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url")][0]
        assert f.raw["base"] == "api.corp/v1"
        assert f.raw["security_schemes"] == 0
        assert f.raw["unauthenticated_operations"] == 2
        assert "no security scheme" in f.description.lower()

    def test_operations_with_security_scheme_are_not_all_unauth(self, base_url):
        """When a global security requirement is set, operations are not counted as unauthenticated."""
        from scanner.web.openapi_discovery import run

        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Secured API"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearer": []}],
            "paths": {"/orders": {"get": {}}, "/public": {"get": {"security": []}}},
        }

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/openapi.json":
                    return httpx.Response(200, text=json.dumps(spec), headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url")][0]
        assert f.raw["security_schemes"] == 1
        assert f.raw["unauthenticated_operations"] == 1  # only the security:[] opt-out one

    def test_swagger_resources_listing_is_followed(self, base_url):
        """A Springfox /swagger-resources listing points at the real spec, which is then parsed."""
        from scanner.web.openapi_discovery import run

        spec = {"openapi": "3.0.0", "info": {"title": "Followed API"}, "paths": {"/a": {"get": {}}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/swagger-resources":
                    return httpx.Response(
                        200,
                        text=json.dumps(
                            [{"name": "default", "location": "/v3/api-docs/custom", "url": "/v3/api-docs/custom"}]
                        ),
                        headers={"content-type": "application/json"},
                    )
                if req.url.path == "/v3/api-docs/custom":
                    return httpx.Response(200, text=json.dumps(spec), headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url") == "/v3/api-docs/custom"]
        assert f and f[0].raw["api_title"] == "Followed API"

    def test_yaml_spec_is_parsed(self, base_url):
        """A YAML OpenAPI spec is parsed when PyYAML is available (skipped otherwise)."""
        pytest.importorskip("yaml")
        from scanner.web.openapi_discovery import run

        yaml_spec = (
            "openapi: 3.0.0\ninfo:\n  title: YAML API\npaths:\n  /things:\n    get: {}\n"
            "  /things/{id}:\n    delete: {}\n"
        )

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/openapi.yaml":
                    return httpx.Response(200, text=yaml_spec, headers={"content-type": "application/yaml"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url") == "/openapi.yaml"]
        assert f and f[0].raw["operation_count"] == 2 and f[0].raw["write_operations"] == 1

    def test_large_api_endpoint_list_is_capped(self, base_url):
        from scanner.web.openapi_discovery import run

        paths = {f"/res{i}": {"get": {}} for i in range(100)}
        spec = {"openapi": "3.0.0", "info": {"title": "Big API"}, "paths": paths}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/openapi.json":
                    return httpx.Response(200, text=json.dumps(spec), headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url")][0]
        assert f.raw["operation_count"] == 100
        assert len(f.raw["endpoints"]) == 40  # _MAX_LIST
        assert any("and 60 more" in str(e) for e in f.raw["evidence"])

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.openapi_discovery" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["openapi_discovery"]["cwe"] == "CWE-200"


class TestErrorDisclosure:
    def _run(self, pages):
        from scanner.web.error_disclosure import run

        return run(_FakeCrawlEngine(pages))

    def test_python_traceback_is_medium(self):
        html = (
            'Traceback (most recent call last):\n'
            '  File "/app/views.py", line 42, in index\n'
            '    raise ValueError(x)\nValueError: boom'
        )
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "python"]
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].cwe == "CWE-209"

    def test_werkzeug_debugger_is_high(self):
        html = (
            "<title>Werkzeug Debugger</title> werkzeug.debug The debugger caught an exception in your WSGI application."
        )
        fs = self._run({"https://t/boom": html})
        assert fs[0].raw["category"] == "werkzeug" and fs[0].severity is Severity.HIGH

    def test_dotnet_ysod_is_medium(self):
        html = "Server Error in '/' Application. Stack Trace: System.NullReferenceException: Object reference not set."
        fs = self._run({"https://t/x.aspx": html})
        assert any(f.raw.get("category") == "dotnet" and f.severity is Severity.MEDIUM for f in fs)

    def test_java_stack_trace_detected(self):
        html = (
            "java.lang.NullPointerException\n"
            "\tat com.example.Foo.bar(Foo.java:21)\n"
            "\tat org.apache.catalina.core.StandardWrapper.service(StandardWrapper.java:100)"
        )
        fs = self._run({"https://t/app": html})
        assert any(f.raw.get("category") == "java" for f in fs)

    def test_php_warning_is_low(self):
        html = "<b>Warning</b>: mysqli_connect() failed in /var/www/html/db.php on line 12"
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "php"]
        assert hit and hit[0].severity is Severity.LOW

    def test_sql_error_detected(self):
        html = (
            "You have an error in your SQL syntax; check the manual. SQLSTATE[42000]: Syntax error or access violation"
        )
        fs = self._run({"https://t/search?q=1": html})
        assert any(f.raw.get("category") == "sql" for f in fs)

    def test_generic_error_page_not_flagged(self):
        """A styled, generic 'something went wrong' page has no stack trace — must not false-positive."""
        html = "<html><h1>Oops, something went wrong</h1><p>Please try again later.</p></html>"
        fs = self._run({"https://t/": html})
        assert len(fs) == 1 and fs[0].severity is Severity.INFO

    def test_single_keyword_does_not_fire(self):
        """One lone marker ('Exception:') is below the co-occurrence threshold — no finding."""
        html = "<p>An Exception: was logged. Contact support.</p>"
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_snippet_is_captured_and_bounded(self):
        html = 'Traceback (most recent call last):\n  File "/secret/app.py", line 9, in f\nKeyError: k'
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "python"][0]
        leak = [e for e in hit.raw["evidence"] if e.startswith("leak:")]
        assert leak and "Traceback" in leak[0]

    def test_clean_pages_is_info(self):
        fs = self._run({"https://t/": "<html><body>Welcome home</body></html>"})
        assert fs[0].severity is Severity.INFO and "None Detected" in fs[0].title

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.error_disclosure" in config.PROFILE_MODULES["passive"]
        assert "scanner.web.error_disclosure" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["error_disclosure"]["cwe"] == "CWE-209"


class TestSRICheck:
    def _run(self, pages):
        from scanner.web.sri_check import run

        return run(_FakeCrawlEngine(pages))

    def test_third_party_script_without_sri_is_medium(self):
        html = '<script src="https://cdn.example.net/jquery.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "script"]
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].cwe == "CWE-353"
        assert "cdn.example.net/jquery.min.js" in hit[0].raw["examples"][0]

    @pytest.mark.parametrize("csp, reported", [
        ("script-src 'self' https://cdn.example.net", True),
        ("default-src 'self' *.example.net; object-src 'none'", True),
        ("script-src 'self' https://cdn.example.net/lib/", True),
        ("script-src https://cdn.example.net, script-src https://cdn.example.net/lib/", True),
        ("script-src https://cdn.example.net, script-src 'self'", False),         # the second blocks it
        ("script-src 'self'", False),                                             # blocked
        ("script-src 'nonce-n'", False),                                          # allowed by its nonce
        ("script-src 'nonce-n' 'strict-dynamic' https://cdn.example.net", False),
        ("script-src https:", False),                                             # weak: reported as such
        ("script-src 'unsafe-inline' https://cdn.example.net", False),
        ("frame-ancestors 'none'", False), ("", False),
    ])
    def test_strict_csp_that_trusts_the_unprotected_script(self, csp, reported):
        from scanner.web.sri_check import run

        eng = _FakeCrawlEngine({"https://t/": '<script src="https://cdn.example.net/lib/a.js"></script>'})
        eng.get_crawl().csp["https://t/"] = csp
        hits = [f for f in run(eng) if f.raw.get("category") == "csp_trust"]
        assert bool(hits) is reported
        if reported:
            assert hits[0].severity is Severity.INFO and hits[0].cwe == "CWE-353"
            assert "lets in https://cdn.example.net/lib/a.js" in hits[0].raw["evidence"][0]

    def test_csp_trust_reads_the_meta_policy(self):
        from scanner.web.sri_check import run

        tags = "".join(f'<script src="https://cdn.example.net/{i}.js"></script>' for i in range(10))
        meta = '<meta http-equiv="Content-Security-Policy" content="script-src cdn.example.net">'
        eng = _FakeCrawlEngine({"https://t/": meta + tags})
        hit, = [f for f in run(eng) if f.raw.get("category") == "csp_trust"]
        assert hit.raw["count"] == 10 and hit.raw["evidence"][-1] == "… and 2 more"

    def test_protocol_relative_third_party_flagged(self):
        html = '<script src="//cdn.other.com/a.js"></script>'
        fs = self._run({"https://t/": html})
        assert any(f.raw.get("category") == "script" for f in fs)

    def test_same_origin_script_not_flagged(self):
        html = '<script src="https://t/local.js"></script><script src="/also-local.js"></script>'
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_script_with_integrity_not_flagged(self):
        html = '<script src="https://cdn.example.net/x.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_integrity_without_crossorigin_is_ineffective_info(self):
        html = '<script src="https://cdn.example.net/x.js" integrity="sha384-abc"></script>'
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "ineffective_sri"]
        assert hit and hit[0].severity is Severity.INFO
        assert "cdn.example.net/x.js" in hit[0].raw["examples"][0]
        # It is NOT also reported as a missing-SRI (integrity IS present)
        assert not any(f.raw.get("category") == "script" for f in fs)

    def test_bare_crossorigin_attribute_is_effective(self):
        # `<script crossorigin>` (no value) is valid and equivalent to anonymous → SRI is effective.
        html = '<script src="https://cdn.example.net/x.js" integrity="sha384-abc" crossorigin></script>'
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)
        assert not any(f.raw.get("category") == "ineffective_sri" for f in fs)

    def test_stylesheet_integrity_without_crossorigin_is_ineffective(self):
        html = '<link rel="stylesheet" href="https://fonts.vendor.com/s.css" integrity="sha384-s">'
        fs = self._run({"https://t/": html})
        assert any(f.raw.get("category") == "ineffective_sri" for f in fs)

    def test_third_party_stylesheet_is_low(self):
        html = '<link rel="stylesheet" href="https://fonts.vendor.com/style.css">'
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "stylesheet"]
        assert hit and hit[0].severity is Severity.LOW

    def test_data_uri_and_inline_ignored(self):
        html = (
            '<script>var x=1;</script>'
            '<script src="data:text/javascript,alert(1)"></script>'
            '<link rel="icon" href="https://cdn.x.com/favicon.ico">'
        )
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_same_cdn_from_many_pages_deduped(self):
        html = '<script src="https://cdn.example.net/app.js"></script>'
        fs = self._run({"https://t/a": html, "https://t/b": html, "https://t/c": html})
        hit = [f for f in fs if f.raw.get("category") == "script"][0]
        assert hit.raw["count"] == 1 and hit.raw["pages"] == 3

    def test_clean_is_info(self):
        fs = self._run({"https://t/": "<html><body>hi</body></html>"})
        assert fs[0].severity is Severity.INFO and "No Missing SRI" in fs[0].title

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.sri_check" in config.PROFILE_MODULES["passive"]
        assert config.FINDING_TAXONOMY["sri_check"]["cwe"] == "CWE-353"
        assert config.FINDING_TAXONOMY["sri_check"]["owasp"].startswith("A08")


class TestJsLibs:
    def _run(self, pages):
        from scanner.web.js_libs import run

        return run(_FakeCrawlEngine(pages))

    def _vuln(self, fs):
        return [f for f in fs if f.raw.get("library")]

    def test_old_jquery_flagged_medium_with_cve(self):
        html = '<script src="https://code.jquery.com/jquery-3.4.1.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].raw["library"] == "jQuery" and hit[0].raw["version"] == "3.4.1"
        assert "CVE-2020-11022" in hit[0].raw["cve"]
        assert hit[0].cwe == "CWE-1104"

    def test_current_jquery_not_flagged(self):
        html = '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)
        assert fs[0].severity is Severity.INFO and "No Known-Vulnerable" in fs[0].title

    def test_wordpress_ver_query_param_parsed(self):
        html = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=1.12.4"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["version"] == "1.12.4"

    def test_angularjs_cdn_path_parsed_and_flagged(self):
        html = '<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.6.9/angular.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "AngularJS" and hit[0].raw["version"] == "1.6.9"

    def test_handlebars_old_is_high_rce(self):
        html = '<script src="/js/handlebars-4.7.6.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].severity is Severity.HIGH and hit[0].raw["library"] == "Handlebars"

    def test_bootstrap_patched_4x_not_flagged(self):
        html = '<script src="/vendor/bootstrap-4.6.0.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_bootstrap_vulnerable_4x_flagged(self):
        html = '<script src="/vendor/bootstrap-4.3.0.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Bootstrap" and hit[0].raw["version"] == "4.3.0"

    def test_jquery_migrate_not_misattributed(self):
        # jquery-migrate / jquery.validate must not be read as jQuery itself.
        html = (
            '<script src="/js/jquery-migrate-3.0.0.min.js"></script>'
            '<script src="/js/jquery.validate.min.js"></script>'
        )
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_unknown_version_not_flagged(self):
        # No readable version → no finding (low false-positive stance).
        html = '<script src="/js/jquery.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_same_lib_version_deduped_across_pages(self):
        html = '<script src="/js/lodash-4.17.10.js"></script>'
        fs = self._run({"https://t/a": html, "https://t/b": html})
        hit = self._vuln(fs)
        assert len(hit) == 1 and hit[0].raw["pages"] == 2

    def test_inline_banner_version_flagged(self):
        # No src URL to parse — version comes only from the inlined library banner.
        html = '<script>/*! jQuery v3.4.1 | (c) jQuery Foundation */ ;(function(){})();</script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "jQuery" and hit[0].raw["version"] == "3.4.1"
        assert "inline banner" in str(hit[0].raw["evidence"]).lower() or hit[0].raw["pages"] == 1

    def test_banner_without_version_not_flagged(self):
        html = '<script>// just mentions jQuery UI with no version here</script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    # First lines of the published files (npm), where the file name alone gives no version.
    @pytest.mark.parametrize("banner, expected", [
        ("/*!\n * jQuery JavaScript Library v3.4.1\n * https://jquery.com/", ("jQuery", "3.4.1")),
        ("/*! jQuery UI - v1.12.1 - 2016-09-14", ("jQuery UI", "1.12.1")),
        ("/*! jQuery Validation Plugin - v1.19.1 - 6/15/2019", ("jQuery Validation", "1.19.1")),
        ("/*\n AngularJS v1.7.9\n (c) 2010-2018 Google, Inc.", ("AngularJS", "1.7.9")),
        ("/*!\n * Vue.js v2.6.14\n * (c) 2014-2021 Evan You", ("Vue", "2.6.14")),
        ("/*!\n  * Bootstrap v4.3.0 (https://getbootstrap.com/)", ("Bootstrap", "4.3.0")),
        ("//     Underscore.js 1.9.1\n//     http://underscorejs.org", ("Underscore", "1.9.1")),
        ("/**!\n\n @license\n handlebars v4.7.6", ("Handlebars", "4.7.6")),
        ("/*! Select2 4.0.5 | https://github.com/select2/select2", ("Select2", "4.0.5")),
        ("/* axios v0.21.0 | (c) 2020 by Matt Zabriskie */", ("Axios", "0.21.0")),
        ("//! moment.js\n//! version : 2.29.1\n//! authors : Tim Wood", ("Moment.js", "2.29.1")),
        ("/**\n * TinyMCE version 6.0.0 (2022-03-03)\n */", ("TinyMCE", "6.0.0")),
        ("/**\n * Copyright (c) Tiny Technologies, Inc. All rights reserved.\n * Licensed under the LGPL.\n"
         " *\n * Version: 5.10.0 (2021-10-11)\n */", ("TinyMCE", "5.10.0")),
    ])
    def test_published_banners_are_read(self, banner, expected):
        from scanner.web.js_libs import _LIBS, _extract_banners

        assert _extract_banners(banner) == [expected]
        assert expected[0] in {lib.name for lib in _LIBS}

    @pytest.mark.parametrize("text", [
        "/**\n * @license\n * Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE\n */",
        "/*! my-slider 2.0.0 - requires jQuery v1.7.2 */",
        "/*\n * jQuery v1.7.2+ needed\n */",
        'console.log("jQuery v1.7.2 found")',
    ])
    def test_mention_of_another_library_is_not_a_banner(self, text):
        from scanner.web.js_libs import _extract_banners

        assert _extract_banners(text) == []

    def test_self_hosted_library_without_version_in_its_name(self):
        from scanner.crawler import CrawlResult
        from scanner.web import js_libs

        def handler(request):
            return httpx.Response(200, text="/*! jQuery v3.4.1 | (c) JS Foundation */\n!function(){}()",
                                  headers={"content-type": "text/javascript"})

        eng = ScanEngine("https://t", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            pages={"https://t/": '<script src="/js/jquery.min.js"></script>'}))
        eng._client = httpx.Client(transport=httpx.MockTransport(handler))
        hit = self._vuln(js_libs.run(eng))
        assert [f.raw["version"] for f in hit] == ["3.4.1"]
        assert "script: https://t/js/jquery.min.js (version banner)" in hit[0].raw["evidence"]

    def test_bootstrap_version_read_from_css_link(self):
        # Bootstrap often ships its version only in the stylesheet URL, not a <script>.
        html = '<link rel="stylesheet" href="/vendor/bootstrap-4.3.0.min.css">'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Bootstrap" and hit[0].raw["version"] == "4.3.0"

    def test_bootstrap_cdn_at_version_in_css_link(self):
        # jsdelivr/unpkg style: bootstrap@4.3.1/dist/css/bootstrap.min.css
        html = ('<link rel="stylesheet" '
                'href="https://cdn.jsdelivr.net/npm/bootstrap@4.2.3/dist/css/bootstrap.min.css">')
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Bootstrap" and hit[0].raw["version"] == "4.2.3"

    def test_bootstrap_css_wordpress_ver_param(self):
        html = '<link rel="stylesheet" href="/wp-content/themes/x/bootstrap.min.css?ver=4.2.1">'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Bootstrap" and hit[0].raw["version"] == "4.2.1"

    def test_current_bootstrap_css_not_flagged(self):
        html = '<link rel="stylesheet" href="/vendor/bootstrap-4.6.0.min.css">'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_non_asset_link_ignored(self):
        # A <link rel="canonical"> that happens to carry a version-like path must not be read.
        html = '<link rel="canonical" href="https://t/bootstrap-4.3.0/page">'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_underscore_template_injection_flagged(self):
        html = '<script src="https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.9.1/underscore.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Underscore" and hit[0].raw["version"] == "1.9.1"
        assert "CVE-2021-23358" in hit[0].raw["cve"]

    def test_underscore_below_affected_floor_not_flagged(self):
        # 1.3.1 is below the at_least floor (1.3.2) of the only range → not flagged.
        html = '<script src="/js/underscore-1.3.1.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_underscore_patched_not_flagged(self):
        html = '<script src="/js/underscore-1.13.1.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_dompurify_3x_bypass_flagged(self):
        html = '<script src="https://cdn.jsdelivr.net/npm/dompurify@3.0.5/dist/purify.min.js"></script>'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "DOMPurify" and hit[0].raw["version"] == "3.0.5"

    def test_dompurify_patched_3x_not_flagged(self):
        html = '<script src="https://cdn.jsdelivr.net/npm/dompurify@3.1.3/dist/purify.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_dompurify_gap_between_ranges_not_flagged(self):
        # 2.5.0+ (below 3.0.0) is patched: outside both the <2.5.0 and >=3.0.0 ranges.
        html = '<script src="/js/dompurify-2.5.4.min.js"></script>'
        fs = self._run({"https://t/": html})
        assert not self._vuln(fs)

    def test_select2_xss_flagged(self):
        html = '<link rel="stylesheet" href="/cdn/select2@4.0.3/dist/css/select2.min.css">'
        fs = self._run({"https://t/": html})
        hit = self._vuln(fs)
        assert hit and hit[0].raw["library"] == "Select2" and hit[0].raw["version"] == "4.0.3"

    def test_tinymce_5x_and_6x_ranges(self):
        for ver, flagged in [("5.9.2", True), ("5.10.7", False), ("6.2.0", True), ("6.3.1", False)]:
            html = f'<script src="https://cdn.tiny.cloud/1/x/tinymce/{ver}/tinymce.min.js"></script>'
            hit = self._vuln(self._run({"https://t/": html}))
            assert bool(hit) is flagged, f"tinymce {ver} expected flagged={flagged}"

    def test_axios_ssrf_old_and_csrf_1x(self):
        ssrf = self._vuln(self._run({"https://t/": '<script src="/js/axios-0.19.0.min.js"></script>'}))
        assert ssrf and "CVE-2020-28168" in ssrf[0].raw["cve"]
        csrf = self._vuln(self._run({"https://t/": '<script src="https://cdn.jsdelivr.net/npm/axios@1.5.0/dist/axios.min.js"></script>'}))
        assert csrf and "CVE-2023-45857" in csrf[0].raw["cve"]
        assert not self._vuln(self._run({"https://t/": '<script src="/js/axios-1.6.2.min.js"></script>'}))

    def test_vue2_eol_flagged_low_vue3_not(self):
        v2 = self._vuln(self._run({"https://t/": '<script src="https://cdn.jsdelivr.net/npm/vue@2.6.14/dist/vue.min.js"></script>'}))
        assert v2 and v2[0].raw["library"] == "Vue" and v2[0].severity is Severity.LOW
        v3 = self._vuln(self._run({"https://t/": '<script src="https://cdn.jsdelivr.net/npm/vue@3.4.0/dist/vue.global.js"></script>'}))
        assert not v3

    def test_vue_router_not_misattributed_as_vue(self):
        html = '<script src="https://cdn.jsdelivr.net/npm/vue-router@3.5.0/dist/vue-router.min.js"></script>'
        assert not self._vuln(self._run({"https://t/": html}))

    def test_swfobject_flagged_eol_low(self):
        html = '<script src="/js/swfobject-2.2.js"></script>'
        hit = self._vuln(self._run({"https://t/": html}))
        assert hit and hit[0].raw["library"] == "SWFObject" and hit[0].severity is Severity.LOW

    def test_jquery_validation_redos_flagged_not_jquery(self):
        html = '<script src="/wp-content/plugins/x/jquery.validate.min.js?ver=1.19.3"></script>'
        hit = self._vuln(self._run({"https://t/": html}))
        assert hit and hit[0].raw["library"] == "jQuery Validation" and hit[0].raw["version"] == "1.19.3"

    def test_jquery_validation_patched_not_flagged(self):
        html = '<script src="/js/jquery-validation-1.19.5.min.js"></script>'
        assert not self._vuln(self._run({"https://t/": html}))

    def test_plain_jquery_ver_still_read(self):
        # The tightened ?ver= pattern must still read real jQuery.
        html = '<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.4.1"></script>'
        hit = self._vuln(self._run({"https://t/": html}))
        assert hit and hit[0].raw["library"] == "jQuery" and hit[0].raw["version"] == "3.4.1"

    def test_version_compare_padding(self):
        from scanner.web.js_libs import _lt

        assert _lt("1.6.9", "1.8.0")
        assert _lt("3.4", "3.5.0")
        assert not _lt("4.6.0", "4.3.1")
        assert not _lt("3.5.0", "3.5.0")  # equal is not "below"

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.js_libs" in config.PROFILE_MODULES["passive"]
        assert "scanner.web.js_libs" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["js_libs"]["cwe"] == "CWE-1104"
        assert config.FINDING_TAXONOMY["js_libs"]["owasp"].startswith("A06")


class TestSecretsScan:
    # A realistic 36-char GitHub token body and a 40-char AWS secret body (not the docs example).
    _GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    _AWS_SECRET = "wJalrXUtnFEMI/K7MDENGbPxRfiCYzEXAMPLEKEY"[:-7] + "zQ3xT9Lm"  # 40 chars, high entropy

    def _run(self, pages):
        from scanner.web.secrets_scan import run

        return run(_FakeCrawlEngine(pages))

    def test_github_token_is_critical(self):
        fs = self._run({"https://t/app.js": f'const t="{self._GH}";'})
        hit = [f for f in fs if f.raw.get("provider") == "GitHub Token"]
        assert hit and hit[0].severity is Severity.CRITICAL
        assert hit[0].cwe == "CWE-798"
        assert self._GH not in hit[0].raw["secret"]  # redacted, never the full value

    def test_aws_access_key_id_is_high(self):
        fs = self._run({"https://t/": 'AWS_KEY = "AKIA1234567890ABCDEF"'})
        assert any(f.raw.get("provider") == "AWS Access Key ID" and f.severity is Severity.HIGH for f in fs)

    def test_aws_docs_example_key_not_flagged(self):
        fs = self._run({"https://t/": "AKIAIOSFODNN7EXAMPLE"})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_placeholder_value_not_flagged(self):
        fs = self._run({"https://t/": 'api_key = "your_api_key_here"'})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_low_entropy_generic_value_not_flagged(self):
        fs = self._run({"https://t/": 'password = "aaaaaaaaaaaaaaaa"'})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_pem_private_key_is_critical(self):
        fs = self._run({"https://t/key": "-----BEGIN RSA PRIVATE KEY-----\nMIIEx...\n-----END"})
        assert any(f.raw.get("provider") == "Private Key (PEM)" and f.severity is Severity.CRITICAL for f in fs)

    def test_shopify_access_token_is_critical(self):
        tok = "shpat_" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        fs = self._run({"https://t/app.js": f'SHOP="{tok}"'})
        hit = [f for f in fs if f.raw.get("provider") == "Shopify Access Token"]
        assert hit and hit[0].severity is Severity.CRITICAL and tok not in hit[0].raw["secret"]

    def test_google_oauth_client_secret_is_high(self):
        tok = "GOCSPX-" + "aB3dE5gH7jK9mN1pQ3sU5wX7zB9d"
        fs = self._run({"https://t/": f'client_secret="{tok}"'})
        assert any(f.raw.get("provider") == "Google OAuth Client Secret" and f.severity is Severity.HIGH for f in fs)

    def test_google_access_token_ya29_is_high(self):
        tok = "ya29." + "A0b1C2d3E4f5G6h7I8j9K0l1M2n3O4p5Q6r7S8t9U0v1W2"
        fs = self._run({"https://t/": f'access_token="{tok}"'})
        assert any(f.raw.get("provider") == "Google OAuth Access Token" and f.severity is Severity.HIGH for f in fs)

    def test_mailchimp_key_is_high(self):
        # Built from fragments so the contiguous key shape never appears in source (push protection).
        tok = "a1b2c3d4e5f6a7b8" + "c9d0e1f2a3b4c5d6" + "-us7"
        fs = self._run({"https://t/": f'MC="{tok}"'})
        assert any(f.raw.get("provider") == "Mailchimp API Key" for f in fs)

    def test_postman_key_is_high(self):
        tok = "PMAK-" + "a1b2c3d4e5f6a7b8c9d0e1f2" + "-" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7"
        fs = self._run({"https://t/": f'PM="{tok}"'})
        assert any(f.raw.get("provider") == "Postman API Key" for f in fs)

    def test_telegram_bot_token_is_medium(self):
        tok = "123456789:AA" + "GhJkLmNoPqRsTuVwXyZ0123456789abcd_e"
        fs = self._run({"https://t/": f'BOT="{tok}"'})
        assert any(f.raw.get("provider") == "Telegram Bot Token" and f.severity is Severity.MEDIUM for f in fs)

    def test_new_providers_dont_touch_aiza_ai_key(self):
        """The non-AI Google secrets must not steal llm_recon's AIza keys."""
        fs = self._run({"https://t/": 'K="AIzaSyA1234567890abcdefghijklmnopqrst0"'})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_stripe_live_key_is_critical(self):
        fs = self._run({"https://t/": 'k="sk_live_' + "A1b2C3d4E5f6G7h8I9j0K1l2" + '"'})
        assert any(f.raw.get("provider") == "Stripe Live Secret Key" for f in fs)

    def test_generic_high_entropy_secret_is_medium(self):
        fs = self._run({"https://t/": 'client_secret = "x7Qf9Lz2Rm4Tn8Vp1Wc6Yd3"'})
        hit = [f for f in fs if f.raw.get("provider") == "Generic Hard-coded Secret"]
        assert hit and hit[0].severity is Severity.MEDIUM

    def test_same_secret_across_pages_deduped(self):
        page = f'const t="{self._GH}";'
        fs = self._run({"https://t/a": page, "https://t/b": page})
        hit = [f for f in fs if f.raw.get("provider") == "GitHub Token"][0]
        assert hit.raw["pages"] == 2

    def test_does_not_flag_ai_keys_owned_by_llm_recon(self):
        """sk-ant / sk-proj / AIza belong to llm_recon — secrets_scan must not double-report them."""
        fs = self._run(
            {"https://t/": 'A="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV"; B="AIzaSyA1234567890abcdefghijklmnopqrst0"'}
        )
        assert all(f.severity is Severity.INFO for f in fs)

    def test_clean_is_info(self):
        fs = self._run({"https://t/": "<html>nothing secret here</html>"})
        assert fs[0].severity is Severity.INFO and "None Detected" in fs[0].title

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.secrets_scan" in config.PROFILE_MODULES["passive"]
        assert config.FINDING_TAXONOMY["secrets_scan"]["cwe"] == "CWE-798"

    # ── source maps ──
    def test_secret_found_in_the_code_restored_by_a_source_map(self):
        from scanner.scripts import Script
        from scanner.source_maps import SourceFile, SourceMap
        from scanner.web import secrets_scan

        gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        eng = _FakeCrawlEngine({"https://t/": "<html></html>"})
        eng.get_source_maps = lambda: [SourceMap(
            "https://t/app.js.map", Script("https://t/app.js", "", "https://t/"),
            (SourceFile("src/a.ts", None), SourceFile("src/b.ts", f'const token = "{gh}";')))]
        hit = [f for f in secrets_scan.run(eng) if f.raw.get("provider") == "GitHub Token"]
        assert hit and hit[0].raw["examples"] == ["https://t/app.js.map"]
        assert gh not in str(hit[0].raw)


class TestHPP:
    def _engine(self, transport, params):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://hpp.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=params))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def _run(self, policy, param="id"):
        url = f"http://hpp.test/p?{param}=1"
        eng = self._engine(_HPPReflect(param, policy), [url])
        from scanner.web import hpp_detect

        return hpp_detect.run(eng)

    def test_concat_is_low_indicator(self):
        fs = self._run("concat")
        hit = [f for f in fs if f.raw.get("behaviour") == "concat"]
        assert hit and hit[0].severity is Severity.LOW and hit[0].verified

    def test_both_is_low_indicator(self):
        fs = self._run("both")
        hit = [f for f in fs if f.raw.get("behaviour") == "both"]
        assert hit and hit[0].severity is Severity.LOW

    def test_last_wins_is_info(self):
        fs = self._run("last")
        hit = [f for f in fs if f.raw.get("behaviour") == "last"]
        assert hit and hit[0].severity is Severity.INFO

    def test_first_wins_is_info(self):
        fs = self._run("first")
        hit = [f for f in fs if f.raw.get("behaviour") == "first"]
        assert hit and hit[0].severity is Severity.INFO

    def test_no_reflection_is_clean_info(self):
        fs = self._run("none")
        assert len(fs) == 1 and fs[0].severity is Severity.INFO
        assert "No Reflected" in fs[0].title

    def test_no_params_is_info(self):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://hpp.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[]))
        eng._client = httpx.Client(transport=_HPPReflect("x", "none"), verify=False)
        from scanner.web import hpp_detect

        fs = hpp_detect.run(eng)
        assert len(fs) == 1 and "No Parameters" in fs[0].title

    def test_safe_mode_skips(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://hpp.test", rate_delay=SAFE_MODE_RATE_DELAY)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=["http://hpp.test/p?id=1"]))
        eng._client = httpx.Client(transport=_HPPReflect("id", "concat"), verify=False)
        from scanner.web import hpp_detect

        fs = hpp_detect.run(eng)
        assert len(fs) == 1 and fs[0].raw.get("reason") == "safe_mode"

    def test_param_cap_respected(self):
        # 20 distinct params, only _MAX_PARAMS (12) should be probed.
        from scanner.web import hpp_detect

        url = "http://hpp.test/p?" + "&".join(f"q{i}=1" for i in range(20))
        eng = self._engine(_HPPReflect("none", "none"), [url])
        targets = hpp_detect._discover(eng)
        assert len(targets) == hpp_detect._MAX_PARAMS

    def test_benign_params_folded_into_single_summary(self):
        # Several params all last-wins → one INFO summary, not one finding per param.
        from scanner.web import hpp_detect

        class _AllLast(httpx.BaseTransport):
            def handle_request(self, request):
                from urllib.parse import parse_qsl, urlparse

                q = parse_qsl(urlparse(str(request.url)).query, keep_blank_values=True)
                # reflect the *last* value of whichever param has a duplicate
                dup = [k for k in {k for k, _ in q} if [kk for kk, _ in q].count(k) >= 2]
                shown = [v for k, v in q if k == dup[0]][-1] if dup else ""
                return httpx.Response(200, text=f"<html>{shown}</html>")

        url = "http://hpp.test/p?a=1&b=2&c=3"
        eng = self._engine(_AllLast(), [url])
        fs = hpp_detect.run(eng)
        summaries = [f for f in fs if "Duplicate-Parameter Handling Observed" in f.title]
        assert len(summaries) == 1
        assert sorted(summaries[0].raw["params"]) == ["a", "b", "c"]
        assert summaries[0].severity is Severity.INFO

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.hpp_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["hpp_detect"]["cwe"] == "CWE-235"


class TestCacheAudit:
    def _engine(self, transport, profile="full", rate_delay=0, pages=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://cache.test", profile=profile, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages or {}))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_cacheable_session_cookie_is_medium(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc; Path=/", "cache-control": "public, max-age=600"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Served Cacheable" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM and hit[0].verified

    def test_no_store_session_cookie_is_clean(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "no-store"})
        fs = cache_audit.run(self._engine(t))
        assert all(f.severity is Severity.INFO for f in fs)

    def test_private_session_cookie_is_browser_cache_low(self):
        # `private` stops shared caches (no MEDIUM) but the browser still stores the body → LOW.
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "private"})
        fs = cache_audit.run(self._engine(t))
        assert not [f for f in fs if "Served Cacheable" in f.title]
        hit = [f for f in fs if "browser-cache weakness" in f.title]
        assert hit and hit[0].severity is Severity.LOW
        assert hit[0].raw["wstg"] == "WSTG-ATHN-06"

    def test_observed_cached_upgrades_finding_via_age(self):
        # A positive Age header proves the cacheable response was served from a shared cache.
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "public, max-age=600",
                             "age": "42"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Observed Served From Shared Cache" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].raw["observed_cached"].startswith("Age: 42")

    def test_observed_cached_upgrades_finding_via_cf_cache_status(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "public, max-age=600",
                             "cf-cache-status": "HIT"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Observed Served From Shared Cache" in f.title]
        assert hit and "cf-cache-status: HIT" in hit[0].raw["observed_cached"]

    def test_cacheable_without_cache_hit_headers_is_plain_medium(self):
        # Cacheable by policy but no Age/hit header → the non-upgraded wording, observed_cached None.
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "public, max-age=600",
                             "age": "0"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Served Cacheable" in f.title]
        assert hit and hit[0].raw["observed_cached"] is None
        assert not [f for f in fs if "Observed Served From Shared Cache" in f.title]

    def test_no_cache_session_cookie_is_shared_cache_medium(self):
        # `no-cache` permits shared-cache storage (revalidated) → existing MEDIUM still fires.
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "no-cache"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Served Cacheable" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM

    def test_browser_cache_low_not_fired_without_session_cookie(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"cache-control": "private"})  # no session cookie
        fs = cache_audit.run(self._engine(t))
        assert all(f.severity is Severity.INFO for f in fs)

    def test_cacheable_without_session_cookie_not_flagged(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"cache-control": "public, max-age=3600"})  # no cookie
        fs = cache_audit.run(self._engine(t))
        assert all(f.severity is Severity.INFO for f in fs)

    def test_cache_deception_indicator(self):
        from scanner.web import cache_audit

        body = "<html>account dashboard for alice with secrets</html>"
        t = _CacheTransport({"set-cookie": "sessionid=abc"}, root_body=body, css_body=body, css_ctype="text/html")
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Deception" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM

    def test_deception_not_flagged_when_css_is_real_stylesheet(self):
        from scanner.web import cache_audit

        t = _CacheTransport({"set-cookie": "sessionid=abc"}, css_body="body{color:red}", css_ctype="text/css")
        fs = cache_audit.run(self._engine(t))
        assert not [f for f in fs if "Deception" in f.title]

    def test_deception_not_flagged_on_soft_404(self):
        from scanner.web import cache_audit

        t = _CacheTransport(
            {"set-cookie": "sessionid=abc"},
            root_body="<html>account dashboard for alice</html>",
            css_body="<html>404 totally different error page here</html>",
        )
        fs = cache_audit.run(self._engine(t))
        assert not [f for f in fs if "Deception" in f.title]

    def test_deception_probe_skipped_in_passive(self):
        from scanner.web import cache_audit

        body = "<html>account dashboard for alice</html>"
        t = _CacheTransport({"set-cookie": "sessionid=abc"}, root_body=body, css_body=body)
        # passive profile → gated probe must not run
        fs = cache_audit.run(self._engine(t, profile="passive"))
        assert not [f for f in fs if "Deception" in f.title]

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.cache_audit" in config.PROFILE_MODULES["passive"]
        assert config.FINDING_TAXONOMY["cache_audit"]["cwe"] == "CWE-525"

    # --- Clear-Site-Data on logout -------------------------------------------------------------

    class _LogoutTransport(httpx.BaseTransport):
        """Serve a benign page for most paths; for a logout path, optionally set Clear-Site-Data,
        optionally behind a 302 → /login so the header lives on a redirect hop."""

        def __init__(self, csd=None, csd_on_redirect=False, status=200):
            self.csd = csd
            self.csd_on_redirect = csd_on_redirect
            self.status = status

        def handle_request(self, request):
            path = urlparse(str(request.url)).path
            if "logout" in path or "signout" in path or "sign_out" in path or "logoff" in path:
                if self.csd_on_redirect:
                    return httpx.Response(302, headers={"location": "http://cache.test/login",
                                                        "clear-site-data": self.csd or '"cookies"'})
                headers = {"clear-site-data": self.csd} if self.csd else {}
                return httpx.Response(self.status, headers=headers, text="bye")
            return httpx.Response(200, text="<html>page</html>")

    def _logout_engine(self, transport, logout_link="http://cache.test/logout"):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://cache.test", profile="full", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(internal_links={logout_link}))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        eng._anon_client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_logout_without_clear_site_data_is_info(self):
        from scanner.web import cache_audit

        eng = self._logout_engine(self._LogoutTransport(csd=None))
        fs = cache_audit.run(eng)
        hit = [f for f in fs if f.title == "Logout Does Not Emit Clear-Site-Data"]
        assert hit and hit[0].severity is Severity.INFO
        assert hit[0].cwe == "CWE-613"
        assert hit[0].raw["issue"] == "logout_no_clear_site_data"

    def test_logout_with_clear_site_data_is_clean(self):
        from scanner.web import cache_audit

        eng = self._logout_engine(self._LogoutTransport(csd='"cookies", "storage"'))
        fs = cache_audit.run(eng)
        assert not [f for f in fs if "Clear-Site-Data" in f.title]

    def test_logout_clear_site_data_on_redirect_hop_is_clean(self):
        # A 302 logout that sets Clear-Site-Data and redirects to /login must NOT be flagged.
        from scanner.web import cache_audit

        eng = self._logout_engine(self._LogoutTransport(csd='"cookies"', csd_on_redirect=True))
        fs = cache_audit.run(eng)
        assert not [f for f in fs if "Clear-Site-Data" in f.title]

    def test_no_logout_endpoint_no_finding(self):
        from scanner.web import cache_audit

        eng = self._logout_engine(self._LogoutTransport(csd=None),
                                   logout_link="http://cache.test/blog/output")  # decoy, not a logout
        fs = cache_audit.run(eng)
        assert not [f for f in fs if "Clear-Site-Data" in f.title]

    def test_logout_5xx_is_not_flagged(self):
        from scanner.web import cache_audit

        eng = self._logout_engine(self._LogoutTransport(csd=None, status=503))
        fs = cache_audit.run(eng)
        assert not [f for f in fs if "Clear-Site-Data" in f.title]

    def test_is_logout_url_low_fp(self):
        from scanner.web.cache_audit import _is_logout_url

        assert _is_logout_url("http://x/logout")
        assert _is_logout_url("http://x/auth/sign-out")
        assert _is_logout_url("http://x/users/sign_out")
        assert _is_logout_url("http://x/account/logoff.php")
        assert _is_logout_url("http://x/index?action=logout")
        # decoys that must not match
        assert not _is_logout_url("http://x/blog/output")
        assert not _is_logout_url("http://x/logical")
        assert not _is_logout_url("http://x/catalogue")


class TestCrossdomainPolicy:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def _serve(self, crossdomain=None, clientaccess=None):
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/crossdomain.xml" and crossdomain is not None:
                    return httpx.Response(200, text=crossdomain, headers={"content-type": "text/xml"})
                if p == "/clientaccesspolicy.xml" and clientaccess is not None:
                    return httpx.Response(200, text=clientaccess, headers={"content-type": "text/xml"})
                return httpx.Response(404, text="not found")

        return _T()

    def test_absent_returns_nothing(self, base_url):
        from scanner.web.crossdomain_policy import run

        assert run(self._eng(base_url, self._serve())) == []

    def test_html_error_page_is_not_a_policy(self, base_url):
        from scanner.web.crossdomain_policy import run

        # A 200 that returns an HTML landing page (no policy root element) must not be parsed.
        xml = "<!doctype html><html><body>Page not found</body></html>"
        assert run(self._eng(base_url, self._serve(crossdomain=xml))) == []

    def test_wildcard_flash_policy_is_medium_verified(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = '<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        hit = [f for f in findings if f.severity == Severity.MEDIUM]
        assert hit, "wildcard allow-access-from must be flagged"
        assert hit[0].raw["verified"] is True
        assert hit[0].cwe == "CWE-942"
        assert hit[0].raw["wildcard_domains"] == ["*"]
        assert hit[0].raw["proof_url"].endswith("/crossdomain.xml")

    def test_scoped_flash_policy_is_info_only(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<cross-domain-policy>'
            '<allow-access-from domain="assets.example.com"/>'
            '<allow-access-from domain="*.trusted.com"/></cross-domain-policy>'
        )
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "assets.example.com" in findings[0].raw["scoped_domains"]
        # "*.trusted.com" is a scoped wildcard subdomain, NOT the dangerous bare "*".
        assert "*" not in findings[0].raw["scoped_domains"]

    def test_site_control_all_is_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<cross-domain-policy>'
            '<site-control permitted-cross-domain-policies="all"/>'
            '<allow-access-from domain="only.example.com"/></cross-domain-policy>'
        )
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert any(f.raw.get("site_control") == "all" and f.severity == Severity.MEDIUM for f in findings)

    def test_master_only_site_control_not_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<cross-domain-policy>'
            '<site-control permitted-cross-domain-policies="master-only"/>'
            '<allow-access-from domain="only.example.com"/></cross-domain-policy>'
        )
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert all(f.raw.get("site_control") != "all" for f in findings)
        assert findings and findings[0].severity == Severity.INFO

    def test_wildcard_request_headers_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<cross-domain-policy>'
            '<allow-access-from domain="only.example.com"/>'
            '<allow-http-request-headers-from domain="*" headers="*"/>'
            '</cross-domain-policy>'
        )
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert any(f.raw.get("wildcard_headers") and f.severity == Severity.MEDIUM for f in findings)

    def test_wildcard_silverlight_policy_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<?xml version="1.0"?><access-policy><cross-domain-access><policy>'
            '<allow-from><domain uri="*"/></allow-from>'
            '<grant-to><resource path="/" include-subpaths="true"/></grant-to>'
            '</policy></cross-domain-access></access-policy>'
        )
        findings = run(self._eng(base_url, self._serve(clientaccess=xml)))
        hit = [f for f in findings if f.severity == Severity.MEDIUM]
        assert hit and hit[0].raw["policy"] == "clientaccesspolicy.xml"
        assert hit[0].raw["verified"] is True and hit[0].cwe == "CWE-942"

    def test_scoped_silverlight_policy_is_info(self, base_url):
        from scanner.web.crossdomain_policy import run

        xml = (
            '<access-policy><cross-domain-access><policy><allow-from>'
            '<domain uri="https://trusted.example.com"/></allow-from>'
            '<grant-to><resource path="/"/></grant-to></policy>'
            '</cross-domain-access></access-policy>'
        )
        findings = run(self._eng(base_url, self._serve(clientaccess=xml)))
        assert findings and all(f.severity == Severity.INFO for f in findings)

    def test_both_files_wildcard_yields_two_findings(self, base_url):
        from scanner.web.crossdomain_policy import run

        cd = '<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
        ca = (
            '<access-policy><cross-domain-access><policy><allow-from>'
            '<domain uri="*"/></allow-from></policy></cross-domain-access></access-policy>'
        )
        findings = run(self._eng(base_url, self._serve(crossdomain=cd, clientaccess=ca)))
        policies = {f.raw.get("policy") for f in findings if f.severity == Severity.MEDIUM}
        assert policies == {"crossdomain.xml", "clientaccesspolicy.xml"}

    def test_network_error_is_swallowed(self, base_url):
        from scanner.web.crossdomain_policy import run

        class _Boom(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        assert run(self._eng(base_url, _Boom())) == []


class _SeqCookieTransport(httpx.BaseTransport):
    """Issues a Set-Cookie from a fixed list of values, one per request (cycling if exhausted).

    Ignores any cookie the client sends, so session_analysis's jar-clearing + re-sampling sees a
    fresh server-issued identifier each time.
    """

    def __init__(self, name: str, values: list[str], *, set_cookie: bool = True) -> None:
        self.name = name
        self.values = values
        self.set_cookie = set_cookie
        self.calls = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        headers = []
        if self.set_cookie and self.values:
            v = self.values[self.calls % len(self.values)]
            headers.append(("set-cookie", f"{self.name}={v}; Path=/"))
        self.calls += 1
        return httpx.Response(200, headers=headers, text="ok")


def _session_engine(engine_factory, base_url, transport):
    eng = engine_factory({})
    eng._anon_client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
    return eng


class TestSessionAnalysis:
    def test_sequential_identifier_flagged_predictable(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("sessionid", [f"SESS{1000 + i}" for i in range(6)])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert len(findings) == 1
        f = findings[0]
        assert "Predictable Session Identifier" in f.title
        assert f.severity == Severity.MEDIUM
        assert f.raw["issue"] == "sequential"

    def test_timestamp_identifier_flagged_predictable(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("SESSION", [str(1700000000000 + i * 40) for i in range(6)])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert findings[0].raw["issue"] == "sequential"

    def test_low_entropy_identifier_flagged(self, engine_factory, base_url):
        from scanner.web import session_analysis

        # Four fixed, non-monotonic digit tokens -> tiny alphabet, low effective bits.
        t = _SeqCookieTransport("sid", ["3391", "1072", "8450", "2208", "9913", "0641"])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert len(findings) == 1
        f = findings[0]
        assert "Low-Entropy Session Identifier" in f.title
        assert f.severity == Severity.MEDIUM
        assert f.raw["bits"] < 64

    def test_strong_identifier_is_info_ok(self, engine_factory, base_url):
        import secrets

        from scanner.web import session_analysis

        t = _SeqCookieTransport("sessionid", [secrets.token_hex(16) for _ in range(6)])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.INFO
        assert "Entropy: OK" in f.title
        assert f.raw["bits"] >= 128

    def test_non_rotating_identifier_flagged_fixation(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("JSESSIONID", ["ABCDEF0123456789ABCDEF0123456789"])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert len(findings) == 1
        f = findings[0]
        assert "Does Not Rotate" in f.title
        assert f.severity == Severity.LOW
        assert f.cwe == "CWE-384"

    def test_no_session_cookie_is_info(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("sessionid", [], set_cookie=False)
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        assert len(findings) == 1
        assert findings[0].raw["issue"] == "no_session_cookie"
        assert findings[0].severity == Severity.INFO

    def test_non_session_named_cookie_ignored(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("theme", ["dark", "light", "dark", "blue", "red", "green"])
        findings = session_analysis.run(_session_engine(engine_factory, base_url, t))
        # 'theme' does not match the session-name heuristic -> treated as no session cookie.
        assert findings[0].raw["issue"] == "no_session_cookie"

    def test_safe_mode_skips_module(self, engine_factory, base_url, monkeypatch):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("sessionid", [f"SESS{i}" for i in range(6)])
        eng = _session_engine(engine_factory, base_url, t)
        monkeypatch.setattr(eng, "is_safe_mode", lambda: True)
        assert session_analysis.run(eng) == []
        assert t.calls == 0  # no requests issued in safe mode

    def test_taxonomy_defaults_applied(self, engine_factory, base_url):
        from scanner.web import session_analysis

        t = _SeqCookieTransport("sid", ["1234", "5678", "9012", "3456", "7890", "2468"])
        f = session_analysis.run(_session_engine(engine_factory, base_url, t))[0]
        assert f.cwe == "CWE-330"
        assert f.owasp.startswith("A07:2021")
        assert "T1539" in f.mitre

    def test_pure_helpers(self):
        from scanner.web import session_analysis as sa

        assert sa._is_session_name("PHPSESSID")
        assert not sa._is_session_name("theme")
        assert sa._decode_int("1024") == 1024
        assert sa._decode_int("ff") == 255
        assert sa._varying_portions(["pre_1_x", "pre_2_x", "pre_3_x"]) == ["1", "2", "3"]
        ok, _ = sa._looks_sequential(["id-10", "id-11", "id-12", "id-13"])
        assert ok


class TestSessionAnalysisEdgeCases:
    def test_multiple_session_cookies_each_assessed(self, engine_factory, base_url):
        import httpx as _httpx

        from scanner.web import session_analysis

        class _MultiCookie(_httpx.BaseTransport):
            def __init__(self) -> None:
                self.n = 0

            def handle_request(self, request: _httpx.Request) -> _httpx.Response:
                headers = [
                    ("set-cookie", f"sessionid={1000 + self.n}; Path=/"),
                    ("set-cookie", f"csrftoken=tok{self.n}; Path=/"),
                ]
                self.n += 1
                return _httpx.Response(200, headers=headers, text="ok")

        eng = _session_engine(engine_factory, base_url, _MultiCookie())
        findings = session_analysis.run(eng)
        names = {f.raw["cookie"] for f in findings}
        assert names == {"sessionid", "csrftoken"}
        assert all(f.raw["issue"] == "sequential" for f in findings)

    def test_single_varying_char_token_is_low_entropy(self, engine_factory, base_url):
        from scanner.web import session_analysis

        # Only the final character changes across samples -> tiny varying keyspace. Use non-hex,
        # non-monotonic letters so it is caught as low entropy rather than as a sequence.
        t = _SeqCookieTransport("sessionid", [f"CONSTANTPART_{c}" for c in "GQKZMT"])
        f = session_analysis.run(_session_engine(engine_factory, base_url, t))[0]
        assert f.raw["issue"] == "low_entropy"
        assert f.raw["varying_len"] == 1


class TestWebSocketDetect:
    """websocket_detect — WebSocket discovery + cross-site WebSocket hijacking (CSWSH) indicator."""

    def _eng(self, base_url, pages, transport=None, rate_delay=0):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages))
        if transport is not None:
            eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    # ── Stage 1: discovery (passive) ──────────────────────────────────────────
    def test_no_endpoints_info(self, base_url):
        from scanner.web import websocket_detect

        eng = self._eng(base_url, {"https://example.com/": "<html>no sockets here</html>"},
                        rate_delay=5)  # safe mode: no active stage regardless
        findings = websocket_detect.run(eng)
        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "No Endpoints" in findings[0].title

    def test_discovers_bare_ws_url(self, base_url):
        from scanner.web import websocket_detect

        html = '<script>var s = "wss://example.com/live";</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, rate_delay=5)
        findings = websocket_detect.run(eng)
        disc = next(f for f in findings if "Discovered" in f.title)
        assert "wss://example.com/live" in disc.raw["examples"]

    def test_discovers_constructor_relative_path(self, base_url):
        """new WebSocket('/socket') on an https page resolves to wss://host/socket."""
        from scanner.web import websocket_detect

        html = '<script>const c = new WebSocket("/socket");</script>'
        eng = self._eng(base_url, {"https://example.com/app": html}, rate_delay=5)
        findings = websocket_detect.run(eng)
        disc = next(f for f in findings if "Discovered" in f.title)
        assert "wss://example.com/socket" in disc.raw["examples"]

    def test_constructor_non_ws_absolute_ignored(self, base_url):
        from scanner.web import websocket_detect

        html = '<script>new WebSocket("https://cdn.example.com/x.js")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, rate_delay=5)
        findings = websocket_detect.run(eng)
        assert findings[0].title.startswith("WebSocket: No Endpoints")

    def test_endpoints_deduped(self, base_url):
        from scanner.web import websocket_detect

        pages = {
            "https://example.com/a": '<a>wss://example.com/live</a>',
            "https://example.com/b": '<a>wss://example.com/live</a>',
        }
        eng = self._eng(base_url, pages, rate_delay=5)
        disc = next(f for f in websocket_detect.run(eng) if "Discovered" in f.title)
        assert disc.raw["endpoints"] == 1

    # ── Stage 2: CSWSH indicator (active) ─────────────────────────────────────
    def test_cswsh_accepted_handshake_medium(self, base_url):
        """Server completes the upgrade for a foreign Origin → MEDIUM CSWSH indicator, verified."""
        from scanner.web import websocket_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                assert req.headers.get("origin", "").endswith(".invalid")  # foreign origin sent
                return httpx.Response(101, headers={"upgrade": "websocket",
                                                    "connection": "Upgrade"}, text="")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)
        findings = websocket_detect.run(eng)
        cswsh = [f for f in findings if "CSWSH" in f.title]
        assert cswsh and cswsh[0].severity == Severity.MEDIUM
        assert cswsh[0].verified is True
        assert cswsh[0].cwe == "CWE-346"

    def test_origin_validated_info(self, base_url):
        """Foreign Origin refused, own Origin accepted → INFO 'origin validated'."""
        from scanner.web import websocket_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.headers["origin"] == "https://example.com":
                    return httpx.Response(101, headers={"upgrade": "websocket"})
                return httpx.Response(403, text="forbidden origin")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)
        findings = websocket_detect.run(eng)
        assert not any("CSWSH" in f.title for f in findings)
        assert any("Origin Validated" in f.title for f in findings)

    @pytest.mark.parametrize("status", [400, 401, 403])
    def test_refusal_whatever_the_origin_proves_nothing(self, base_url, status):
        from scanner.web import websocket_detect

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html},
                        transport=httpx.MockTransport(lambda _: httpx.Response(status)))
        assert [f.title for f in websocket_detect.run(eng)] == ["WebSocket Endpoint(s) Discovered (1)"]

    def test_wrong_accept_not_flagged(self, base_url):
        """A 101 with a present-but-wrong Sec-WebSocket-Accept is not our handshake → no CSWSH."""
        from scanner.web import websocket_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(101, headers={"upgrade": "websocket",
                                                    "sec-websocket-accept": "not-the-right-value"},
                                      text="")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)
        findings = websocket_detect.run(eng)
        assert not any("CSWSH" in f.title for f in findings)

    def test_safe_mode_skips_active_probe(self, base_url):
        """In safe mode the handshake probe never runs — only the discovery INFO is returned."""
        from scanner.web import websocket_detect

        hit = {"called": False}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                hit["called"] = True
                return httpx.Response(101, headers={"upgrade": "websocket"}, text="")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=5)
        findings = websocket_detect.run(eng)
        assert hit["called"] is False
        assert not any("CSWSH" in f.title for f in findings)

    def test_handshake_error_no_signal(self, base_url):
        """A transport error during the handshake yields no finding (detection-first, no FP)."""
        from scanner.web import websocket_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("refused")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)
        findings = websocket_detect.run(eng)
        assert not any("CSWSH" in f.title for f in findings)
        assert any("Discovered" in f.title for f in findings)

    def test_ws_scheme_maps_to_http(self, base_url):
        """ws:// (not wss://) handshakes must be issued over http://, not https://."""
        from scanner.web import websocket_detect

        seen = {}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                seen["scheme"] = req.url.scheme
                return httpx.Response(101, headers={"upgrade": "websocket"}, text="")

        html = '<script>new WebSocket("ws://example.com/live")</script>'
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)
        websocket_detect.run(eng)
        assert seen["scheme"] == "http"

    # ── Frame helpers (pure) ──────────────────────────────────────────────────
    def test_build_ping_frame_is_masked_ping(self):
        from scanner.web import websocket_detect as w

        frame = w._build_ping_frame(b"abc")
        assert frame[0] == 0x80 | w._WS_PING_OPCODE          # FIN + ping opcode (0x89)
        assert frame[1] == 0x80 | 3                          # MASK bit + 7-bit length
        assert len(frame) == 2 + 4 + 3                       # header + mask key + payload
        mask = frame[2:6]
        unmasked = bytes(b ^ mask[i % 4] for i, b in enumerate(frame[6:]))
        assert unmasked == b"abc"                            # payload really was masked with the key

    def test_build_ping_frame_rejects_oversized_payload(self):
        from scanner.web import websocket_detect as w

        with pytest.raises(ValueError):
            w._build_ping_frame(b"x" * 126)                  # control frames cap at 125 bytes

    def test_third_party_socket_is_listed_but_never_probed(self, base_url, monkeypatch):
        """A chat widget's WebSocket belongs to its vendor — out of the authorisation."""
        from scanner.web import websocket_detect as w

        eng = ScanEngine(base_url, rate_delay=0)
        eng._crawl_result = _NS(
            pages={base_url: '<script>new WebSocket("wss://ws.vendor.net/chat")</script>'}
        )
        monkeypatch.setattr(w, "_handshake", lambda *a: pytest.fail("probed a third party"))
        findings = w.run(eng)
        assert len(findings) == 1
        assert findings[0].raw["examples"] == ["wss://ws.vendor.net/chat"]

    def test_ws_target_resolves_scheme_port_path_query(self):
        from scanner.web import websocket_detect as w

        t = w._ws_target("wss://host.example:9443/live?room=1")
        assert (t.host, t.port, t.tls, t.path) == ("host.example", 9443, True, "/live?room=1")
        plain = w._ws_target("ws://host.example/sock")
        assert (plain.port, plain.tls) == (80, False)
        assert w._ws_target("https://host.example/not-a-ws") is None

    # ── Stage 3: gated active CSWSH confirmation (--exploit) ───────────────────
    def _accepting_engine(self, base_url):
        """An engine whose crawl yields one ws endpoint and whose handshake transport accepts it."""
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(101, headers={"upgrade": "websocket",
                                                    "connection": "Upgrade"}, text="")

        html = '<script>new WebSocket("wss://example.com/live")</script>'
        return self._eng(base_url, {"https://example.com/": html}, transport=_T(), rate_delay=0)

    def test_active_confirm_upgrades_to_high(self, base_url, monkeypatch):
        """--exploit + a confirmed ping/pong → HIGH, active_confirmed, 'Confirmed' title."""
        from scanner.web import websocket_detect

        monkeypatch.setattr(websocket_detect, "_active_cswsh_confirm", lambda target, origin: True)
        eng = self._accepting_engine(base_url)
        eng.exploit = True
        cswsh = next(f for f in websocket_detect.run(eng) if "CSWSH" in f.title)
        assert cswsh.severity == Severity.HIGH
        assert cswsh.raw["active_confirmed"] is True
        assert cswsh.raw["confirmed"] == ["wss://example.com/live"]
        assert "Confirmed" in cswsh.title
        assert cswsh.verified is True

    def test_active_confirm_not_run_without_exploit(self, base_url, monkeypatch):
        """Default run (no --exploit) stays handshake-only: MEDIUM, confirm never called."""
        from scanner.web import websocket_detect

        called = {"n": 0}

        def _spy(target, origin):
            called["n"] += 1
            return True

        monkeypatch.setattr(websocket_detect, "_active_cswsh_confirm", _spy)
        eng = self._accepting_engine(base_url)   # exploit defaults to False
        cswsh = next(f for f in websocket_detect.run(eng) if "CSWSH" in f.title)
        assert cswsh.severity == Severity.MEDIUM
        assert cswsh.raw["active_confirmed"] is False
        assert called["n"] == 0

    def test_active_confirm_skipped_with_proxy(self, base_url, monkeypatch):
        """A configured proxy skips the raw-socket confirm (it would bypass the proxy)."""
        from scanner.web import websocket_detect

        called = {"n": 0}
        monkeypatch.setattr(websocket_detect, "_active_cswsh_confirm",
                            lambda target, origin: called.__setitem__("n", called["n"] + 1) or True)
        eng = self._accepting_engine(base_url)
        eng.exploit = True
        eng.proxy = "http://127.0.0.1:8080"
        cswsh = next(f for f in websocket_detect.run(eng) if "CSWSH" in f.title)
        assert cswsh.severity == Severity.MEDIUM
        assert cswsh.raw["active_confirmed"] is False
        assert called["n"] == 0

    def test_active_confirm_pong_fails_stays_medium(self, base_url, monkeypatch):
        """--exploit but the ping/pong does not confirm → remains a MEDIUM indicator."""
        from scanner.web import websocket_detect

        monkeypatch.setattr(websocket_detect, "_active_cswsh_confirm", lambda target, origin: False)
        eng = self._accepting_engine(base_url)
        eng.exploit = True
        cswsh = next(f for f in websocket_detect.run(eng) if "CSWSH" in f.title)
        assert cswsh.severity == Severity.MEDIUM
        assert cswsh.raw["active_confirmed"] is False
        assert cswsh.raw["confirmed"] == []


_WP_XMLRPC_BANNER = "XML-RPC server accepts POST requests only."
_LIST_METHODS_XML = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
    "<value><string>system.listMethods</string></value>"
    "<value><string>pingback.ping</string></value>"
    "<value><string>system.multicall</string></value>"
    "<value><string>demo.sayHello</string></value>"
    "</data></array></value></param></params></methodResponse>"
)
_LIST_METHODS_BENIGN = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
    "<value><string>system.listMethods</string></value>"
    "<value><string>demo.sayHello</string></value>"
    "</data></array></value></param></params></methodResponse>"
)
# A list including credential-accepting methods (auth surface) — with and without multicall.
_LIST_METHODS_AUTH_XML = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
    "<value><string>system.listMethods</string></value>"
    "<value><string>system.multicall</string></value>"
    "<value><string>wp.getUsersBlogs</string></value>"
    "<value><string>metaWeblog.newPost</string></value>"
    "<value><string>metaWeblog.getRecentPosts</string></value>"
    "</data></array></value></param></params></methodResponse>"
)
_LIST_METHODS_AUTH_NO_MULTICALL_XML = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
    "<value><string>system.listMethods</string></value>"
    "<value><string>wp.getUsersBlogs</string></value>"
    "</data></array></value></param></params></methodResponse>"
)
# A WordPress-style pingback validation fault (source URL does not exist) — proves the handler ran.
_PINGBACK_FAULT_XML = (
    '<?xml version="1.0"?><methodResponse><fault><value><struct>'
    "<member><name>faultCode</name><value><int>16</int></value></member>"
    "<member><name>faultString</name><value><string>The source URL does not exist.</string>"
    "</value></member></struct></value></fault></methodResponse>"
)
# A "method not implemented" fault — the method is listed but not actually wired to a handler.
_METHOD_MISSING_FAULT_XML = (
    '<?xml version="1.0"?><methodResponse><fault><value><struct>'
    "<member><name>faultCode</name><value><int>-32601</int></value></member>"
    "<member><name>faultString</name><value><string>requested method pingback.ping does not exist"
    "</string></value></member></struct></value></fault></methodResponse>"
)
# A genuine system.multicall batched array: two results, each a [[method list]] per the multicall spec.
_MULTICALL_OK_XML = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array><data>'
    + 2 * (
        "<value><array><data><value><array><data>"
        "<value><string>system.listMethods</string></value>"
        "<value><string>system.multicall</string></value>"
        "</data></array></value></data></array></value>"
    )
    + "</data></array></value></param></params></methodResponse>"
)
# A top-level fault: system.multicall is advertised but not actually implemented (no batched array).
_MULTICALL_MISSING_XML = (
    '<?xml version="1.0"?><methodResponse><fault><value><struct>'
    "<member><name>faultCode</name><value><int>-32601</int></value></member>"
    "<member><name>faultString</name><value><string>requested method system.multicall does not exist"
    "</string></value></member></struct></value></fault></methodResponse>"
)


class TestXmlRpcDetect:
    """xmlrpc_detect — exposed XML-RPC endpoint + high-risk pingback/multicall method enumeration."""

    def _eng(self, base_url, transport, pages=None, rate_delay=0):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages or {}))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def _transport(self, *, methods_xml=_LIST_METHODS_XML, banner=_WP_XMLRPC_BANNER, post_spy=None):
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "POST":
                    if post_spy is not None:
                        post_spy["called"] = True
                    return httpx.Response(200, headers={"content-type": "text/xml"}, text=methods_xml)
                # GET — only /xmlrpc.php carries the banner; every other path is plain 404.
                if req.url.path == "/xmlrpc.php":
                    return httpx.Response(405, text=banner)
                return httpx.Response(404, text="not found")
        return _T()

    def test_no_endpoint_info(self, base_url):
        from scanner.web import xmlrpc_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="not found")

        eng = self._eng(base_url, _T())
        findings = xmlrpc_detect.run(eng)
        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "No Endpoint" in findings[0].title

    def test_endpoint_discovered_info(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport())
        exposed = next(f for f in xmlrpc_detect.run(eng) if "Endpoint Exposed" in f.title)
        assert exposed.severity == Severity.INFO
        assert exposed.raw["endpoint"].endswith("/xmlrpc.php")

    def test_flags_pingback_and_multicall(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport())
        findings = xmlrpc_detect.run(eng)
        by_method = {f.raw.get("method"): f for f in findings if f.raw.get("method")}
        assert by_method["pingback.ping"].severity == Severity.MEDIUM
        assert by_method["pingback.ping"].cwe == "CWE-918"
        assert by_method["pingback.ping"].verified is True
        assert by_method["system.multicall"].cwe == "CWE-307"

    def test_benign_methods_only_no_risk(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport(methods_xml=_LIST_METHODS_BENIGN))
        findings = xmlrpc_detect.run(eng)
        assert any("Endpoint Exposed" in f.title for f in findings)
        assert not any(f.raw.get("method") for f in findings)   # no high-risk method flagged

    def test_safe_mode_skips_enumeration(self, base_url):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.web import xmlrpc_detect

        spy = {"called": False}
        eng = self._eng(base_url, self._transport(post_spy=spy), rate_delay=SAFE_MODE_RATE_DELAY)
        findings = xmlrpc_detect.run(eng)
        assert spy["called"] is False                           # no POST enumeration in safe mode
        assert any("Endpoint Exposed" in f.title for f in findings)
        assert not any(f.raw.get("method") for f in findings)

    def test_parse_methods_is_regex_not_xml(self, base_url):
        """Methods are parsed with a regex (no XML entity resolution → the scanner can't be XXE'd)."""
        from scanner.web import xmlrpc_detect

        resp = httpx.Response(200, text=_LIST_METHODS_XML)
        methods = xmlrpc_detect._parse_methods(resp)
        assert "pingback.ping" in methods and "system.multicall" in methods
        assert xmlrpc_detect._parse_methods(None) == []

    def test_catch_all_suppressed(self, base_url):
        """A server that returns the XML-RPC banner on EVERY path (catch-all) is not flagged."""
        from scanner.web import xmlrpc_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(405, text=_WP_XMLRPC_BANNER)   # every path looks like XML-RPC

        eng = self._eng(base_url, _T())
        findings = xmlrpc_detect.run(eng)
        assert len(findings) == 1
        assert findings[0].raw.get("suppressed") == "catch_all"
        assert not any("Endpoint Exposed" in f.title for f in findings)

    def test_wired_into_active_profile_and_taxonomy(self):
        import config

        assert "scanner.web.xmlrpc_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["xmlrpc_detect"]["cwe"] == "CWE-749"
        assert config.FINDING_TAXONOMY["xmlrpc_detect"]["owasp"].startswith("A05")

    def test_wordpress_engine_labelled(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport())
        exposed = next(f for f in xmlrpc_detect.run(eng) if "Endpoint Exposed" in f.title)
        assert exposed.raw["engine"] == "wordpress"

    def test_non_wordpress_drupal_endpoint_discovered(self, base_url):
        """A Drupal-style methodResponse (no WordPress banner) is still discovered and labelled."""
        from scanner.web import xmlrpc_detect

        drupal_body = "<methodResponse><params/></methodResponse>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "POST":
                    return httpx.Response(200, headers={"content-type": "text/xml"},
                                         text=_LIST_METHODS_BENIGN)
                if req.url.path == "/services/xmlrpc":
                    return httpx.Response(200, headers={"x-generator": "Drupal 10 (https://drupal.org)"},
                                         text=drupal_body)
                return httpx.Response(404, text="not found")

        eng = self._eng(base_url, _T())
        exposed = next(f for f in xmlrpc_detect.run(eng) if "Endpoint Exposed" in f.title)
        assert exposed.raw["endpoint"].endswith("/services/xmlrpc")
        assert exposed.raw["engine"] == "drupal"

    def test_guess_engine_generic_when_unknown(self):
        from scanner.web import xmlrpc_detect

        resp = httpx.Response(200, text="<methodResponse><params/></methodResponse>")
        assert xmlrpc_detect._guess_engine(resp) == "generic"
        assert xmlrpc_detect._guess_engine(None) == "generic"

    def _pingback_transport(self, *, pingback_xml, spy=None):
        """GET banner on /xmlrpc.php; listMethods POST → full list; pingback POST → pingback_xml."""
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "POST":
                    body = req.content.decode("utf-8", "replace")
                    if "pingback.ping" in body:
                        if spy is not None:
                            spy["pingback"] = body
                        return httpx.Response(200, headers={"content-type": "text/xml"},
                                             text=pingback_xml)
                    return httpx.Response(200, headers={"content-type": "text/xml"}, text=_LIST_METHODS_XML)
                if req.url.path == "/xmlrpc.php":
                    return httpx.Response(405, text=_WP_XMLRPC_BANNER)
                return httpx.Response(404, text="not found")
        return _T()

    def test_pingback_confirmed_under_exploit(self, base_url):
        """--exploit sends one benign pingback; a validation fault confirms the SSRF handler is live."""
        from scanner.web import xmlrpc_detect

        spy = {}
        eng = self._eng(base_url, self._pingback_transport(pingback_xml=_PINGBACK_FAULT_XML, spy=spy))
        eng.exploit = True
        findings = xmlrpc_detect.run(eng)
        pb = next(f for f in findings if f.raw.get("method") == "pingback.ping")
        assert pb.raw["pingback_live"] is True
        assert pb.raw["pingback_fault_code"] == 16
        assert "live" in pb.raw["verification"].lower()
        # The probe used an unroutable .invalid source and never an attacker host.
        assert ".invalid" in spy["pingback"]

    def test_pingback_not_live_when_method_unimplemented(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._pingback_transport(pingback_xml=_METHOD_MISSING_FAULT_XML))
        eng.exploit = True
        findings = xmlrpc_detect.run(eng)
        pb = next(f for f in findings if f.raw.get("method") == "pingback.ping")
        assert pb.raw["pingback_live"] is False
        assert "pingback_fault_code" not in pb.raw

    def test_pingback_not_probed_without_exploit(self, base_url):
        """Default (no --exploit): method is flagged from the list only, no pingback POST is sent."""
        from scanner.web import xmlrpc_detect

        spy = {}
        eng = self._eng(base_url, self._pingback_transport(pingback_xml=_PINGBACK_FAULT_XML, spy=spy))
        findings = xmlrpc_detect.run(eng)
        pb = next(f for f in findings if f.raw.get("method") == "pingback.ping")
        assert "pingback_live" not in pb.raw
        assert "pingback" not in spy                             # no pingback.ping was ever sent

    def _multicall_transport(self, *, multicall_xml, spy=None):
        """GET banner on /xmlrpc.php; a system.multicall POST → multicall_xml; else → full list."""
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "POST":
                    body = req.content.decode("utf-8", "replace")
                    if "system.multicall" in body:            # the confirmation batch
                        if spy is not None:
                            spy["multicall"] = body
                        return httpx.Response(200, headers={"content-type": "text/xml"},
                                             text=multicall_xml)
                    return httpx.Response(200, headers={"content-type": "text/xml"}, text=_LIST_METHODS_XML)
                if req.url.path == "/xmlrpc.php":
                    return httpx.Response(405, text=_WP_XMLRPC_BANNER)
                return httpx.Response(404, text="not found")
        return _T()

    def test_multicall_confirmed_under_exploit(self, base_url):
        """--exploit batches two read-only listMethods calls; a batched array proves multicall is live."""
        from scanner.web import xmlrpc_detect

        spy = {}
        eng = self._eng(base_url, self._multicall_transport(multicall_xml=_MULTICALL_OK_XML, spy=spy))
        eng.exploit = True
        findings = xmlrpc_detect.run(eng)
        mc = next(f for f in findings if f.raw.get("method") == "system.multicall")
        assert mc.raw["multicall_live"] is True
        assert "live" in mc.raw["verification"].lower()
        # The confirmation batched only the benign discovery call — never a credential or a pingback.
        assert "system.listMethods" in spy["multicall"]
        assert "pingback" not in spy["multicall"] and "password" not in spy["multicall"].lower()

    def test_multicall_not_live_when_unimplemented(self, base_url):
        """A top-level fault (multicall advertised but not wired) → not confirmed live."""
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._multicall_transport(multicall_xml=_MULTICALL_MISSING_XML))
        eng.exploit = True
        findings = xmlrpc_detect.run(eng)
        mc = next(f for f in findings if f.raw.get("method") == "system.multicall")
        assert mc.raw["multicall_live"] is False

    def test_multicall_not_probed_without_exploit(self, base_url):
        """Default (no --exploit): multicall is flagged from the list only; no batch POST is sent."""
        from scanner.web import xmlrpc_detect

        spy = {}
        eng = self._eng(base_url, self._multicall_transport(multicall_xml=_MULTICALL_OK_XML, spy=spy))
        findings = xmlrpc_detect.run(eng)
        mc = next(f for f in findings if f.raw.get("method") == "system.multicall")
        assert "multicall_live" not in mc.raw
        assert "multicall" not in spy                           # no system.multicall batch was sent

    def test_fault_parser(self):
        from scanner.web import xmlrpc_detect

        assert xmlrpc_detect._fault(httpx.Response(200, text=_PINGBACK_FAULT_XML)) == (
            16, "The source URL does not exist.")
        assert xmlrpc_detect._fault(None) == (None, "")
        assert xmlrpc_detect._fault(httpx.Response(200, text="no fault here")) == (None, "")

    def test_pingback_proven_out_of_band(self, base_url):
        """--exploit + --oob-host: the server really fetches the callback source → SSRF proven HIGH."""
        import re as _re

        from scanner.web import xmlrpc_detect

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "POST":
                    body = req.content.decode("utf-8", "replace")
                    if "pingback.ping" in body:
                        # Mimic a WordPress server fetching the pingback *source* URL (blind SSRF).
                        src = _re.search(r"<string>(http[^<]+)</string>", body)
                        if src:
                            try:
                                httpx.get(src.group(1), timeout=2)
                            except Exception:
                                pass
                        return httpx.Response(200, headers={"content-type": "text/xml"},
                                             text=_PINGBACK_FAULT_XML)
                    return httpx.Response(200, headers={"content-type": "text/xml"}, text=_LIST_METHODS_XML)
                if req.url.path == "/xmlrpc.php":
                    return httpx.Response(405, text=_WP_XMLRPC_BANNER)
                return httpx.Response(404, text="not found")

        eng = self._eng(base_url, _T())
        eng.exploit = True
        eng.oob_host = "127.0.0.1"
        eng.oob_port = 0
        eng.oob_wait = 0.5
        pb = next(f for f in xmlrpc_detect.run(eng) if f.raw.get("method") == "pingback.ping")
        assert pb.severity == Severity.HIGH
        assert pb.raw["oob_confirmed"] is True
        assert pb.raw["source_ip"] == "127.0.0.1"
        assert pb.verified is True

    def test_pingback_oob_no_callback_stays_medium(self, base_url):
        """OOB gate met but the server never calls back → stays MEDIUM, not oob_confirmed."""
        from scanner.web import xmlrpc_detect

        # A server that answers listMethods but silently drops the pingback (no callback).
        eng = self._eng(base_url, self._pingback_transport(pingback_xml=_PINGBACK_FAULT_XML))
        eng.exploit = True
        eng.oob_host = "127.0.0.1"
        eng.oob_port = 0
        eng.oob_wait = 0.3
        pb = next(f for f in xmlrpc_detect.run(eng) if f.raw.get("method") == "pingback.ping")
        assert pb.severity == Severity.MEDIUM
        assert pb.raw["oob_confirmed"] is False

    def test_auth_surface_flagged_with_multicall_amplification(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport(methods_xml=_LIST_METHODS_AUTH_XML))
        auth = next(f for f in xmlrpc_detect.run(eng) if "Authentication Surface" in f.title)
        assert auth.severity == Severity.LOW
        assert auth.cwe == "CWE-307"
        assert auth.raw["multicall_amplified"] is True
        assert "wp.getUsersBlogs" in auth.raw["auth_methods"]
        assert "metaWeblog.newPost" in auth.raw["auth_methods"]

    def test_auth_surface_info_without_multicall(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport(methods_xml=_LIST_METHODS_AUTH_NO_MULTICALL_XML))
        auth = next(f for f in xmlrpc_detect.run(eng) if "Authentication Surface" in f.title)
        assert auth.severity == Severity.INFO
        assert auth.cwe == "CWE-287"
        assert auth.raw["multicall_amplified"] is False

    def test_no_auth_surface_note_when_no_credential_methods(self, base_url):
        from scanner.web import xmlrpc_detect

        eng = self._eng(base_url, self._transport())   # pingback + multicall + demo only
        findings = xmlrpc_detect.run(eng)
        assert not any("Authentication Surface" in f.title for f in findings)


class TestHttp2Check:
    """http2_check — passive ALPN HTTP/2 negotiation posture."""

    class _FakeClient:
        """A stand-in for an http2-capable httpx client with a fixed negotiated version."""

        def __init__(self, version=None, exc=None, alt_svc=None):
            self._version = version
            self._exc = exc
            self._alt_svc = alt_svc

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **kwargs):
            if self._exc is not None:
                raise self._exc
            headers = {"alt-svc": self._alt_svc} if self._alt_svc is not None else None
            return httpx.Response(200, extensions={"http_version": self._version.encode()},
                                  headers=headers)

    def _eng(self, base_url):
        return ScanEngine(base_url, rate_delay=0)

    def test_http2_negotiated(self, base_url, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient("HTTP/2"))
        findings = http2_check.run(self._eng(base_url))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "Negotiated (ALPN h2)" in findings[0].title
        assert findings[0].raw["alpn"] == "h2"
        assert findings[0].raw["smuggling_scaffold"] is True

    def test_http1_only(self, base_url, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient("HTTP/1.1"))
        findings = http2_check.run(self._eng(base_url))
        assert "Not Negotiated" in findings[0].title
        assert findings[0].raw["smuggling_scaffold"] is False
        assert findings[0].raw["http_version"] == "HTTP/1.1"

    def test_skip_when_h2_not_installed(self, base_url, monkeypatch):
        from scanner.web import http2_check

        def _raise(engine):
            raise ImportError("No module named 'h2'")

        monkeypatch.setattr(http2_check, "_http2_client", _raise)
        eng = self._eng(base_url)
        eng._client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200)))
        findings = http2_check.run(eng)
        assert "h2 Not Installed" in findings[0].title
        assert findings[0].raw["skipped"] == "not_installed"

    def test_skip_on_connection_error(self, base_url, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient(exc=httpx.ConnectError("refused")))
        findings = http2_check.run(self._eng(base_url))
        assert "Probe Failed" in findings[0].title
        assert findings[0].raw["skipped"].startswith("error:")

    def test_no_hostname(self, monkeypatch):
        from scanner.web import http2_check

        findings = http2_check.run(ScanEngine("file:///tmp/x", rate_delay=0))
        assert "No Hostname" in findings[0].title

    def test_cleartext_note_for_http_target(self, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient("HTTP/1.1"))
        findings = http2_check.run(ScanEngine("http://plain.test", rate_delay=0))
        assert "negotiated over TLS" in findings[0].description

    # ── HTTP/3 posture (Alt-Svc advertisement) ────────────────────────────────────────────────

    def test_parse_alt_svc_extracts_h3_ids(self):
        from scanner.web import http2_check

        assert http2_check._parse_alt_svc('h3=":443"; ma=86400') == ["h3"]
        assert http2_check._parse_alt_svc('h3=":443", h3-29=":443"') == ["h3", "h3-29"]
        # h2 (TCP) advertisements are not HTTP/3 and must be ignored.
        assert http2_check._parse_alt_svc('h2=":443", h3=":443"') == ["h3"]
        # de-dup, order preserved, quoted/spacey variants tolerated.
        assert http2_check._parse_alt_svc(' h3-29=":443" ,  h3=":443", h3-29=":443"') == ["h3-29", "h3"]
        # no HTTP/3 → empty; "clear" withdraws everything; None/empty → empty.
        assert http2_check._parse_alt_svc('h2=":443"') == []
        assert http2_check._parse_alt_svc("clear") == []
        assert http2_check._parse_alt_svc(None) == []
        assert http2_check._parse_alt_svc("") == []

    def test_http3_advertised_alongside_http2(self, base_url, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient("HTTP/2", alt_svc='h3=":443"; ma=86400'))
        findings = http2_check.run(self._eng(base_url))
        assert len(findings) == 2
        assert "Negotiated (ALPN h2)" in findings[0].title
        h3 = findings[1]
        assert h3.title == "HTTP/3 Advertised (Alt-Svc h3)"
        assert h3.severity == Severity.INFO
        assert h3.raw["http3_advertised"] is True
        assert h3.raw["h3_ids"] == ["h3"]
        assert h3.raw["transport"] == "QUIC/UDP"

    def test_no_http3_finding_when_not_advertised(self, base_url, monkeypatch):
        from scanner.web import http2_check

        monkeypatch.setattr(http2_check, "_http2_client",
                            lambda engine: self._FakeClient("HTTP/1.1", alt_svc='h2=":443"'))
        findings = http2_check.run(self._eng(base_url))
        assert len(findings) == 1
        assert all("HTTP/3" not in f.title for f in findings)

    def test_http3_read_falls_back_when_h2_not_installed(self, base_url, monkeypatch):
        from scanner.web import http2_check

        def _raise(engine):
            raise ImportError("No module named 'h2'")

        monkeypatch.setattr(http2_check, "_http2_client", _raise)
        monkeypatch.setattr(http2_check, "_read_alt_svc_header", lambda engine: 'h3-29=":443"')
        findings = http2_check.run(self._eng(base_url))
        assert len(findings) == 2
        assert "h2 Not Installed" in findings[0].title
        assert findings[1].title == "HTTP/3 Advertised (Alt-Svc h3)"
        assert findings[1].raw["h3_ids"] == ["h3-29"]

    def test_read_alt_svc_header_swallows_errors(self, base_url, monkeypatch):
        from scanner.web import http2_check

        eng = self._eng(base_url)
        monkeypatch.setattr(eng, "request",
                            lambda *a, **k: (_ for _ in ()).throw(httpx.ConnectError("refused")))
        assert http2_check._read_alt_svc_header(eng) is None

    def test_wired_into_passive_profile_and_taxonomy(self):
        import config

        assert "scanner.web.http2_check" in config.PROFILE_MODULES["passive"]
        assert "scanner.web.http2_check" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["http2_check"]["owasp"].startswith("A05")
