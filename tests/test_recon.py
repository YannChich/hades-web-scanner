"""test_recon — WebScan unit tests.

Part of the split of the former monolithic tests/test_modules.py.
"""

from __future__ import annotations

import json  # noqa: F401
import os  # noqa: F401
import sys  # noqa: F401
from datetime import datetime, timedelta, timezone  # noqa: F401
from unittest.mock import MagicMock  # noqa: F401
from urllib.parse import parse_qs, urlparse  # noqa: F401

import dns.resolver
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


class TestRobotsTxt:
    def test_login_logout_not_mislabeled_as_log(self, engine_factory, base_url):
        """The /log → /login substring bug must be fixed: login/logout are login pages."""
        from scanner.web.robots_txt import run

        robots = "User-agent: *\nDisallow: /user/login/\nDisallow: /user/logout/\n"
        eng = engine_factory({f"{base_url}/robots.txt": httpx.Response(200, text=robots)})
        findings = run(eng)
        login = [f for f in findings if f.raw.get("path") == "/user/login/"]
        assert login and login[0].raw["label"] == "Login/logout page"
        # And it must NOT be labelled a log directory anywhere.
        assert not any(f.raw.get("label") == "Log directory" for f in findings)

    def test_accessible_admin_is_escalated(self, engine_factory, base_url):
        """A disallowed /admin that is actually reachable (200) is escalated to Medium."""
        from scanner.web.robots_txt import run

        eng = engine_factory(
            {
                f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /admin\n"),
                f"{base_url}/admin": httpx.Response(200, text="admin login"),
            }
        )
        findings = run(eng)
        admin = [f for f in findings if f.raw.get("path") == "/admin"]
        assert admin and admin[0].severity == Severity.MEDIUM  # LOW base → escalated
        assert "accessible" in admin[0].description.lower()

    def test_stale_entry_is_downgraded(self, engine_factory, base_url):
        """A disallowed path returning 404 is a stale entry (Low)."""
        from scanner.web.robots_txt import run

        eng = engine_factory(
            {
                f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /admin\n"),
            }
        )  # /admin → 404 default
        findings = run(eng)
        admin = [f for f in findings if f.raw.get("path") == "/admin"]
        assert admin and admin[0].severity == Severity.LOW
        assert "stale" in admin[0].description.lower()

    def test_wildcard_extension_leak(self, engine_factory, base_url):
        from scanner.web.robots_txt import run

        eng = engine_factory(
            {
                f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /*.sql$\n"),
            }
        )
        findings = run(eng)
        assert any(f.severity == Severity.MEDIUM and "sql" in f.title.lower() for f in findings)

    def test_sitemaps_surfaced(self, engine_factory, base_url):
        from scanner.web.robots_txt import run

        robots = "User-agent: *\nDisallow: /x\nSitemap: https://example.com/sitemap.xml\n"
        eng = engine_factory({f"{base_url}/robots.txt": httpx.Response(200, text=robots)})
        findings = run(eng)
        assert any("sitemap" in f.title.lower() for f in findings)

    def test_missing_robots_is_info(self, engine_factory, base_url):
        from scanner.web.robots_txt import run

        eng = engine_factory({f"{base_url}/robots.txt": httpx.Response(404, text="")})
        findings = run(eng)
        assert findings and all(f.severity == Severity.INFO for f in findings)

    def test_non_sensitive_disallow_no_medium(self, engine_factory, base_url):
        from scanner.web.robots_txt import run

        eng = engine_factory(
            {
                f"{base_url}/robots.txt": httpx.Response(
                    200, text="User-agent: *\nDisallow: /search\nDisallow: /print\n"
                ),
            }
        )
        findings = run(eng)
        assert not [f for f in findings if f.severity in (Severity.MEDIUM, Severity.HIGH)]


class TestSensitiveFiles:
    def test_catchall_spa_produces_no_false_positives(self, base_url):
        """A server that 200s every path with the same HTML must yield no Critical."""
        from scanner.web.sensitive_files import run

        spa = "<html><body><div id=app>SPA</div></body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=spa, headers={"content-type": "text/html; charset=utf-8"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.CRITICAL], (
            "Catch-all SPA server must not produce Critical sensitive-file findings"
        )

    def test_genuine_exposed_file_still_detected(self, base_url):
        """A real .env (text/plain, key=value) on a 404-ing server stays Critical."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.env":
                    return httpx.Response(
                        200,
                        text="APP_KEY=base64:xx\nDB_PASSWORD=s3cret\n",
                        headers={"content-type": "text/plain"},
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        env = [f for f in findings if f.raw.get("path") == "/.env"]
        assert env and env[0].severity == Severity.CRITICAL

    def test_terraform_state_exposed_is_critical(self, base_url):
        """An exposed terraform.tfstate (secrets in cleartext) is a confirmed CRITICAL leak."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/terraform.tfstate":
                    return httpx.Response(
                        200,
                        text='{"version":4,"terraform_version":"1.6.0","serial":3,"resources":[]}',
                        headers={"content-type": "application/json"},
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        tf = [f for f in run(eng) if f.raw.get("path") == "/terraform.tfstate"]
        assert tf and tf[0].severity == Severity.CRITICAL and tf[0].raw["validation"] == "CONFIRMED"

    def test_vscode_sftp_credentials_exposed_is_critical(self, base_url):
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.vscode/sftp.json":
                    return httpx.Response(
                        200,
                        text='{"host":"1.2.3.4","username":"deploy","password":"p","remotePath":"/"}',
                        headers={"content-type": "application/json"},
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        f = [x for x in run(eng) if x.raw.get("path") == "/.vscode/sftp.json"]
        assert f and f[0].severity == Severity.CRITICAL

    def test_low_value_disclosure_is_not_critical(self, base_url):
        """An exposed package.json is dependency disclosure (LOW), not a CRITICAL secret leak."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/package.json":
                    return httpx.Response(
                        200,
                        text='{"name":"app","dependencies":{"x":"1"}}',
                        headers={"content-type": "application/json"},
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        pkg = [f for f in run(eng) if f.raw.get("path") == "/package.json"]
        assert pkg and pkg[0].severity == Severity.LOW

    def test_blanket_403_collapses_to_single_info(self, base_url):
        """A server that 403s every path must yield one INFO finding, no Medium spam."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(403, text="Forbidden")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.MEDIUM]
        info = [f for f in findings if f.severity == Severity.INFO]
        assert len(info) == 1 and "deny rule" in info[0].title.lower()

    def test_individual_403_reported_when_not_blanket(self, base_url):
        """A couple of specific 403s on a 404-ing server are reported individually."""
        from scanner.web.sensitive_files import run

        protected = {"/.htpasswd", "/.htaccess"}

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path in protected:
                    return httpx.Response(403, text="Forbidden")
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        medium_paths = {f.raw.get("path") for f in findings if f.severity == Severity.MEDIUM}
        assert medium_paths == protected

    def test_exposed_git_escalates_to_critical(self, base_url):
        """A readable /.git/ produces a dedicated 'source code downloadable' Critical."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                p = request.url.path
                if p == "/.git/HEAD":
                    return httpx.Response(200, text="ref: refs/heads/main\n", headers={"content-type": "text/plain"})
                if p == "/.git/config":
                    return httpx.Response(
                        200, text="[core]\n\trepositoryformatversion = 0\n", headers={"content-type": "text/plain"}
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert any("exposed .git" in f.title.lower() and f.severity == Severity.CRITICAL for f in findings)

    def test_empty_htaccess_downgraded_to_low(self, base_url):
        """A /.htaccess that 200s with an empty body must be LOW, never a CRITICAL exposure."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.htaccess":
                    return httpx.Response(200, text="", headers={"content-type": "text/plain"})
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        ht = [f for f in findings if f.raw.get("path") == "/.htaccess"]
        assert ht, "the empty /.htaccess should still surface as a (low) breadcrumb"
        assert all(f.severity == Severity.LOW for f in ht)
        assert not [f for f in ht if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        assert "empty body" in ht[0].title.lower()
        assert ht[0].raw.get("confidence") == "low"
        assert ht[0].raw.get("validation") == "LOW"

    def test_htaccess_with_rules_confirmed(self, base_url):
        """A /.htaccess whose body matches Apache directives is a confirmed HIGH exposure."""
        from scanner.web.sensitive_files import run

        body = "RewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.htaccess":
                    return httpx.Response(200, text=body, headers={"content-type": "text/plain"})
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        ht = [f for f in findings if f.raw.get("path") == "/.htaccess"]
        assert ht and ht[0].severity == Severity.HIGH
        assert ht[0].raw.get("confidence") == "high"
        assert ht[0].raw.get("validation") == "CONFIRMED"
        assert "exposed" in ht[0].title.lower()

    def test_signature_mismatch_needs_manual(self, base_url):
        """A wp-config.php 200 whose body lacks the expected signature is LOW needs-manual, not CRITICAL."""
        from scanner.web.sensitive_files import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/wp-config.php":
                    return httpx.Response(
                        200, text="placeholder, not php config", headers={"content-type": "text/plain"}
                    )
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        wp = [f for f in findings if f.raw.get("path") == "/wp-config.php"]
        assert wp, "an ambiguous 200 should surface as a low breadcrumb"
        assert all(f.severity == Severity.LOW for f in wp)
        assert not [f for f in findings if f.severity == Severity.CRITICAL]
        assert wp[0].raw.get("confidence") == "low"
        assert wp[0].raw.get("validation") == "NEEDS_MANUAL_VALIDATION"
        assert "manual validation" in wp[0].title.lower()


class TestAdminPanel:
    def test_catchall_spa_yields_no_panels(self, base_url):
        """A server that 200s every path with the same shell must find no admin panels."""
        from scanner.web.admin_panel import run

        shell = "<!doctype html><html><body><div id=__next>Not found</div></body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=shell, headers={"content-type": "text/html"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)

        assert run(eng) == []

    def test_genuine_panels_still_detected(self, base_url):
        """Distinct /admin and /login pages on a 404-ing server stay flagged."""
        from scanner.web.admin_panel import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                p = request.url.path
                if p == "/":
                    return httpx.Response(200, text="<html>home</html>")
                if p in ("/admin", "/login"):
                    return httpx.Response(200, text="<html><form><input type=password></form></html>")
                return httpx.Response(404, text="nope")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)

        paths = {f.raw["path"] for f in run(eng)}
        assert "/admin" in paths and "/login" in paths

    def test_generic_200_without_login_is_ignored(self, base_url):
        """A 200 page with no login form is not an admin panel — skip it (dir_scan's job)."""
        from scanner.web.admin_panel import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/manage":
                    return httpx.Response(200, text="<html><body>Welcome to our blog</body></html>")
                return httpx.Response(404, text="nope")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert run(eng) == []

    def test_http_basic_auth_is_medium(self, base_url):
        """A 401 with WWW-Authenticate on an admin path is a Medium finding."""
        from scanner.web.admin_panel import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/admin":
                    return httpx.Response(401, headers={"www-authenticate": 'Basic realm="Admin"'})
                return httpx.Response(404, text="nope")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)

        findings = run(eng)
        assert any(
            f.severity == Severity.MEDIUM and f.raw["path"] == "/admin" and f.raw["status_code"] == 401
            for f in findings
        )

    def test_redirect_to_login_is_medium(self, base_url):
        """A 302 to a login page flags the admin path as existing (Medium)."""
        from scanner.web.admin_panel import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/dashboard":
                    return httpx.Response(302, headers={"location": "https://example.com/login"})
                return httpx.Response(404, text="nope")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)

        findings = run(eng)
        assert any(f.severity == Severity.MEDIUM and f.raw["path"] == "/dashboard" for f in findings)


class TestSitemap:
    def test_sitemap_found_and_sensitive_path(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        xml = (
            '<?xml version="1.0"?><urlset>'
            '<url><loc>https://example.com/</loc></url>'
            '<url><loc>https://example.com/admin/login</loc></url>'
            '</urlset>'
        )
        eng = engine_factory(
            {
                f"{base_url}/sitemap.xml": httpx.Response(200, text=xml, headers={"content-type": "application/xml"}),
            }
        )
        findings = run(eng)
        assert any(f.title.startswith("Sitemap Found") for f in findings)
        assert any("/admin" in f.title and f.severity == Severity.LOW for f in findings)

    def test_sitemap_absent_is_info(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        eng = engine_factory({base_url: httpx.Response(404, text="")})
        findings = run(eng)
        assert len(findings) == 1 and findings[0].title == "Sitemap Not Found"

    def test_sitemap_index_followed_one_level(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        index = ('<?xml version="1.0"?><sitemapindex>'
                 f'<sitemap><loc>{base_url}/sub1.xml</loc></sitemap>'
                 f'<sitemap><loc>{base_url}/sub2.xml</loc></sitemap>'
                 '</sitemapindex>')
        sub1 = f'<urlset><url><loc>{base_url}/a</loc></url></urlset>'
        sub2 = f'<urlset><url><loc>{base_url}/admin/x</loc></url></urlset>'
        hdr = {"content-type": "application/xml"}
        eng = engine_factory({
            f"{base_url}/sitemap.xml": httpx.Response(200, text=index, headers=hdr),
            f"{base_url}/sub1.xml": httpx.Response(200, text=sub1, headers=hdr),
            f"{base_url}/sub2.xml": httpx.Response(200, text=sub2, headers=hdr),
        })
        findings = run(eng)
        found = [f for f in findings if f.title.startswith("Sitemap Found")][0]
        assert found.raw["is_index"] is True and found.raw["url_count"] == 2
        assert any("/admin" in f.title for f in findings)

    def test_sitemap_from_robots_declaration(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        robots = f"User-agent: *\nSitemap: {base_url}/custom-sitemap.xml\n"
        xml = f'<urlset><url><loc>{base_url}/</loc></url></urlset>'
        eng = engine_factory({
            f"{base_url}/robots.txt": httpx.Response(200, text=robots),
            f"{base_url}/custom-sitemap.xml": httpx.Response(
                200, text=xml, headers={"content-type": "application/xml"}),
        })
        findings = run(eng)
        found = [f for f in findings if f.title.startswith("Sitemap Found")]
        assert found and found[0].raw["path"] == "/custom-sitemap.xml"

    def test_fetch_rejects_non_xml_without_loc(self, engine_factory, base_url):
        from scanner.web import sitemap

        eng = engine_factory({
            f"{base_url}/x": httpx.Response(200, text="<html>hi</html>",
                                            headers={"content-type": "text/html"}),
        })
        assert sitemap._fetch(eng, "/x") is None

    def test_fetch_accepts_loc_without_xml_content_type(self, engine_factory, base_url):
        from scanner.web import sitemap

        eng = engine_factory({
            f"{base_url}/x": httpx.Response(200, text="<loc>https://e/</loc>",
                                            headers={"content-type": "text/plain"}),
        })
        assert sitemap._fetch(eng, "/x") is not None

    def test_robots_sitemaps_error_and_non200(self, engine_factory, base_url):
        from scanner.web import sitemap

        eng = engine_factory({f"{base_url}/robots.txt": httpx.Response(404, text="")})
        assert sitemap._robots_sitemaps(eng) == []

    def test_to_path_normalisation(self, engine_factory, base_url):
        from scanner.web import sitemap

        eng = engine_factory({base_url: httpx.Response(200, text="")})
        assert sitemap._to_path(f"{base_url}/deep/page", eng) == "/deep/page"
        assert sitemap._to_path("relative/page", eng) == "/relative/page"

    def test_fetch_and_robots_http_error(self, engine_factory, base_url, monkeypatch):
        from scanner.web import sitemap

        eng = engine_factory({base_url: httpx.Response(200, text="")})

        def boom(path=""):
            raise httpx.ConnectError("down")
        monkeypatch.setattr(eng, "get", boom)
        assert sitemap._fetch(eng, "/sitemap.xml") is None
        assert sitemap._robots_sitemaps(eng) == []


class TestDnsCheck:
    def test_checks_the_registrable_domain_and_caa_on_the_host(self, monkeypatch):
        from scanner.recon import dns_check

        asked = []

        def fake(name, rdtype):
            asked.append((name, rdtype))
            return []

        monkeypatch.setattr(dns_check, "_query", fake)
        dns_check.run(ScanEngine("https://west.app.example.co.uk", rate_delay=0))
        assert ("example.co.uk", "MX") in asked and ("example.co.uk", "DNSKEY") in asked
        assert ("_dmarc.example.co.uk", "TXT") in asked
        assert ("west.app.example.co.uk", "CAA") in asked

    @pytest.mark.parametrize("host", ["10.0.0.5", "localhost"])
    def test_not_applicable_without_a_domain(self, monkeypatch, host):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_query", lambda *a: pytest.fail("queried"))
        findings = dns_check.run(ScanEngine(f"http://{host}", rate_delay=0))
        assert [f.title for f in findings] == ["DNS Check Not Applicable"]

    @pytest.mark.parametrize(
        "error", [dns.resolver.LifetimeTimeout(timeout=10, errors=[]), dns.resolver.NoNameservers()]
    )
    def test_failed_lookup_is_never_reported_as_missing(self, monkeypatch, error):
        """A flaky resolver used to produce bogus 'SPF/DMARC missing' findings."""
        from scanner.recon import dns_check

        def fail(*args, **kwargs):
            raise error

        monkeypatch.setattr(dns_check.dns.resolver, "resolve", fail)
        findings = dns_check.run(ScanEngine("https://example.com", rate_delay=0))
        assert len(findings) == 7
        assert all(f.severity == Severity.INFO for f in findings)
        assert not any("Missing" in f.title or "Not Enabled" in f.title for f in findings)

    def test_long_txt_record_is_reassembled(self, monkeypatch):
        """The dangerous '+all' may sit in the second 255-byte string of a long SPF record."""
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"TXT": [_NS(strings=(b"v=spf1 include:a.exam", b"ple.net +all"))]})
        f = dns_check._check_spf("example.com")
        assert f.raw["spf"] == "v=spf1 include:a.example.net +all"
        assert f.severity == Severity.HIGH

    @pytest.mark.parametrize(
        ("record", "severity"),
        [
            ("v=spf1 mx all", Severity.HIGH),  # bare "all" means "+all"
            ("v=spf1 mx", Severity.LOW),  # no "all" → neutral
            ("v=spf1 redirect=_spf.example.net", Severity.INFO),
            ("v=spf1 include:not+all.example.net -all", Severity.INFO),  # "+all" inside a name
        ],
    )
    def test_spf_all_mechanism(self, monkeypatch, record, severity):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: [record])
        assert dns_check._check_spf("example.com").severity == severity

    @staticmethod
    def _spf_zone(monkeypatch, zone):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: [zone[name]] if name in zone else [])
        return dns_check

    @pytest.mark.parametrize(("nested", "severity"), [(8, Severity.INFO), (9, Severity.MEDIUM)])
    def test_spf_lookup_limit_counts_includes(self, monkeypatch, nested, severity):
        """mx + include = 2, plus the included record's own terms: 10 is allowed, 11 is not."""
        zone = {
            "example.com": "v=spf1 mx include:mail.net ip4:192.0.2.1 -all",
            "mail.net": "v=spf1 " + " ".join(f"a:h{i}.mail.net" for i in range(nested)) + " -all",
        }
        assert self._spf_zone(monkeypatch, zone)._check_spf("example.com").severity == severity

    @pytest.mark.parametrize(
        ("record", "expected"),
        [
            ("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all", 0),
            ("v=spf1 a/24 ?mx:x.net exists:%{i}.x.net -all", 3),
            ("v=spf1 include:loop.net -all", 2),  # loop.net includes itself: followed once
            ("v=spf1 redirect=five.net", 6),
            ("v=spf1 redirect=five.net -all", 0),  # "all" makes redirect moot
            ("v=spf1 include:unknown.net -all", 1),
        ],
    )
    def test_spf_lookup_count(self, monkeypatch, record, expected):
        zone = {"loop.net": "v=spf1 include:loop.net -all", "five.net": "v=spf1 a mx ptr a:x.net mx:x.net -all"}
        assert self._spf_zone(monkeypatch, zone)._spf_lookups(record, "example.com") == expected

    def test_duplicate_policies_are_invalid(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=spf1 -all", "v=spf1 mx -all"])
        assert "Multiple" in dns_check._check_spf("example.com").title
        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=DMARC1; p=reject"] * 2)
        assert "Multiple" in dns_check._check_dmarc("example.com").title

    @pytest.mark.parametrize(
        ("record", "title", "severity"),
        [
            ("v=DMARC1; p=reject; sp=none", "Subdomain Policy", Severity.LOW),
            ("v=DMARC1; rua=mailto:a@example.com", "p=missing", Severity.MEDIUM),
            ("v=DMARC1;p=quarantine;sp=reject", "DMARC Record", Severity.INFO),
        ],
    )
    def test_dmarc_effective_policy(self, monkeypatch, record, title, severity):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: [record])
        f = dns_check._check_dmarc("example.com")
        assert title in f.title and f.severity == severity

    def test_caa_is_inherited_from_the_parent(self, monkeypatch):
        from scanner.recon import dns_check

        record = _NS(flags=0, tag=b"issue", value=b"letsencrypt.org")
        monkeypatch.setattr(dns_check, "_query", lambda name, rdtype: [record] if name == "example.com" else [])
        assert dns_check._check_caa("app.example.com").severity == Severity.INFO

    def test_spf_plus_all_is_high(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=spf1 include:_spf.x.com +all"])
        f = dns_check._check_spf("example.com")
        assert f.severity == Severity.HIGH and f.raw["all_qualifier"] == "+all"

    def test_spf_soft_fail_is_info(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=spf1 include:_spf.x.com ~all"])
        assert dns_check._check_spf("example.com").severity == Severity.INFO

    def test_dmarc_p_none_is_medium(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=DMARC1; p=none; rua=mailto:x@example.com"])
        f = dns_check._check_dmarc("example.com")
        assert f.severity == Severity.MEDIUM and f.raw["policy"] == "none"

    def test_dmarc_p_reject_is_info(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=DMARC1; p=reject"])
        f = dns_check._check_dmarc("example.com")
        assert f.severity == Severity.INFO and f.raw["policy"] == "reject"

    def _patch_resolve(self, monkeypatch, answers):
        """Patch dns.resolver.resolve so each (rdtype → iterable|exception) is served."""
        from scanner.recon import dns_check

        def fake_resolve(name, rdtype, lifetime=10):
            val = answers.get(rdtype)
            if isinstance(val, Exception):
                raise val
            if val is None:
                raise dns_check.dns.resolver.NoAnswer()
            return val

        monkeypatch.setattr(dns_check.dns.resolver, "resolve", fake_resolve)

    def test_caa_present_lists_issuers_info(self, monkeypatch):
        from scanner.recon import dns_check

        class _CAA:
            def __init__(self, flags, tag, value):
                self.flags, self.tag, self.value = flags, tag.encode(), value.encode()

        self._patch_resolve(monkeypatch, {"CAA": [_CAA(0, "issue", "letsencrypt.org")]})
        f = dns_check._check_caa("example.com")
        assert f.severity == Severity.INFO and f.raw["issuers"] == ["letsencrypt.org"]

    def test_caa_missing_is_low(self, monkeypatch):
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"CAA": None})
        f = dns_check._check_caa("example.com")
        assert f.severity == Severity.LOW and f.raw["caa"] is None

    def test_caa_carries_certificate_cwe_not_spoofing_default(self, monkeypatch):
        """CAA is certificate-issuance trust (CWE-295), not the module's email-spoofing default."""
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"CAA": None})
        f = dns_check._check_caa("example.com")
        assert f.cwe == "CWE-295" and f.cwe != "CWE-290"

    def test_dnssec_signed_is_info(self, monkeypatch):
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"DNSKEY": [object(), object()]})
        f = dns_check._check_dnssec("example.com")
        assert f.severity == Severity.INFO and f.raw["dnssec"] is True and f.raw["dnskey_count"] == 2

    def test_dnssec_unsigned_is_low(self, monkeypatch):
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"DNSKEY": None})
        f = dns_check._check_dnssec("example.com")
        assert f.severity == Severity.LOW and f.raw["dnssec"] is False

    def test_dnssec_carries_authenticity_cwe_and_aitm_technique(self, monkeypatch):
        """DNSSEC gap is DNS-answer authenticity (CWE-345 + ATT&CK T1557), its own taxonomy."""
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"DNSKEY": None})
        f = dns_check._check_dnssec("example.com")
        assert f.cwe == "CWE-345" and f.cwe != "CWE-290" and "T1557" in f.mitre

    def test_dnssec_nxdomain_tolerated(self, monkeypatch):
        from scanner.recon import dns_check

        self._patch_resolve(monkeypatch, {"DNSKEY": dns_check.dns.resolver.NXDOMAIN()})
        # A lookup error must not raise; it is treated as unsigned (LOW).
        assert dns_check._check_dnssec("example.com").severity == Severity.LOW

    def test_zone_transfer_allowed_is_high(self, monkeypatch):
        from scanner.recon import dns_check

        class _Name:
            def __init__(self, t):
                self._t = t

            def to_text(self):
                return self._t

        class _Zone:
            nodes = {_Name("@"): 1, _Name("www"): 1, _Name("internal-admin"): 1}

        monkeypatch.setattr(dns_check, "_nameservers", lambda d: ["ns1.example.com"])
        monkeypatch.setattr(dns_check.dns.resolver, "resolve", lambda *a, **k: ["10.0.0.1"])
        monkeypatch.setattr(dns_check.dns.query, "xfr", lambda *a, **k: iter([]))
        monkeypatch.setattr(dns_check.dns.zone, "from_xfr", lambda xfr: _Zone())
        f = dns_check._check_zone_transfer("example.com")
        assert f.severity == Severity.HIGH and f.raw["record_count"] == 3
        assert f.raw["axfr"] == "ns1.example.com"

    def test_zone_transfer_refused_is_info(self, monkeypatch):
        from scanner.recon import dns_check

        def _boom(*a, **k):
            raise Exception("REFUSED")

        monkeypatch.setattr(dns_check, "_nameservers", lambda d: ["ns1.example.com"])
        monkeypatch.setattr(dns_check.dns.resolver, "resolve", lambda *a, **k: ["10.0.0.1"])
        monkeypatch.setattr(dns_check.dns.query, "xfr", _boom)
        f = dns_check._check_zone_transfer("example.com")
        assert f.severity == Severity.INFO and f.raw["axfr"] is False

    def test_zone_transfer_no_nameservers_not_tested(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_nameservers", lambda d: [])
        f = dns_check._check_zone_transfer("example.com")
        assert f.severity == Severity.INFO and f.raw["axfr"] is None


class TestRedirectChain:
    def _eng(self, start, transport):
        eng = ScanEngine(start, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def test_https_to_http_downgrade_is_medium(self):
        from scanner.web.redirect_chain import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.scheme == "https" and req.url.path in ("", "/"):
                    return httpx.Response(302, headers={"location": "http://example.com/x"})
                return httpx.Response(200, text="ok")

        findings = run(self._eng("https://example.com", _T()))
        assert any(f.severity == Severity.MEDIUM and "downgrade" in f.title.lower() for f in findings)

    def test_offdomain_redirect_is_low(self):
        from scanner.web.redirect_chain import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "example.com":
                    return httpx.Response(301, headers={"location": "https://other-site.org/"})
                return httpx.Response(200, text="ok")

        findings = run(self._eng("https://example.com", _T()))
        assert any(f.severity == Severity.LOW and "domain" in f.title.lower() for f in findings)

    def test_no_redirect_is_info(self):
        from scanner.web.redirect_chain import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="ok")

        findings = run(self._eng("https://example.com", _T()))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_token_in_cross_domain_redirect_is_medium(self):
        """A redirect carrying an OAuth code/token to another domain is a Medium leak."""
        from scanner.web.redirect_chain import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "example.com":
                    return httpx.Response(
                        302, headers={"location": "https://partner.org/cb?code=abc123&access_token=zzz"}
                    )
                return httpx.Response(200, text="ok")

        findings = run(self._eng("https://example.com", _T()))
        leak = [f for f in findings if "sensitive data in redirect" in f.title.lower()]
        assert leak and leak[0].severity == Severity.MEDIUM
        assert leak[0].raw["cross_domain"] is True and "code" in leak[0].raw["params"]

    def test_token_in_same_domain_redirect_is_low(self):
        from scanner.web.redirect_chain import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("", "/"):
                    return httpx.Response(302, headers={"location": "https://example.com/app?session=sek"})
                return httpx.Response(200, text="ok")

        findings = run(self._eng("https://example.com", _T()))
        leak = [f for f in findings if "sensitive data in redirect" in f.title.lower()]
        assert leak and leak[0].severity == Severity.LOW and leak[0].raw["cross_domain"] is False


class TestFaviconHash:
    def test_favicon_hash_computed(self, engine_factory, base_url):
        from scanner.web.favicon_hash import run

        eng = engine_factory(
            {
                base_url: httpx.Response(200, text="<html></html>"),
                f"{base_url}/favicon.ico": httpx.Response(
                    200, content=b"\x00\x00\x01\x00icondata", headers={"content-type": "image/x-icon"}
                ),
            }
        )
        findings = run(eng)
        assert findings[0].title.startswith("Favicon Hash:")
        assert isinstance(findings[0].raw["favicon_hash"], int)

    def test_html_soft404_is_not_a_favicon(self, engine_factory, base_url):
        from scanner.web.favicon_hash import run

        # Homepage only; /favicon.ico falls through to the HTML page (soft-404).
        eng = engine_factory({base_url: httpx.Response(200, text="<html><body>x</body></html>")})
        findings = run(eng)
        assert findings[0].title == "Favicon Not Found"

    def test_absolute_link_rel_icon_is_followed(self, engine_factory, base_url):
        """A <link rel=icon> pointing at an absolute URL (e.g. a CDN) is fetched directly."""
        from scanner.web.favicon_hash import run

        html = '<html><head><link rel="icon" href="https://cdn.x.test/brand.ico"></head></html>'
        eng = engine_factory({
            base_url: httpx.Response(200, text=html),
            "https://cdn.x.test/brand.ico": httpx.Response(
                200, content=b"\x00\x00\x01\x00brandicon", headers={"content-type": "image/x-icon"}),
        })
        f = run(eng)[0]
        assert f.title.startswith("Favicon Hash:")
        assert f.raw["path"] == "https://cdn.x.test/brand.ico"

    def test_relative_link_rel_icon_is_normalised(self, engine_factory, base_url):
        """A relative favicon href is normalised to a rooted path before the fetch."""
        from scanner.web.favicon_hash import run

        html = '<html><head><link rel="shortcut icon" href="assets/fav.png"></head></html>'
        eng = engine_factory({
            base_url: httpx.Response(200, text=html),
            f"{base_url}/assets/fav.png": httpx.Response(
                200, content=b"\x89PNG\r\n\x1a\nfav", headers={"content-type": "image/png"}),
        })
        f = run(eng)[0]
        assert f.raw["path"] == "/assets/fav.png"
        assert isinstance(f.raw["favicon_hash"], int)

    def test_fetch_error_reports_not_retrieved(self, base_url):
        """A transport error while fetching the favicon degrades to an INFO, never an exception."""
        from scanner.web.favicon_hash import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("", "/"):
                    return httpx.Response(200, text="<html></html>")
                raise httpx.ConnectError("favicon host down")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        f = run(eng)[0]
        assert f.title == "Favicon Not Retrieved"

    def test_homepage_unreachable_falls_back_to_default_path(self, base_url):
        """If the homepage can't be parsed for a <link rel=icon>, the probe falls back to
        /favicon.ico instead of failing."""
        from scanner.web.favicon_hash import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("", "/"):
                    raise httpx.ConnectError("homepage down")
                return httpx.Response(200, content=b"\x00\x00\x01\x00ico",
                                      headers={"content-type": "image/x-icon"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        f = run(eng)[0]
        assert f.raw["path"] == "/favicon.ico"
        assert isinstance(f.raw["favicon_hash"], int)

    def test_known_favicon_is_labelled_and_recommended(self, engine_factory, base_url, monkeypatch):
        """A favicon whose hash is in the known map is labelled and earns a replace-it recommendation."""
        from scanner.web import favicon_hash

        content = b"\x00\x00\x01\x00frameworkdefaulticon"
        known_hash = favicon_hash._shodan_hash(content)
        monkeypatch.setattr(favicon_hash, "_KNOWN", {known_hash: "AcmeFramework default"})
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>"),
            f"{base_url}/favicon.ico": httpx.Response(
                200, content=content, headers={"content-type": "image/x-icon"}),
        })
        f = favicon_hash.run(eng)[0]
        assert f.raw["known"] == "AcmeFramework default"
        assert "AcmeFramework default" in f.description
        assert "custom icon" in f.recommendation


class TestDirScan:
    def _engine(self, base_url, transport, monkeypatch, paths):
        from scanner.web import dir_scan

        monkeypatch.setattr(dir_scan, "_load_wordlist", lambda eng: list(paths))
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def test_excluded_paths_filtered(self, base_url, tmp_path):
        """Paths owned by other modules (.env, robots.txt, .git) are filtered out."""
        from scanner.web.dir_scan import _load_wordlist

        wl = tmp_path / "wl.txt"
        wl.write_text("admin\n.env\nrobots.txt\nbackup\n.git\nsitemap.xml\n", encoding="utf-8")
        eng = ScanEngine(base_url, rate_delay=0)
        eng.wordlist = str(wl)

        paths = _load_wordlist(eng)
        assert "/admin" in paths and "/backup" in paths
        for excluded in ("/.env", "/robots.txt", "/.git", "/sitemap.xml"):
            assert excluded not in paths

    def test_specialist_owned_paths_excluded(self, base_url, tmp_path):
        """The expanded wordlist's sensitive-file / backup / VCS-internal / key / dump paths are deferred
        to the dedicated content-validating modules, not probed as generic MEDIUM dir_scan paths."""
        from scanner.web.dir_scan import _load_wordlist

        specialist = [
            ".git/config",
            ".git/HEAD",
            ".aws/credentials",
            ".ssh/id_rsa",
            "config.php",
            "settings.php",
            "secrets.json",
            "credentials.json",
            "backup.sql",
            "dump.sql",
            "server.key",
            "private.key",
            "site.zip",
            "backup.tar.gz",
            "debug.log",
            "db.sqlite3",
            "adminer.php",
        ]
        benign = ["admin", "api", "css", "js", "login", "cart", "dashboard"]
        wl = tmp_path / "wl.txt"
        wl.write_text("\n".join(specialist + benign) + "\n", encoding="utf-8")
        eng = ScanEngine(base_url, rate_delay=0)
        eng.wordlist = str(wl)

        paths = _load_wordlist(eng)
        for s in specialist:
            assert ("/" + s) not in paths, f"{s} should be excluded (owned by a dedicated module)"
        for b in benign:
            assert ("/" + b) in paths, f"{b} should be kept (benign directory)"

    def test_open_directory_listing_is_high(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/uploads":
                    return httpx.Response(
                        200, text="<html><title>Index of /uploads</title><a href='..'>Parent Directory</a></html>"
                    )
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/uploads", "/admin"])
        findings = run(eng)
        assert any(f.severity == Severity.HIGH and "listing" in f.title.lower() for f in findings)

    def test_listing_detected_even_on_wildcard_server(self, base_url, monkeypatch):
        """On a catch-all 200 server, a genuine listing is still HIGH; the rest suppressed."""
        from scanner.web.dir_scan import run

        spa = "<html><body>not found</body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/uploads":
                    return httpx.Response(200, text="<title>Index of /uploads</title>")
                return httpx.Response(200, text=spa)  # wildcard

        eng = self._engine(base_url, _T(), monkeypatch, ["/uploads", "/admin"])
        findings = run(eng)
        assert any(f.severity == Severity.HIGH and f.raw["path"] == "/uploads" for f in findings)
        assert not any(f.raw.get("path") == "/admin" for f in findings)

    def test_blanket_403_collapses(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(403, text="Forbidden")

        eng = self._engine(base_url, _T(), monkeypatch, ["/admin", "/backup", "/api"])
        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.LOW]
        info = [f for f in findings if f.severity == Severity.INFO]
        assert len(info) == 1 and "deny rule" in info[0].title.lower()

    def test_401_is_low_and_present(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/manager":
                    return httpx.Response(401, text="Auth required")
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/manager"])
        findings = run(eng)
        assert any(
            f.severity == Severity.LOW and f.raw["path"] == "/manager" and f.raw["status_code"] == 401 for f in findings
        )

    def test_blanket_5xx_collapses(self, base_url, monkeypatch):
        """A server that 500s every path (incl. random baseline) collapses to one INFO."""
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(500, text="Internal Server Error")

        eng = self._engine(base_url, _T(), monkeypatch, ["/admin", "/api", "/config"])
        findings = run(eng)
        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "every unknown path" in findings[0].title.lower()
        assert "error_paths" in findings[0].raw

    def test_accessible_200_is_medium(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/secret":
                    return httpx.Response(200, text="<html>real page content here</html>")
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/secret"])
        findings = run(eng)
        m = [f for f in findings if f.severity == Severity.MEDIUM and f.raw["path"] == "/secret"]
        assert m and "accessible path" in m[0].title.lower()

    def test_individual_403_below_threshold(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path in ("/admin", "/backup"):
                    return httpx.Response(403, text="Forbidden")
                return httpx.Response(404, text="nf")  # baseline is a clean 404

        eng = self._engine(base_url, _T(), monkeypatch, ["/admin", "/backup"])
        findings = run(eng)
        low = [f for f in findings if f.severity == Severity.LOW and f.raw["status_code"] == 403]
        assert len(low) == 2 and all("forbidden" in f.title.lower() for f in low)

    def test_individual_500_below_threshold(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/broken":
                    return httpx.Response(500, text="boom")
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/broken"])
        findings = run(eng)
        info = [f for f in findings if f.severity == Severity.INFO and f.raw["path"] == "/broken"]
        assert info and "server error" in info[0].title.lower()

    def test_non_trivial_redirect_is_low(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/old":
                    return httpx.Response(302, headers={"location": "https://site.test/elsewhere"})
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/old"])
        findings = run(eng)
        red = [f for f in findings if "redirects" in f.title.lower() and f.raw["path"] == "/old"]
        assert red and red[0].severity == Severity.LOW

    def test_trivial_redirect_skipped(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/x":
                    return httpx.Response(301, headers={"location": "/x/"})  # trailing-slash normalise
                return httpx.Response(404, text="nf")

        eng = self._engine(base_url, _T(), monkeypatch, ["/x"])
        findings = run(eng)
        assert not any(f.raw.get("path") == "/x" for f in findings)

    def test_redirect_all_baseline_skipped(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                # Every path (incl. random baseline) 302s to the same login page.
                return httpx.Response(302, headers={"location": "https://site.test/login"})

        eng = self._engine(base_url, _T(), monkeypatch, ["/a", "/b"])
        findings = run(eng)
        assert not any("redirects" in f.title.lower() for f in findings)

    def test_wildcard_length_match_suppressed(self, base_url, monkeypatch):
        from scanner.web.dir_scan import run

        soft = "<html>" + "x" * 200 + "</html>"            # baseline soft-404 body
        near = "<html>" + "y" * 202 + "</html>"            # same length ±, different digest

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/near":
                    return httpx.Response(200, text=near)
                return httpx.Response(200, text=soft)        # wildcard 200 server

        eng = self._engine(base_url, _T(), monkeypatch, ["/near"])
        findings = run(eng)
        # Length within tolerance of the wildcard baseline → treated as soft-404, not reported.
        assert not any(f.raw.get("path") == "/near" for f in findings)

    def test_probe_http_error_returns_zero_status(self, base_url, monkeypatch):
        from scanner.web import dir_scan

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                raise httpx.ConnectError("down")

        eng = self._engine(base_url, _T(), monkeypatch, ["/x"])
        r = dir_scan._probe(eng, "/x")
        assert r.status == 0 and r.digest == "" and r.is_listing is False

    def test_safe_mode_serial_and_cap(self, base_url, monkeypatch):
        from scanner.web import dir_scan

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/keep":
                    return httpx.Response(200, text="<html>page</html>")
                return httpx.Response(404, text="nf")

        paths = [f"/p{i}" for i in range(dir_scan._SAFE_MODE_LIMIT + 10)] + ["/keep"]
        eng = self._engine(base_url, _T(), monkeypatch, paths)
        monkeypatch.setattr(eng, "is_safe_mode", lambda: True)
        findings = dir_scan.run(eng)
        # /keep is beyond the safe-mode cap, so it is never probed → not reported.
        assert not any(f.raw.get("path") == "/keep" for f in findings)

    def test_load_wordlist_missing_and_comments(self, base_url, tmp_path):
        from scanner.web.dir_scan import _load_wordlist

        # Missing wordlist → empty list, no exception.
        eng = ScanEngine(base_url, rate_delay=0)
        eng.wordlist = str(tmp_path / "does-not-exist.txt")
        assert _load_wordlist(eng) == []

        # Comments, blanks and duplicates are skipped; leading slash normalised.
        wl = tmp_path / "wl.txt"
        wl.write_text("# comment\n\nadmin\nadmin\n/api\n", encoding="utf-8")
        eng.wordlist = str(wl)
        paths = _load_wordlist(eng)
        assert paths == ["/admin", "/api"]

    def test_load_wordlist_default_relative_path(self, base_url):
        # No custom wordlist → the default (relative) WORDLIST_DIRS is resolved against PROJECT_ROOT.
        from scanner.web.dir_scan import _load_wordlist

        eng = ScanEngine(base_url, rate_delay=0)
        eng.wordlist = None
        assert len(_load_wordlist(eng)) > 0

    def test_empty_wordlist_skips(self, base_url, monkeypatch):
        from scanner.web import dir_scan

        eng = self._engine(base_url, httpx.MockTransport(lambda r: httpx.Response(404)),
                           monkeypatch, [])
        assert dir_scan.run(eng) == []

    def test_is_trivial_redirect_helper(self, base_url):
        from scanner.web.dir_scan import _is_trivial_redirect

        # Empty Location → trivial.
        assert _is_trivial_redirect("/x", "", base_url) is True
        # http→https upgrade to the same path on the same host → trivial.
        assert _is_trivial_redirect("/x", "https://site.test/x", "http://site.test") is True
        # Same host + same normalised path (extra trailing slash) → trivial via the netloc branch.
        assert _is_trivial_redirect("/x", "https://site.test/x//", "http://site.test") is True
        # A genuine move to another path → not trivial.
        assert _is_trivial_redirect("/x", "https://site.test/y", "http://site.test") is False


class TestHttpMethods:
    def _eng(self, transport, profile="full"):
        eng = ScanEngine("https://example.com", profile=profile, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def test_confirmed_put_upload_is_critical(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.store: dict[str, bytes] = {}

            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,POST,PUT,DELETE,OPTIONS"})
                if req.method == "PUT":
                    self.store[req.url.path] = req.content
                    return httpx.Response(201)
                if req.method == "GET":
                    if req.url.path in self.store:
                        return httpx.Response(200, content=self.store[req.url.path])
                    return httpx.Response(404)
                if req.method == "DELETE":
                    self.store.pop(req.url.path, None)
                    return httpx.Response(204)
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        crit = [f for f in findings if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["method"] == "PUT" and crit[0].raw["verified"] is True

    def test_advertised_put_not_exploitable_is_low(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,PUT,DELETE,OPTIONS"})
                if req.method == "PUT":
                    return httpx.Response(403)  # advertised but blocked
                return httpx.Response(200, text="home")

        findings = run(self._eng(_T()))
        put = [f for f in findings if f.raw.get("method") == "PUT"]
        assert put and put[0].severity == Severity.LOW  # NOT high/critical
        # DELETE is advertised-only → Medium, never tested
        delete = [f for f in findings if f.raw.get("method") == "DELETE"]
        assert delete and delete[0].severity == Severity.MEDIUM

    def test_trace_xst_confirmed_is_medium(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,OPTIONS,TRACE"})
                if req.method == "TRACE":
                    echo = req.headers.get("x-hades-trace", "")
                    return httpx.Response(200, text=f"TRACE / HTTP/1.1\nX-Hades-Trace: {echo}")
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        trace = [f for f in findings if f.raw.get("method") == "TRACE"]
        assert trace and trace[0].severity == Severity.MEDIUM and trace[0].raw["verified"] is True

    def test_webdav_dav_header_is_medium(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={
                        "allow": "GET,POST,OPTIONS,PROPFIND,MKCOL,MOVE,COPY,LOCK",
                        "dav": "1,2",
                    })
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        dav = [f for f in findings if f.raw.get("webdav")]
        assert dav and dav[0].severity == Severity.MEDIUM
        assert dav[0].title == "WebDAV Enabled"
        assert dav[0].raw["dav_header"] == "1,2"
        assert "PROPFIND" in dav[0].raw["methods"] and "MKCOL" in dav[0].raw["methods"]

    def test_webdav_verbs_without_dav_header_is_low(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,OPTIONS,PROPFIND"})
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        dav = [f for f in findings if f.raw.get("webdav")]
        assert dav and dav[0].severity == Severity.LOW
        assert dav[0].title == "WebDAV Methods Advertised"
        assert dav[0].raw["methods"] == ["PROPFIND"]

    def test_no_webdav_when_only_standard_methods(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,HEAD,POST,OPTIONS"})
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        assert not any(f.raw.get("webdav") for f in findings)

    class _DavTransport(httpx.BaseTransport):
        """OPTIONS advertises a DAV surface; PROPFIND returns a configurable status. Records methods."""

        def __init__(self, propfind_status=207):
            self.propfind_status = propfind_status
            self.methods: list[str] = []

        def handle_request(self, req):
            self.methods.append(req.method)
            if req.method == "OPTIONS":
                return httpx.Response(200, headers={
                    "allow": "GET,POST,OPTIONS,PROPFIND,MKCOL,MOVE,COPY,LOCK", "dav": "1,2"})
            if req.method == "PROPFIND":
                body = ('<?xml version="1.0"?><D:multistatus xmlns:D="DAV:"><D:response>'
                        "<D:href>/</D:href></D:response></D:multistatus>")
                return httpx.Response(self.propfind_status, text=body)
            return httpx.Response(200)

    def test_webdav_propfind_confirmed_under_exploit(self):
        # --exploit + a DAV header + a 207 PROPFIND → verified, upgraded to HIGH.
        from scanner.web.http_methods import run

        t = self._DavTransport(propfind_status=207)
        eng = self._eng(t)
        eng.exploit = True
        dav = [f for f in run(eng) if f.raw.get("webdav")][0]
        assert dav.severity == Severity.HIGH
        assert dav.title == "WebDAV Enabled (PROPFIND Confirmed)"
        assert dav.verified is True and dav.raw["propfind_verified"] is True
        assert dav.raw["propfind_status"] == 207
        assert "Depth" in str(dav.raw["evidence"])
        assert "PROPFIND" in t.methods  # the probe was actually sent

    def test_webdav_propfind_unconfirmed_stays_medium(self):
        # --exploit but PROPFIND is rejected (403) → stays MEDIUM, unverified.
        from scanner.web.http_methods import run

        t = self._DavTransport(propfind_status=403)
        eng = self._eng(t)
        eng.exploit = True
        dav = [f for f in run(eng) if f.raw.get("webdav")][0]
        assert dav.severity == Severity.MEDIUM
        assert dav.title == "WebDAV Enabled"
        assert dav.verified is False and dav.raw["propfind_verified"] is False
        assert dav.raw["propfind_status"] == 403

    def test_webdav_propfind_not_sent_without_exploit(self):
        # Default run (no --exploit): the DAV finding stays MEDIUM and no PROPFIND is sent.
        from scanner.web.http_methods import run

        t = self._DavTransport(propfind_status=207)
        dav = [f for f in run(self._eng(t)) if f.raw.get("webdav")][0]
        assert dav.severity == Severity.MEDIUM and dav.title == "WebDAV Enabled"
        assert "propfind_verified" not in dav.raw
        assert "PROPFIND" not in t.methods

    def test_webdav_propfind_skipped_in_passive(self):
        # Even with --exploit, passive profile never sends the active PROPFIND probe.
        from scanner.web.http_methods import run

        t = self._DavTransport(propfind_status=207)
        eng = self._eng(t, profile="passive")
        eng.exploit = True
        dav = [f for f in run(eng) if f.raw.get("webdav")][0]
        assert dav.severity == Severity.MEDIUM
        assert "PROPFIND" not in t.methods

    def test_webdav_propfind_not_attempted_for_low_finding(self):
        # WebDAV verbs advertised with no DAV header → LOW; the gated PROPFIND is not attempted.
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.methods: list[str] = []

            def handle_request(self, req):
                self.methods.append(req.method)
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,OPTIONS,PROPFIND"})
                return httpx.Response(200)

        t = _T()
        eng = self._eng(t)
        eng.exploit = True
        dav = [f for f in run(eng) if f.raw.get("webdav")][0]
        assert dav.severity == Severity.LOW and dav.title == "WebDAV Methods Advertised"
        assert "PROPFIND" not in t.methods

    class _DavListingTransport(httpx.BaseTransport):
        """DAV surface whose PROPFIND 207 body enumerates several child <response> entries."""

        def __init__(self, n_responses=3, prefix="D:"):
            self.n_responses = n_responses
            self.prefix = prefix
            self.methods: list[str] = []

        def handle_request(self, req):
            self.methods.append(req.method)
            if req.method == "OPTIONS":
                return httpx.Response(200, headers={
                    "allow": "GET,POST,OPTIONS,PROPFIND,MKCOL,MOVE,COPY,LOCK", "dav": "1,2"})
            if req.method == "PROPFIND":
                p = self.prefix
                items = "".join(
                    f"<{p}response><{p}href>/child{i}</{p}href></{p}response>"
                    for i in range(self.n_responses))
                body = f'<?xml version="1.0"?><{p}multistatus xmlns:D="DAV:">{items}</{p}multistatus>'
                return httpx.Response(207, text=body)
            return httpx.Response(200)

    def test_webdav_propfind_directory_listing_disclosed(self):
        # A confirmed PROPFIND whose 207 body lists multiple resources → LOW directory-listing note.
        from scanner.web.http_methods import run

        t = self._DavListingTransport(n_responses=4)
        eng = self._eng(t)
        eng.exploit = True
        findings = run(eng)
        dav = [f for f in findings if f.title == "WebDAV Enabled (PROPFIND Confirmed)"][0]
        assert dav.raw["propfind_responses"] == 4
        listing = [f for f in findings if f.title == "WebDAV Directory Listing Disclosed"]
        assert len(listing) == 1
        assert listing[0].severity == Severity.LOW
        assert listing[0].raw["propfind_responses"] == 4
        assert listing[0].verified is True

    def test_webdav_propfind_namespace_prefix_counted(self):
        # The <response> count is prefix-agnostic (e.g. a `lp1:` prefix is still matched).
        from scanner.web.http_methods import run

        t = self._DavListingTransport(n_responses=3, prefix="lp1:")
        eng = self._eng(t)
        eng.exploit = True
        findings = run(eng)
        listing = [f for f in findings if f.title == "WebDAV Directory Listing Disclosed"]
        assert len(listing) == 1 and listing[0].raw["propfind_responses"] == 3

    def test_webdav_propfind_single_response_no_listing(self):
        # A well-behaved Depth:0 PROPFIND (one <response>) → no directory-listing finding.
        from scanner.web.http_methods import run

        t = self._DavTransport(propfind_status=207)  # single-<response> body
        eng = self._eng(t)
        eng.exploit = True
        findings = run(eng)
        assert not any(f.title == "WebDAV Directory Listing Disclosed" for f in findings)
        dav = [f for f in findings if f.raw.get("webdav")][0]
        assert dav.raw["propfind_responses"] == 1

    def test_webdav_propfind_listing_not_without_exploit(self):
        # No --exploit → PROPFIND never sent, so no directory-listing finding either.
        from scanner.web.http_methods import run

        t = self._DavListingTransport(n_responses=5)
        findings = run(self._eng(t))
        assert not any(f.title == "WebDAV Directory Listing Disclosed" for f in findings)
        assert "PROPFIND" not in t.methods

    def test_passive_profile_skips_put_upload(self):
        from scanner.web.http_methods import run

        calls = {"put": 0}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,PUT,OPTIONS"})
                if req.method == "PUT":
                    calls["put"] += 1
                    return httpx.Response(201)
                return httpx.Response(200)

        findings = run(self._eng(_T(), profile="passive"))
        assert calls["put"] == 0  # no active write in passive mode
        put = [f for f in findings if f.raw.get("method") == "PUT"]
        assert put and put[0].severity == Severity.LOW and put[0].raw["confidence"] == "low"

    def test_no_dangerous_methods_is_info(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,POST,HEAD,OPTIONS"})
                if req.method == "PUT":
                    return httpx.Response(405)
                if req.method == "TRACE":
                    return httpx.Response(405)
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        assert not [f for f in findings if f.severity in (Severity.HIGH, Severity.CRITICAL, Severity.MEDIUM)]

    def test_delete_rejected_on_probe_is_downgraded(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,DELETE,OPTIONS"})
                if req.method == "DELETE":
                    return httpx.Response(405)  # advertised declaratively, not actually handled
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        delete = [f for f in findings if f.raw.get("method") == "DELETE"]
        assert delete and delete[0].severity == Severity.LOW
        assert "Rejected on Test" in delete[0].title

    def test_delete_routed_on_probe_stays_medium(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,DELETE,OPTIONS"})
                if req.method == "DELETE":
                    return httpx.Response(404)  # non-existent path, but DELETE is routed
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        delete = [f for f in findings if f.raw.get("method") == "DELETE"]
        assert delete and delete[0].severity == Severity.MEDIUM
        assert delete[0].raw.get("probe_routed") is True

    def test_patch_rejected_on_probe_is_info(self):
        from scanner.web.http_methods import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,PATCH,OPTIONS"})
                if req.method == "PATCH":
                    return httpx.Response(501)
                return httpx.Response(200)

        findings = run(self._eng(_T()))
        patch = [f for f in findings if f.raw.get("method") == "PATCH"]
        assert patch and patch[0].severity == Severity.INFO
        assert "Rejected on Test" in patch[0].title

    def test_delete_patch_not_probed_in_passive_mode(self):
        from scanner.web.http_methods import run

        calls = {"delete": 0, "patch": 0}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.method == "OPTIONS":
                    return httpx.Response(200, headers={"allow": "GET,DELETE,PATCH,OPTIONS"})
                if req.method == "DELETE":
                    calls["delete"] += 1
                    return httpx.Response(405)
                if req.method == "PATCH":
                    calls["patch"] += 1
                    return httpx.Response(405)
                return httpx.Response(200)

        findings = run(self._eng(_T(), profile="passive"))
        assert calls == {"delete": 0, "patch": 0}  # no active probe in passive mode
        delete = [f for f in findings if f.raw.get("method") == "DELETE"]
        assert delete and delete[0].severity == Severity.MEDIUM


class TestBrokenLinks:
    def _eng(self, base_url, internal, transport):
        from unittest.mock import MagicMock

        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(internal_links=set(internal)))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_404_is_broken_low(self, base_url):
        from scanner.web.broken_links import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404 if req.url.path == "/gone" else 200)

        eng = self._eng(base_url, [f"{base_url}/gone", f"{base_url}/ok"], _T())
        findings = run(eng)
        broken = [f for f in findings if f.raw.get("kind") == "broken"]
        assert broken and broken[0].severity == Severity.LOW and broken[0].raw["status_code"] == 404

    def test_many_403_collapse_to_waf_advisory(self, base_url):

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(403)  # WAF blocks everything

        links = [f"{base_url}/p{i}" for i in range(6)]
        findings = self._run(base_url, links, _T())
        assert len(findings) == 1
        assert "waf" in findings[0].title.lower() or "blocked" in findings[0].title.lower()
        assert findings[0].severity == Severity.INFO
        assert not [f for f in findings if f.raw.get("kind") == "broken"]

    def test_few_403_reported_individually(self, base_url):

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(403 if req.url.path == "/secret" else 200)

        findings = self._run(base_url, [f"{base_url}/secret", f"{base_url}/ok"], _T())
        restricted = [f for f in findings if f.raw.get("kind") == "restricted"]
        assert restricted and "restricted" in restricted[0].title.lower()

    def test_5xx_is_server_error_info(self, base_url):

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(503 if req.url.path == "/down" else 200)

        findings = self._run(base_url, [f"{base_url}/down"], _T())
        srv = [f for f in findings if f.raw.get("kind") == "server_error"]
        assert srv and srv[0].severity == Severity.INFO

    def _run(self, base_url, links, transport):
        from scanner.web.broken_links import run

        return run(self._eng(base_url, links, transport))


class TestPortScan:
    def test_open_db_port_is_high(self, base_url, monkeypatch):
        from scanner.recon import port_scan

        monkeypatch.setattr(port_scan, "_resolve", lambda host: "203.0.113.5")
        monkeypatch.setattr(port_scan, "_is_accept_all", lambda ip, timeout=1.5: False)
        # MySQL (3306) open with a banner, HTTPS (443) open, everything else closed
        monkeypatch.setattr(
            port_scan,
            "_probe_port",
            lambda ip, port, timeout=1.5: (
                (True, "5.7.40-MySQL") if port == 3306 else (True, "") if port == 443 else (False, "")
            ),
        )

        findings = port_scan.run(ScanEngine(base_url, rate_delay=0))
        mysql = [f for f in findings if f.raw.get("port") == 3306]
        https = [f for f in findings if f.raw.get("port") == 443]
        assert mysql and mysql[0].severity == Severity.HIGH
        assert mysql[0].raw["banner"] == "5.7.40-MySQL"
        assert https and https[0].severity == Severity.INFO

    def test_accept_all_host_collapses(self, base_url, monkeypatch):
        from scanner.recon import port_scan

        monkeypatch.setattr(port_scan, "_resolve", lambda host: "45.223.20.44")
        monkeypatch.setattr(port_scan, "_is_accept_all", lambda ip, timeout=1.5: True)
        # Even if probes would say "open", accept-all must short-circuit.
        monkeypatch.setattr(port_scan, "_probe_port", lambda ip, port, timeout=1.5: (True, ""))

        findings = port_scan.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1
        assert findings[0].raw.get("accept_all") is True
        assert findings[0].severity == Severity.INFO

    def test_no_open_ports_is_info(self, base_url, monkeypatch):
        from scanner.recon import port_scan

        monkeypatch.setattr(port_scan, "_resolve", lambda host: "203.0.113.5")
        monkeypatch.setattr(port_scan, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(port_scan, "_probe_port", lambda ip, port, timeout=1.5: (False, ""))

        findings = port_scan.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_resolution_failure_is_info(self, base_url, monkeypatch):
        from scanner.recon import port_scan

        monkeypatch.setattr(port_scan, "_resolve", lambda host: None)
        findings = port_scan.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1 and "resolution failed" in findings[0].title.lower()

    def test_resolve_helper(self, monkeypatch):
        from scanner.recon import port_scan

        monkeypatch.setattr(port_scan.socket, "gethostbyname", lambda h: "203.0.113.9")
        assert port_scan._resolve("example.com") == "203.0.113.9"

        def boom(h):
            raise OSError("no host")

        monkeypatch.setattr(port_scan.socket, "gethostbyname", boom)
        assert port_scan._resolve("nope.invalid") is None

    @staticmethod
    def _patch_socket(monkeypatch, *, connect_rc, banner=b""):
        """Install a fake socket into port_scan whose connect/recv are scripted."""
        from scanner.recon import port_scan

        class _FakeSock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, _t):
                pass

            def connect_ex(self, _addr):
                return connect_rc

            def recv(self, _n):
                if banner is None:
                    raise OSError("reset")
                return banner

        monkeypatch.setattr(port_scan.socket, "socket", lambda *a, **k: _FakeSock())

    def test_probe_port_open_with_banner(self, monkeypatch):
        from scanner.recon import port_scan

        self._patch_socket(monkeypatch, connect_rc=0, banner=b"SSH-2.0-OpenSSH_9.6\r\nextra")
        is_open, banner = port_scan._probe_port("1.2.3.4", 22)
        assert is_open and banner == "SSH-2.0-OpenSSH_9.6"

    def test_probe_port_open_no_banner(self, monkeypatch):
        from scanner.recon import port_scan

        self._patch_socket(monkeypatch, connect_rc=0, banner=None)  # recv raises → no banner
        is_open, banner = port_scan._probe_port("1.2.3.4", 80)
        assert is_open and banner == ""

    def test_probe_port_closed(self, monkeypatch):
        from scanner.recon import port_scan

        self._patch_socket(monkeypatch, connect_rc=111)  # ECONNREFUSED
        assert port_scan._probe_port("1.2.3.4", 3306) == (False, "")

    def test_probe_port_socket_error(self, monkeypatch):
        from scanner.recon import port_scan

        def boom(*a, **k):
            raise OSError("socket creation failed")

        monkeypatch.setattr(port_scan.socket, "socket", boom)
        assert port_scan._probe_port("1.2.3.4", 443) == (False, "")

    def test_is_accept_all_true_and_false(self, monkeypatch):
        from scanner.recon import port_scan

        # Every probe "open" → well above threshold → accept-all host.
        monkeypatch.setattr(port_scan, "_probe_port", lambda ip, port, timeout=1.5: (True, ""))
        assert port_scan._is_accept_all("1.2.3.4") is True

        # Every probe closed → not accept-all.
        monkeypatch.setattr(port_scan, "_probe_port", lambda ip, port, timeout=1.5: (False, ""))
        assert port_scan._is_accept_all("1.2.3.4") is False


class TestSubdomainScan:
    def _patch(self, monkeypatch, labels, resolve, crtsh=None, fetch=None, cname=None):
        from scanner.web import subdomain_scan

        monkeypatch.setattr(subdomain_scan, "_load_labels", lambda: labels)
        monkeypatch.setattr(subdomain_scan, "_resolve", resolve)
        monkeypatch.setattr(subdomain_scan, "_crtsh", crtsh or (lambda d, proxy=None: set()))
        monkeypatch.setattr(subdomain_scan, "_fetch_body", fetch or (lambda eng, host: None))
        monkeypatch.setattr(subdomain_scan, "_cname_targets", cname or (lambda host: set()))
        monkeypatch.setattr(subdomain_scan, "_missing_name", lambda host: host)
        return subdomain_scan

    def test_sensitive_subdomain_flagged(self, monkeypatch):
        def fake_resolve(host):
            return {"203.0.113.10"} if host.startswith(("www.", "staging.", "blog.")) else None

        mod = self._patch(monkeypatch, ["www", "staging", "blog"], fake_resolve)
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        assert any(f.title.startswith("Subdomains Discovered") for f in findings)
        assert any(f.severity == Severity.LOW and "staging" in f.raw.get("subdomain", "") for f in findings)

    def test_wildcard_dns_suppresses_false_positives(self, monkeypatch):
        mod = self._patch(monkeypatch, ["a", "b", "c"], lambda host: {"203.0.113.99"})
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        assert len(findings) == 1 and "none found" in findings[0].title.lower()

    def test_rotating_wildcard_suppressed(self, monkeypatch):
        """A CDN wildcard that rotates IPs must still suppress guessed labels (no false sensitives)."""
        import threading

        calls = {"n": 0}
        lock = threading.Lock()

        def fake_resolve(host):
            with lock:
                i = calls["n"]
                calls["n"] += 1
            # First 3 calls are the wildcard probes; alternate the two rotating IPs so the union
            # covers both. Everything afterwards lands on one of them -> must be suppressed.
            return {"1.1.1.1"} if i % 2 == 0 else {"2.2.2.2"}

        mod = self._patch(monkeypatch, ["dev", "admin"], fake_resolve)
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        assert not any(f.severity == Severity.LOW for f in findings)
        assert len(findings) == 1 and "none found" in findings[0].title.lower()

    def test_crtsh_passive_discovery(self, monkeypatch):
        def fake_resolve(host):
            return {"203.0.113.5"} if host in ("www.example.com", "api.example.com") else None

        mod = self._patch(monkeypatch, ["www"], fake_resolve, crtsh=lambda d, proxy=None: {"api.example.com"})
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        disc = [f for f in findings if f.title.startswith("Subdomains Discovered")]
        assert disc and "api.example.com" in disc[0].raw["subdomains"]

    def test_subdomain_takeover_detected(self, monkeypatch):
        """Fingerprint + DNS pointing at the service (CNAME → *.amazonaws.com) → High takeover."""

        def fake_resolve(host):
            return {"203.0.113.7"} if host == "shop.example.com" else None

        mod = self._patch(
            monkeypatch,
            ["shop"],
            fake_resolve,
            fetch=lambda eng, host: "<html>NoSuchBucket</html>",
            cname=lambda host: {"shop.example.com.s3.amazonaws.com"} if host == "shop.example.com" else set(),
        )
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        takeover = [f for f in findings if "takeover" in f.title.lower()]
        assert takeover and takeover[0].severity == Severity.HIGH
        assert takeover[0].raw["service"] == "AWS S3"
        assert takeover[0].raw.get("evidence")

    def test_generic_404_without_dns_correlation_is_not_takeover(self, monkeypatch):
        """An App Engine *.appspot.com 404 (the apac.appspot.com false positive) must NOT be flagged:
        the page carries a generic 'not found on this server' string but DNS points at Google, not Unbounce."""

        def fake_resolve(host):
            return {"142.250.75.116"} if host.startswith("apac.") else None

        mod = self._patch(
            monkeypatch,
            ["apac"],
            fake_resolve,
            fetch=lambda eng, host: "<h1>Error: Not Found</h1>The requested URL was not found on this server.",
            cname=lambda host: set(),
        )  # resolves to Google A records, no service CNAME
        findings = mod.run(ScanEngine("https://appspot.com", rate_delay=0))
        assert not any("takeover" in f.title.lower() for f in findings)

    def test_takeover_requires_dns_correlation_unbounce(self, monkeypatch):
        """A real dangling Unbounce sub (CNAME → *.unbouncepages.com + its 404) IS reported — but Medium,
        because the fingerprint is a generic 404 (verify-manually rather than High)."""

        def fake_resolve(host):
            return {"1.2.3.4"} if host.startswith("promo.") else None

        mod = self._patch(
            monkeypatch,
            ["promo"],
            fake_resolve,
            fetch=lambda eng, host: "The requested URL was not found on this server.",
            cname=lambda host: {"abc123.unbouncepages.com"} if host.startswith("promo.") else set(),
        )
        findings = mod.run(ScanEngine("https://victim.com", rate_delay=0))
        takeover = [f for f in findings if "takeover" in f.title.lower()]
        assert takeover and takeover[0].raw["service"] == "Unbounce"
        assert takeover[0].severity == Severity.MEDIUM  # generic fingerprint → verify, not High
        assert takeover[0].raw.get("evidence")

    @pytest.mark.parametrize("host", ["10.0.0.5", "localhost", "github.io", "co.uk"])
    def test_never_enumerates_what_the_target_does_not_own(self, monkeypatch, host):
        mod = self._patch(monkeypatch, ["www"], lambda h: pytest.fail(f"resolved {h}"))
        findings = mod.run(ScanEngine(f"https://{host}", rate_delay=0))
        assert [f.title for f in findings] == ["Subdomain Scan Skipped"]

    @pytest.mark.parametrize(
        ("host", "expected"),
        [("www.example.co.uk", "admin.example.co.uk"), ("app.github.io", "admin.app.github.io")],
    )
    def test_enumerates_under_the_registrable_domain(self, monkeypatch, host, expected):
        looked_up = []
        mod = self._patch(monkeypatch, ["admin"], looked_up.append)
        mod.run(ScanEngine(f"https://{host}", rate_delay=0))
        assert expected in looked_up
        assert all(name.endswith(expected.removeprefix("admin")) for name in looked_up)

    def test_correlates_cname_and_ip(self):
        from scanner.web.subdomain_scan import _SERVICES, _correlates

        s3 = next(s for s in _SERVICES if s.name == "AWS S3")
        gh = next(s for s in _SERVICES if s.name == "GitHub Pages")
        # CNAME suffix match proves DNS points at the service.
        assert _correlates(s3, {"bucket.s3.amazonaws.com"}, set()) == "bucket.s3.amazonaws.com"
        # IP-range match (GitHub Pages' published A records) correlates without any CNAME.
        assert _correlates(gh, set(), {"185.199.108.153"}) == "185.199.108.153"
        # No correlation: unrelated CNAME and IP → None (this is the FP guard).
        assert _correlates(s3, {"something.cloudfront.net"}, {"9.9.9.9"}) is None

    def test_detect_takeover_requires_fingerprint_and_dns(self):
        from scanner.web.subdomain_scan import _detect_takeover

        body = "<html>NoSuchBucket</html>"
        s3_cname = {"x.s3.amazonaws.com"}
        # Both present → detected.
        hit = _detect_takeover(body, s3_cname, set())
        assert hit and hit[0].name == "AWS S3" and hit[1] == "nosuchbucket"
        # Fingerprint but no DNS correlation → ignored.
        assert _detect_takeover(body, set(), set()) is None
        # DNS correlation but no unclaimed fingerprint → ignored.
        assert _detect_takeover("<html>a normal live site</html>", s3_cname, set()) is None

    def test_new_fingerprint_breadth_services(self):
        # The 2026-12-20 EdOverflow-sourced additions each detect only with BOTH a correlated CNAME
        # AND their verbatim body fingerprint — the same FP-guard discipline as the originals.
        from scanner.web.subdomain_scan import _SERVICES, _detect_takeover

        cases = [
            ("HatenaBlog", "x.hatenablog.com", "<h1>404 Blog is not found</h1>"),
            ("JetBrains YouTrack", "x.youtrack.cloud",
             "<p>example is not a registered InCloud YouTrack</p>"),
            ("Readme.io", "x.readme.io",
             "The creators of this project are still working on making everything perfect!"),
            ("Uberflip", "sub.read.uberflip.com", "The URL you've accessed does not provide a hub."),
        ]
        names = {s.name for s in _SERVICES}
        for svc_name, cname, body in cases:
            assert svc_name in names, f"{svc_name} not registered"
            hit = _detect_takeover(body, {cname}, set())
            assert hit and hit[0].name == svc_name, f"{svc_name} not detected on correlated CNAME"
            # Fingerprint without DNS correlation stays an FP-guarded non-match.
            assert _detect_takeover(body, set(), set()) is None
            # Correlated CNAME but a live/benign body → no takeover.
            assert _detect_takeover("<html>live site</html>", {cname}, set()) is None

    def test_github_pages_takeover_via_ip_correlation(self, monkeypatch):
        """DNS correlation can be by IP range, not just CNAME: a GitHub Pages A-record + its
        unclaimed fingerprint is a High takeover even with no service CNAME."""

        def fake_resolve(host):
            return {"185.199.108.153"} if host.startswith("docs.") else None

        mod = self._patch(
            monkeypatch,
            ["docs"],
            fake_resolve,
            fetch=lambda eng, host: "<html>There isn't a GitHub Pages site here.</html>",
            cname=lambda host: set(),  # no CNAME — correlation must come from the IP
        )
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        takeover = [f for f in findings if "takeover" in f.title.lower()]
        assert takeover and takeover[0].raw["service"] == "GitHub Pages"
        assert takeover[0].severity == Severity.HIGH

    def test_fetch_body_falls_back_https_to_http(self, base_url):
        from scanner.web import subdomain_scan

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.scheme == "https":
                    raise httpx.ConnectError("no tls")
                return httpx.Response(200, text="plain-http-body")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert subdomain_scan._fetch_body(eng, "sub.example.com") == "plain-http-body"


class TestDirListing:
    def test_open_listing_is_high(self, base_url, monkeypatch):
        from scanner.web import dir_listing

        monkeypatch.setattr(dir_listing, "_candidates", lambda eng: ["/uploads/"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/uploads/":
                    return httpx.Response(
                        200, text="<html><title>Index of /uploads</title><a href='secret.zip'>secret.zip</a></html>"
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = dir_listing.run(eng)
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and "secret.zip" in high[0].raw.get("entries", [])

    def test_no_listing_is_info(self, base_url, monkeypatch):
        from scanner.web import dir_listing

        monkeypatch.setattr(dir_listing, "_candidates", lambda eng: ["/uploads/"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>normal page</html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = dir_listing.run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_dirs_from_path(self):
        from scanner.web.dir_listing import _dirs_from_path

        assert _dirs_from_path("/a/b/c/file.txt") == ["/a/", "/a/b/", "/a/b/c/"]
        assert _dirs_from_path("/a/b/") == ["/a/", "/a/b/"]
        assert _dirs_from_path("/") == []
        assert _dirs_from_path("/file.php") == []  # a bare filename yields no directory

    def test_candidates_includes_crawl_dirs_and_common(self, base_url):
        from unittest.mock import MagicMock

        from scanner.crawler import CrawlResult
        from scanner.web import dir_listing

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            internal_links={f"{base_url}/app/data/x.json"}, pages={f"{base_url}/media/pic.png": ""}))
        cands = dir_listing._candidates(eng)
        assert "/app/" in cands and "/app/data/" in cands  # parent dirs of a crawled URL
        assert "/media/" in cands                            # parent dir of a crawled page
        assert "/uploads/" in cands                          # a curated common dir
        assert len(cands) <= dir_listing._MAX_CANDIDATES

    def test_candidates_crawl_exception_falls_back_to_common(self, base_url):
        from unittest.mock import MagicMock

        from scanner.web import dir_listing

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(side_effect=RuntimeError("no crawl"))
        cands = dir_listing._candidates(eng)
        assert "/uploads/" in cands and "/backup/" in cands  # still the curated set

    def test_listing_entries_regex_fallback_and_parent_filter(self):
        from scanner.web.dir_listing import _listing_entries

        html = "<a href='a'>Parent Directory</a><a href='b'>real.txt</a><a href='c'>..</a>"
        entries = _listing_entries(html)
        assert "real.txt" in entries
        assert "Parent Directory" not in entries and ".." not in entries

    def test_iis_marker_detected(self, base_url, monkeypatch):
        from scanner.web import dir_listing

        monkeypatch.setattr(dir_listing, "_candidates", lambda eng: ["/files/"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<pre>[To Parent Directory]<br>report.doc</pre>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        high = [f for f in dir_listing.run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["path"] == "/files/"

    def test_non_200_and_http_error_not_flagged(self, base_url, monkeypatch):
        from scanner.web import dir_listing

        monkeypatch.setattr(dir_listing, "_candidates", lambda eng: ["/forbidden/", "/broken/"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/broken/":
                    raise httpx.ConnectError("boom")
                return httpx.Response(403, text="<title>Index of /forbidden</title>")  # markers but 403

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = dir_listing.run(eng)
        # A 403 (even with markers) and a network error must not produce a listing finding.
        assert len(findings) == 1 and findings[0].severity == Severity.INFO


class TestBackupFiles:
    def test_zip_archive_is_critical(self, base_url, monkeypatch):
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    return httpx.Response(
                        200, content=b"PK\x03\x04rest-of-zip", headers={"content-type": "application/zip"}
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = backup_files.run(eng)
        assert any(f.severity == Severity.CRITICAL and f.raw["path"] == "/backup.zip" for f in findings)

    def test_sqlite_db_backup_is_critical(self, base_url, monkeypatch):
        """A downloadable .sqlite3 database (SQLite magic bytes) is a confirmed CRITICAL leak."""
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/database.sqlite3"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/database.sqlite3":
                    return httpx.Response(
                        200,
                        content=b"SQLite format 3\x00rest-of-db",
                        headers={"content-type": "application/octet-stream"},
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = backup_files.run(eng)
        f = [x for x in findings if x.raw.get("path") == "/database.sqlite3"]
        assert f and f[0].severity == Severity.CRITICAL and "SQLite" in f[0].raw["type"]

    def test_html_soft404_not_flagged(self, base_url, monkeypatch):
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(
                    200, text="<!doctype html><html>not found</html>", headers={"content-type": "text/html"}
                )

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = backup_files.run(eng)
        assert not [f for f in findings if f.severity == Severity.CRITICAL]

    def test_image_response_not_flagged(self, base_url, monkeypatch):
        """An image served for a backup path (asset / soft-404) must not be flagged as a backup."""
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    return httpx.Response(
                        200, content=b"\x89PNG\r\n\x1a\nnotazip", headers={"content-type": "image/png"}
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]

    def test_confirm_classifies_content(self):
        from scanner.web.backup_files import _confirm

        assert _confirm(b"<!doctype html><html>", "text/html")[0] is False
        assert _confirm(b"<html>", "")[0] is False               # sniffed HTML, no content-type
        assert _confirm(b"\x1f\x8bgz", "application/octet-stream") == (True, "gzip archive")
        assert _confirm(b"\x89PNG", "image/png")[0] is False       # asset, not a backup
        assert _confirm(b"body{}", "text/css")[0] is False
        assert _confirm(b"var x=1", "application/javascript")[0] is False
        assert _confirm(b"<?php $db='x';", "text/plain") == (True, "source/text backup")
        assert _confirm(b"\x00\x01\x02", "application/octet-stream") == (True, "binary file")

    def test_candidates_cover_host_common_and_crawl_backups(self, base_url):
        from unittest.mock import MagicMock

        from scanner.crawler import CrawlResult
        from scanner.web import backup_files

        eng = ScanEngine("http://example.com", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            internal_links={"http://example.com/app/config.php"}))
        cands = backup_files._candidates(eng)
        assert "/example.zip" in cands                 # hostname base-name archive
        assert "/backup.zip" in cands                  # common base archive
        assert "/app/config.php~" in cands             # editor backup of a crawled file
        assert "/app/config.php.bak" in cands          # .bak source backup
        assert "/app/.config.php.swp" in cands         # vim swap file

    def test_candidates_crawl_exception_still_returns_host_names(self):
        from unittest.mock import MagicMock

        from scanner.web import backup_files

        eng = ScanEngine("http://example.com", rate_delay=0)
        eng.get_crawl = MagicMock(side_effect=RuntimeError("no crawl"))
        cands = backup_files._candidates(eng)
        assert "/backup.zip" in cands and "/example.zip" in cands

    def test_blanket_403_reports_good_hardening(self, base_url):
        from scanner.web import backup_files

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(403, text="forbidden")  # even the random baseline .zip → 403

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = backup_files.run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "Deny Rule" in findings[0].title

    def test_catch_all_suppresses_identical_and_similar_bodies(self, base_url, monkeypatch):
        # A site that serves the SAME 200 body for every path (soft-404 catch-all) must not
        # false-positive: an identical digest and a length-similar body are both suppressed.
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])
        soft404 = b"PK\x03\x04" + b"A" * 200  # looks like a zip, but it's the catch-all body

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, content=soft404,
                                      headers={"content-type": "application/octet-stream"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        # Baseline (random .zip) returns soft404 → catch_all; candidate returns the identical body → suppressed.
        assert not [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]

    def test_catch_all_still_flags_a_genuinely_different_archive(self, base_url, monkeypatch):
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    # A real, distinct archive (different digest AND length from the catch-all body).
                    return httpx.Response(200, content=b"PK\x03\x04" + b"realsecretsdump" * 50,
                                          headers={"content-type": "application/zip"})
                return httpx.Response(200, content=b"PK\x03\x04catchall",   # baseline catch-all
                                      headers={"content-type": "application/octet-stream"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        crit = [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["path"] == "/backup.zip"

    def test_empty_and_non_200_not_flagged(self, base_url, monkeypatch):
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/a.zip", "/b.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/a.zip":
                    return httpx.Response(200, content=b"")       # empty body
                if request.url.path == "/b.zip":
                    return httpx.Response(404, content=b"PK\x03\x04")  # not 200
                return httpx.Response(404, text="nf")             # baseline random .zip

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]

    def test_catch_all_length_similarity_suppressed(self, base_url, monkeypatch):
        # Different digest but near-identical length to the catch-all body → suppressed (length guard).
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    return httpx.Response(200, content=b"PK\x03\x04" + b"B" * 200,
                                          headers={"content-type": "application/octet-stream"})
                return httpx.Response(200, content=b"PK\x03\x04" + b"A" * 200,  # baseline, same length
                                      headers={"content-type": "application/octet-stream"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]

    def test_probe_network_error_is_swallowed(self, base_url, monkeypatch):
        from scanner.web import backup_files

        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    raise httpx.ConnectError("boom")
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = backup_files.run(eng)  # must not raise
        assert len(findings) == 1 and findings[0].severity == Severity.INFO


class TestScreenshot:
    def test_capture_success(self, base_url, monkeypatch):
        from scanner import browser
        from scanner.web import screenshot

        monkeypatch.setattr(browser, "ensure_chromium", lambda: True)
        monkeypatch.setattr(screenshot, "_capture", lambda eng, path: None)

        findings = screenshot.run(ScanEngine(base_url, rate_delay=0))
        assert findings[0].severity == Severity.INFO and "captured" in findings[0].title.lower()

    def test_capture_failure_is_graceful(self, base_url, monkeypatch):
        from scanner import browser
        from scanner.web import screenshot

        monkeypatch.setattr(browser, "ensure_chromium", lambda: True)

        def boom(eng, path):
            raise RuntimeError("page navigation timed out")

        monkeypatch.setattr(screenshot, "_capture", boom)
        findings = screenshot.run(ScanEngine(base_url, rate_delay=0))
        assert findings[0].severity == Severity.INFO and "not captured" in findings[0].title.lower()

    def test_browser_unavailable_is_graceful(self, base_url, monkeypatch):
        """If the browser can't be installed, the scan still continues with a clear note."""
        from scanner import browser
        from scanner.web import screenshot

        monkeypatch.setattr(browser, "ensure_chromium", lambda: False)

        findings = screenshot.run(ScanEngine(base_url, rate_delay=0))
        assert findings[0].severity == Severity.INFO
        assert "playwright install" in findings[0].description.lower()
        assert "antivirus" in findings[0].description.lower()

    def test_autoinstall_runs_once_when_missing(self, monkeypatch, tmp_path):
        """ensure_chromium installs once when the binary is missing, then re-checks."""
        from scanner import browser

        browser._install_attempted = False
        missing = str(tmp_path / "nope.exe")
        present = str(tmp_path / "ok.exe")
        (tmp_path / "ok.exe").write_text("x")
        calls = {"install": 0, "path": 0}

        def fake_path():
            calls["path"] += 1
            # First call (pre-install) → missing; after install → present
            return missing if calls["install"] == 0 else present

        def fake_install(*a, **k):
            calls["install"] += 1

        monkeypatch.setattr(browser, "_browser_path", fake_path)
        monkeypatch.setattr(browser.subprocess, "run", fake_install)
        assert browser.ensure_chromium() is True
        assert calls["install"] == 1


class TestNmapScan:
    def test_parse_open_ports_and_os(self):
        from scanner.integrations import nmap_scan

        ports, os_guess = nmap_scan._parse(_NMAP_XML)
        by_port = {p[0]: p for p in ports}
        assert set(by_port) == {22, 6379}  # the closed 443 is excluded
        assert by_port[22][2] == "ssh" and "OpenSSH" in by_port[22][3]
        assert os_guess == "Linux 5.4"

    def test_missing_nmap_is_graceful_info(self, monkeypatch):
        from scanner.integrations import nmap_scan

        monkeypatch.setattr(nmap_scan, "which", lambda *a: None)
        findings = nmap_scan.run(ScanEngine("http://host.test", rate_delay=0))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "not installed" in findings[0].title.lower()

    def test_safe_mode_skips(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.integrations import nmap_scan

        findings = nmap_scan.run(ScanEngine("http://host.test", rate_delay=SAFE_MODE_RATE_DELAY))
        assert findings[0].severity == Severity.INFO and "safe mode" in findings[0].title.lower()

    def test_run_emits_severity_rated_findings(self, monkeypatch):
        from scanner.integrations import nmap_scan

        monkeypatch.setattr(nmap_scan, "which", lambda *a: "/usr/bin/nmap")
        monkeypatch.setattr(nmap_scan, "run_tool", lambda cmd, timeout: (0, _NMAP_XML, ""))
        findings = nmap_scan.run(ScanEngine("http://host.test", rate_delay=0))
        redis = [f for f in findings if f.raw.get("port") == 6379]
        ssh = [f for f in findings if f.raw.get("port") == 22]
        assert redis and redis[0].severity == Severity.HIGH and "6.0.16" in redis[0].title
        assert ssh and ssh[0].severity == Severity.LOW
        assert any("OS Fingerprint" in f.title for f in findings)
        assert redis[0].raw.get("evidence")


class TestGobusterScan:
    def test_parse_paths(self):
        from scanner.integrations import gobuster_scan

        paths = gobuster_scan._parse(_GOBUSTER_OUT)
        by = {p: (s, z) for p, s, z in paths}
        assert by["/admin"][0] == 301 and by["/images"] == (200, 1234)
        assert "/server-status" in by and len(paths) == 4

    def test_missing_gobuster_is_graceful_info(self, monkeypatch):
        from scanner.integrations import gobuster_scan

        monkeypatch.setattr(gobuster_scan, "which", lambda *a: None)
        findings = gobuster_scan.run(ScanEngine("http://t.test", rate_delay=0))
        assert len(findings) == 1 and "not installed" in findings[0].title.lower()

    def test_safe_mode_skips(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.integrations import gobuster_scan

        findings = gobuster_scan.run(ScanEngine("http://t.test", rate_delay=SAFE_MODE_RATE_DELAY))
        assert "safe mode" in findings[0].title.lower()

    def test_run_summarises_discovered_paths(self, monkeypatch):
        from scanner.integrations import gobuster_scan

        monkeypatch.setattr(gobuster_scan, "which", lambda *a: "/usr/bin/gobuster")
        monkeypatch.setattr(gobuster_scan, "run_tool", lambda cmd, timeout: (0, _GOBUSTER_OUT, ""))
        findings = gobuster_scan.run(ScanEngine("http://t.test", rate_delay=0))
        assert len(findings) == 1 and findings[0].raw["count"] == 4
        assert any(p["path"] == "/admin" for p in findings[0].raw["paths"])
        assert findings[0].raw.get("evidence")


class TestCrawlerRedirects:
    """Pages are recorded where they are served from, and other sites' content is left out."""

    @staticmethod
    def _crawl(routes, start="https://example.com", **kwargs):
        """routes: URL → html body, or ("redirect", location)."""
        from scanner.crawler import crawl

        def handle(request):
            route = routes.get(str(request.url))
            if route is None:
                return httpx.Response(404)
            if isinstance(route, tuple):
                return httpx.Response(302, headers={"location": route[1]})
            return httpx.Response(200, headers={"content-type": "text/html"}, text=route)

        eng = ScanEngine(start, rate_delay=0, **kwargs)
        eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
        return crawl(eng)

    def test_follows_the_site_to_its_canonical_host(self):
        result = self._crawl({
            "https://example.com": ("redirect", "https://www.example.com/"),
            "https://www.example.com/": '<a href="https://www.example.com/item?id=1">x</a>',
            "https://www.example.com/item?id=1": "item",
        })
        assert result.parametrised_urls == ["https://www.example.com/item?id=1"]
        assert "https://www.example.com/item?id=1" in result.pages
        assert not result.external_links

    def test_relative_links_resolve_against_the_landing_url(self):
        result = self._crawl({
            "https://example.com": '<a href="/docs">docs</a>',
            "https://example.com/docs": ("redirect", "/docs/"),
            "https://example.com/docs/": '<a href="intro?p=1">intro</a>',
        })
        assert result.parametrised_urls == ["https://example.com/docs/intro?p=1"]

    def test_another_sites_forms_are_never_collected(self):
        result = self._crawl({
            "https://example.com": '<a href="/partner">p</a>',
            "https://example.com/partner": ("redirect", "https://other.net/login"),
            "https://other.net/login": '<form action="/session"><input name="user"></form>',
        })
        assert result.forms == [] and list(result.pages) == ["https://example.com"]
        assert result.external_links == {"https://other.net/login"}

    def test_start_page_leaving_the_site_yields_nothing(self):
        result = self._crawl({
            "https://example.com": ("redirect", "https://parking.net/"),
            "https://parking.net/": "for sale",
        })
        assert not result.pages

    def test_page_reached_twice_is_recorded_once(self):
        result = self._crawl({
            "https://example.com": '<a href="/a">a</a><a href="/b">b</a>',
            "https://example.com/a": ("redirect", "/c"),
            "https://example.com/b": ("redirect", "/c"),
            "https://example.com/c": '<form><input name="q"></form>',
        })
        assert len(result.forms) == 1

    def test_redirect_into_a_disallowed_path_is_dropped(self):
        result = self._crawl({
            "https://example.com/robots.txt": "User-agent: *\nDisallow: /private",
            "https://example.com": '<a href="/a">a</a>',
            "https://example.com/a": ("redirect", "/private/x"),
            "https://example.com/private/x": "secret",
        })
        assert list(result.pages) == ["https://example.com"]


class TestCrawler:
    def _site(self, base_url: str) -> dict[str, httpx.Response]:
        return {
            base_url: _html(
                '<a href="/products?id=1">P</a><a href="/contact">C</a><a href="https://external.com/page">E</a>'
            ),
            f"{base_url}/products?id=1": _html('<a href="/products?id=2">P2</a>'),
            f"{base_url}/products?id=2": _html("end"),
            f"{base_url}/contact": _html(
                '<form action="/submit" method="post">'
                '<input name="email" type="email"><input name="msg"></form>'
                '<a href="mailto:info@acme-corp.com">mail</a> '
                'reach us at sales@acme-corp.com '
                '<img src="/logo@2x.png"> placeholder you@example.com'
            ),
        }

    def test_collects_params_forms_emails_links(self, engine_factory, base_url):
        from scanner.crawler import crawl

        eng = engine_factory(self._site(base_url))
        result = crawl(eng, max_depth=2, max_pages=50)

        # Parametrised URLs found at depth 0 AND depth 1
        assert f"{base_url}/products?id=1" in result.parametrised_urls
        assert f"{base_url}/products?id=2" in result.parametrised_urls
        # Form extracted from the contact page
        assert any(f.method == "post" and "msg" in f.fields for f in result.forms)
        # Both mailto and free-text emails captured
        assert "info@acme-corp.com" in result.emails
        assert "sales@acme-corp.com" in result.emails
        # Asset references and RFC-2606 placeholders are filtered out (not real exposures)
        assert "logo@2x.png" not in result.emails
        assert "you@example.com" not in result.emails
        # External link separated from internal ones
        assert "https://external.com/page" in result.external_links

    def test_email_filtering(self):
        from scanner.crawler import _is_real_email

        assert _is_real_email("info@acme-corp.com")
        assert _is_real_email("a.b+c@sub.example.io")
        assert not _is_real_email("logo@2x.png")  # retina asset reference
        assert not _is_real_email("sprite@3x.svg")
        assert not _is_real_email("app@bundle.min.js")
        assert not _is_real_email("you@example.com")  # RFC-2606 placeholder
        assert not _is_real_email("deadbeef@o12.ingest.sentry.io")  # Sentry DSN
        assert not _is_real_email("notanemail")

    def test_max_pages_is_respected(self, engine_factory, base_url):
        from scanner.crawler import crawl

        eng = engine_factory(self._site(base_url))
        result = crawl(eng, max_depth=2, max_pages=1)
        assert len(result.pages) == 1

    def test_robots_disallow_excludes_path(self, engine_factory, base_url):
        from scanner.crawler import crawl

        site = self._site(base_url)
        site[f"{base_url}/robots.txt"] = httpx.Response(200, text="User-agent: *\nDisallow: /products\n")
        eng = engine_factory(site)  # ignore_robots defaults to False
        result = crawl(eng, max_depth=2, max_pages=50)

        assert not any("/products" in u for u in result.parametrised_urls)
        assert not any("/products" in u for u in result.internal_links)

    def test_ignore_robots_includes_path(self, engine_factory, base_url):
        from scanner.crawler import crawl

        site = self._site(base_url)
        site[f"{base_url}/robots.txt"] = httpx.Response(200, text="User-agent: *\nDisallow: /products\n")
        eng = engine_factory(site)
        eng.ignore_robots = True
        result = crawl(eng, max_depth=2, max_pages=50)

        assert f"{base_url}/products?id=1" in result.parametrised_urls


class TestJsRecon:
    def test_leaked_aws_key_and_endpoints(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import js_recon

        base = "http://js.test"
        html = '<html><head><script src="/bundle.js"></script></head></html>'
        js = 'var cfg={awsKey:"AKIAZ7Q4RXBN2VWPL3KD"};fetch("/api/internal/users");axios.get("/admin/config");'

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/bundle.js":
                    return httpx.Response(200, text=js, headers={"content-type": "application/javascript"})
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={base: html}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = js_recon.run(eng)
        assert any(f.raw.get("type") == "AWS Access Key ID" and f.severity == Severity.CRITICAL for f in findings)
        # Secret is redacted, never shown in full.
        assert all("AKIAZ7Q4RXBN2VWPL3KD" not in f.description for f in findings)
        eps = next((f for f in findings if f.raw.get("endpoints")), None)
        assert eps and "/api/internal/users" in eps.raw["endpoints"]

    def test_endpoints_recovered_from_a_source_map(self):
        """A route that only appears in the un-minified code a source map carries is still mined."""
        from scanner.recon import js_recon
        from scanner.scripts import Script
        from scanner.source_maps import SourceFile, SourceMap

        eng = _FakeCrawlEngine({"http://js.test/": '<script src="/app.js"></script>'})
        eng.get_scripts = lambda: {"http://js.test/app.js": Script("http://js.test/app.js", "a(1)", "http://js.test/")}
        eng.get_source_maps = lambda: [SourceMap(
            "http://js.test/app.js.map", Script("http://js.test/app.js", "", "http://js.test/"),
            (SourceFile("src/api.ts", 'fetch("/api/internal/secret-route");'),))]
        eps = next(f for f in js_recon.run(eng) if f.raw.get("endpoints"))
        assert "/api/internal/secret-route" in eps.raw["endpoints"]

    def test_linked_paths_are_not_called_hidden(self):
        from scanner.recon import js_recon

        eng = _FakeCrawlEngine({"https://t/": 'x', "https://t/shop": """<script>
            fetch("/shop"); fetch("/cart/1", {method: "DELETE"});
            routes=[{path:"/login"},{path:"/backoffice/users"}]</script>"""})
        eng.get_crawl().internal_links.add("https://t/login/")
        calls, routes = js_recon.run(eng)
        assert calls.raw["requests"] == ["DELETE /cart/1"] and calls.raw["endpoints"] == ["/cart/1"]
        assert "https://t/shop" in calls.raw["evidence"][0]
        assert routes.title.startswith("Unlinked Application Routes") and routes.raw["count"] == 1

    def test_fields_the_server_must_not_trust(self):
        from scanner.recon import js_recon

        code = """n.post("/orders",{items:[{sku:a,unitPrice:b}],userId:c,note:d});
                  n.put("/me",{name:a,isAdmin:b,role:c});n.post("/login",{email:a,password:b,total_pages:c})"""
        eng = _FakeCrawlEngine({"https://t/me": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Sensitive Fields"))
        assert finding.title == "Sensitive Fields Sent by the Client (2 requests)"
        assert finding.severity.value == "info" and not finding.verified
        assert finding.cwe == "CWE-915" and finding.owasp.startswith("A08")
        assert [r["fields"] for r in finding.raw["requests"]] == [["isAdmin", "role"], ["items[].unitPrice", "userId"]]
        assert "role (privilege)" in finding.raw["evidence"][0]

    def test_guarded_fields_flag_graphql_mutation_variables(self):
        from scanner.recon import js_recon

        code = ('const M = gql`mutation SetRole($userId: ID!, $role: String!, $note: String){ '
                'setRole(userId:$userId, role:$role){ ok } }`;'
                'const Q = gql`query Me($id: ID!){ me(id:$id){ id } }`')
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Sensitive Fields"))
        gql = [r for r in finding.raw["requests"] if r["request"] == "mutation SetRole"]
        assert gql and sorted(gql[0]["fields"]) == ["role", "userId"]   # $note is not a guarded field
        # A query (not a mutation) is not treated as a mass-assignment surface.
        assert not any(r["request"] == "query Me" for r in finding.raw["requests"])
        assert "$role (privilege)" in " ".join(finding.raw["evidence"])

    def test_everything_linked_gives_no_endpoint_finding(self):
        from scanner.recon import js_recon

        assert js_recon.run(_FakeCrawlEngine({"https://t/shop": '<script>fetch("/shop")</script>'})) == []

    def test_long_lists_are_cut_in_the_evidence(self):
        from scanner.recon import js_recon

        code = "".join(f'fetch("/e{i}");' for i in range(40))
        finding, = js_recon.run(_FakeCrawlEngine({"https://t/": code}))
        assert finding.raw["count"] == 40 and len(finding.raw["evidence"]) == 13
        assert finding.raw["evidence"][-1] == "… and 28 more" and finding.description.endswith("…")

    def test_example_placeholder_is_ignored(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import js_recon

        base = "http://js.test"
        # The classic AWS *example* key must be filtered as a placeholder.
        html = '<html><script>var k="AKIAIOSFODNN7EXAMPLE";</script></html>'
        eng = ScanEngine(base, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={base: html}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        assert not [f for f in js_recon.run(eng) if f.raw.get("type") == "AWS Access Key ID"]

    def test_route_api_cross_check_pairs_screen_and_data(self):
        from scanner.recon import js_recon

        code = ('routes=[{path:"/admin/users/:id"},{path:"/settings"}];'
                'axios.get(`/api/users/${id}`); fetch("/api/settings")')
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Client Routes Mapped"))
        assert finding.severity.value == "info" and finding.cwe == "CWE-639"
        assert finding.owasp.startswith("A01") and finding.raw["count"] == 2
        pairs = {p["route"]: p["api"] for p in finding.raw["pairs"]}
        assert pairs["/admin/users/:id"] == ["GET /api/users/{id}"]
        assert pairs["/settings"] == ["GET /api/settings"]

    def test_route_api_cross_check_no_pair_when_resource_differs(self):
        from scanner.recon import js_recon

        code = 'routes=[{path:"/admin/users/:id"}]; fetch(`/api/posts/${id}`)'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("Client Routes Mapped") for f in js_recon.run(eng))

    def test_routes_match_api_helper_and_generic_guard(self):
        from scanner.recon.js_recon import _routes_match_api

        assert _routes_match_api("/admin/users/:id", "/api/users/{id}")
        assert _routes_match_api("/admin/users/:id/posts/:pid", "/api/users/{id}/posts/{pid}")
        assert _routes_match_api("/dashboard", "/api/v1/dashboard")
        assert not _routes_match_api("/users", "/api/posts")
        # A bare generic segment (api/admin/v1…) is not a strong enough resource match on its own.
        assert not _routes_match_api("/api", "/api/users")
        assert not _routes_match_api("/admin", "/api/admin/stats")

    def test_route_api_cross_check_truncates_long_evidence(self):
        from scanner.recon import js_recon

        # 15 route/API pairs → evidence capped at _MAX_EVIDENCE (12) plus a "… and N more" note.
        routes = ",".join(f'{{path:"/admin/thing{i}/:id"}}' for i in range(15))
        calls = ";".join(f'fetch(`/api/thing{i}/${{id}}`)' for i in range(15))
        eng = _FakeCrawlEngine({"https://t/": f"<script>routes=[{routes}];{calls}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Client Routes Mapped"))
        assert finding.raw["count"] == 15
        assert len(finding.raw["evidence"]) == 13 and finding.raw["evidence"][-1] == "… and 3 more"

    def test_open_redirect_sink_from_fragment(self):
        from scanner.recon import js_recon

        code = "var u = location.hash.slice(1); window.location.assign(u);"
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("DOM Open-Redirect"))
        assert finding.severity.value == "low" and finding.cwe == "CWE-601"
        assert finding.owasp.startswith("A01") and finding.mitre == ["T1566.002"]
        assert finding.raw["count"] == 1
        assert finding.raw["sinks"][0]["sink"] == "location.assign"
        assert finding.raw["sinks"][0]["source"] == "location.hash"

    def test_open_redirect_guarded_is_not_flagged(self):
        from scanner.recon import js_recon

        code = 'var u=location.hash; if(u.startsWith("/")) location.href=u;'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("DOM Open-Redirect") for f in js_recon.run(eng))

    def test_postmessage_without_origin_check(self):
        from scanner.recon import js_recon

        code = 'window.addEventListener("message", function(e){ document.body.innerHTML = e.data.html; });'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("postMessage Handler"))
        assert finding.severity.value == "low" and finding.cwe == "CWE-346"
        assert finding.owasp.startswith("A05") and finding.mitre == ["T1185"]
        assert finding.raw["count"] == 1 and finding.raw["handlers"][0]["registration"] == "addEventListener"

    def test_postmessage_with_origin_check_is_not_flagged(self):
        from scanner.recon import js_recon

        code = ('window.addEventListener("message", function(e){'
                ' if(e.origin!=="https://trusted")return; run(e.data); });')
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("postMessage Handler") for f in js_recon.run(eng))

    def test_dom_xss_sink_from_hash(self):
        from scanner.recon import js_recon

        code = "var h = location.hash.slice(1); document.getElementById('o').innerHTML = h;"
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Potential DOM XSS"))
        assert finding.severity.value == "medium" and finding.cwe == "CWE-79"
        assert finding.owasp.startswith("A03") and finding.mitre == ["T1059.007"]
        assert finding.raw["count"] == 1 and finding.raw["sinks"][0]["sink"] == "innerHTML="

    def test_dom_xss_sanitized_is_not_flagged(self):
        from scanner.recon import js_recon

        code = "el.innerHTML = DOMPurify.sanitize(location.hash);"
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("Potential DOM XSS") for f in js_recon.run(eng))

    def test_framework_html_vue_vhtml_flagged(self):
        from scanner.recon import js_recon

        html = '<html><body><div v-html="$route.query.msg"></div></body></html>'
        eng = _FakeCrawlEngine({"https://t/": html})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Framework HTML-Binding"))
        assert finding.severity.value == "low" and finding.cwe == "CWE-79"
        assert finding.owasp.startswith("A03") and finding.mitre == ["T1059.007"]
        assert finding.raw["count"] == 1 and finding.raw["cwe_secondary"] == "CWE-1336"
        sink = finding.raw["sinks"][0]
        assert sink["framework"] == "Vue" and sink["sink"] == "v-html" and sink["bypass"] is False

    def test_framework_html_angular_bypass_noted(self):
        from scanner.recon import js_recon

        html = '<div [innerHTML]="s.bypassSecurityTrustHtml(location.hash)"></div>'
        eng = _FakeCrawlEngine({"https://t/": html})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Framework HTML-Binding"))
        assert finding.raw["sinks"][0]["bypass"] is True
        assert "present here" in finding.description

    def test_framework_html_sanitized_not_flagged(self):
        from scanner.recon import js_recon

        html = '<div v-html="DOMPurify.sanitize(location.hash)"></div>'
        eng = _FakeCrawlEngine({"https://t/": html})
        assert not any(f.title.startswith("Framework HTML-Binding") for f in js_recon.run(eng))

    def test_code_injection_sink_from_hash(self):
        from scanner.recon import js_recon

        code = "var payload = location.hash.slice(1); eval(payload);"
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Potential DOM Code Injection"))
        assert finding.severity.value == "medium" and finding.cwe == "CWE-95"
        assert finding.owasp.startswith("A03") and finding.mitre == ["T1059.007"]
        assert finding.raw["count"] == 1 and finding.raw["sinks"][0]["sink"] == "eval"

    def test_code_injection_function_callback_not_flagged(self):
        from scanner.recon import js_recon

        code = "setTimeout(function(){ render(location.hash); }, 100);"
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("Potential DOM Code Injection") for f in js_recon.run(eng))

    def test_sensitive_storage_write_flagged(self):
        from scanner.recon import js_recon

        code = 'localStorage.setItem("access_token", resp.token);'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("Sensitive Data Stored"))
        assert finding.severity.value == "low" and finding.cwe == "CWE-922"
        assert finding.owasp.startswith("A02") and finding.mitre == ["T1539"]
        assert finding.raw["writes"][0] == {
            "store": "localStorage", "key": "access_token", "where": "https://t/",
            "snippet": finding.raw["writes"][0]["snippet"]}

    def test_ui_preference_storage_not_flagged(self):
        from scanner.recon import js_recon

        code = 'localStorage.setItem("theme", "dark"); sessionStorage.setItem("lang", "fr");'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("Sensitive Data Stored") for f in js_recon.run(eng))

    def test_document_domain_write_flagged(self):
        from scanner.recon import js_recon

        code = 'document.domain = "example.com";'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        finding = next(f for f in js_recon.run(eng) if f.title.startswith("document.domain Write"))
        assert finding.severity.value == "low" and finding.cwe == "CWE-1385"
        assert finding.owasp.startswith("A05") and finding.mitre == ["T1185"]
        assert finding.raw["count"] == 1 and finding.raw["writes"][0]["value"] == '"example.com"'

    def test_document_domain_comparison_not_flagged(self):
        from scanner.recon import js_recon

        code = 'if (document.domain === "example.com") { run(); }'
        eng = _FakeCrawlEngine({"https://t/": f"<script>{code}</script>"})
        assert not any(f.title.startswith("document.domain Write") for f in js_recon.run(eng))

    def test_code_injection_coarse_dedup_same_sink_source(self):
        # Two eval sinks with the same (sink, source) but different snippets collapse to one hit.
        from scanner.recon.js_recon import _scan_code_injection

        findings = _scan_code_injection({"s": "eval(location.hash);eval(location.hash /*x*/);"})
        assert findings[0].raw["count"] == 1

    def test_code_injection_evidence_overflow(self):
        from scanner.recon.js_recon import _scan_code_injection

        toks = ["location.hash", "location.search", "location.href", "document.referrer",
                "document.URL", "document.documentURI", "window.name"]
        code = ";".join([f"eval({t})" for t in toks] + [f"new Function({t})" for t in toks])
        finding = _scan_code_injection({"s": code})[0]
        assert finding.raw["count"] == 14 and "more" in str(finding.raw["evidence"][-1])

    def test_document_domain_evidence_overflow(self):
        from scanner.recon.js_recon import _scan_document_domain

        code = ";".join(f'document.domain="d{i}"' for i in range(13))
        finding = _scan_document_domain({"s": code})[0]
        assert finding.raw["count"] == 13 and "more" in str(finding.raw["evidence"][-1])

    def test_library_scripts_excluded_from_sink_scan(self):
        """A published library build is skipped: its client-side sinks say nothing about this site."""
        from scanner.recon import js_recon
        from scanner.scripts import Script

        eng = _FakeCrawlEngine({"https://t/": '<script src="/vendor/jquery.min.js"></script>'})
        eng.get_scripts = lambda: {"https://t/vendor/jquery.min.js": Script(
            "https://t/vendor/jquery.min.js", "location.href=location.hash;", "https://t/")}
        assert not any(f.title.startswith("DOM Open-Redirect") for f in js_recon.run(eng))


class TestJsReconBranches:
    """Targeted coverage of js_recon helper/dedup/truncation branches."""

    def test_redact_short_value(self):
        from scanner.recon.js_recon import _redact
        assert _redact("ab") == "ab…"
        assert "chars)" in _redact("abcdefghijklmnop")  # long value → masked-with-length form

    def test_collect_sources_tolerates_error(self):
        from scanner.recon.js_recon import _collect_sources

        class _E:
            def get_crawl(self):
                raise RuntimeError("no crawl")

        assert _collect_sources(_E()) == {}

    def test_first_party_sources_tolerates_error(self):
        from scanner.recon.js_recon import _first_party_sources

        class _E:
            def get_source_maps(self):
                raise RuntimeError("no maps")

        assert _first_party_sources(_E()) == {}

    def test_run_returns_empty_when_no_sources(self):
        from scanner.recon import js_recon

        class _E:
            url = "https://t"

            def get_crawl(self):
                raise RuntimeError("no crawl")

        assert js_recon.run(_E()) == []

    def test_path_signature_skips_empty_segments(self):
        from scanner.recon.js_recon import _path_signature
        # Double slashes and a placeholder: empty segments dropped, :id / {id} reduced to '*'.
        assert _path_signature("/api//users/:id") == ("api", "users", "*")

    def test_secret_deduplicated_across_sources(self):
        from scanner.recon.js_recon import _scan_secrets
        secret = 'apiKey:"AKIAZ7Q4RXBN2VWPL3KD"'
        findings = _scan_secrets({"a.js": secret, "b.js": secret})
        # The same value in two files is reported once (dedup on (name, value)).
        aws = [f for f in findings if f.raw.get("type") == "AWS Access Key ID"]
        assert len(aws) == 1

    def test_open_redirect_dedup_same_sink_source(self):
        from scanner.recon.js_recon import _scan_open_redirect
        # Two location.assign ← location.hash with different snippets in one label → one hit.
        code = "location.assign(location.hash);location.assign(location.hash.slice(1));"
        finding, = _scan_open_redirect({"f.js": code})
        assert finding.raw["count"] == 1

    def test_open_redirect_evidence_truncated(self):
        from scanner.recon.js_recon import _MAX_EVIDENCE, _scan_open_redirect
        sources = {f"f{i}.js": "location.href=location.hash" for i in range(_MAX_EVIDENCE + 1)}
        finding, = _scan_open_redirect(sources)
        assert finding.raw["evidence"][-1] == "… and 1 more"

    def test_dom_xss_dedup_same_sink_source(self):
        from scanner.recon.js_recon import _scan_dom_xss
        code = "a.innerHTML=location.hash;b.innerHTML=location.hash.slice(1);"
        finding, = _scan_dom_xss({"f.js": code})
        assert finding.raw["count"] == 1

    def test_dom_xss_evidence_truncated(self):
        from scanner.recon.js_recon import _MAX_EVIDENCE, _scan_dom_xss
        sources = {f"f{i}.js": "x.innerHTML=location.hash" for i in range(_MAX_EVIDENCE + 2)}
        finding, = _scan_dom_xss(sources)
        assert finding.raw["evidence"][-1] == "… and 2 more"

    def test_postmessage_evidence_truncated(self):
        from scanner.recon.js_recon import _MAX_EVIDENCE, _scan_postmessage
        handler = 'window.addEventListener("message", function(e){ run(e.data); });'
        sources = {f"f{i}.js": handler for i in range(_MAX_EVIDENCE + 1)}
        finding, = _scan_postmessage(sources)
        assert finding.raw["evidence"][-1] == "… and 1 more"

    def test_storage_evidence_truncated(self):
        from scanner.recon.js_recon import _MAX_EVIDENCE, _scan_client_storage
        sources = {f"f{i}.js": 'localStorage.setItem("access_token", t);'
                   for i in range(_MAX_EVIDENCE + 1)}
        finding, = _scan_client_storage(sources)
        assert finding.raw["evidence"][-1] == "… and 1 more"

    def test_guarded_fields_evidence_truncated(self):
        from scanner.js_endpoints import Endpoint
        from scanner.recon.js_recon import _MAX_EVIDENCE, _scan_guarded_fields

        class _E:
            def get_js_endpoints(self):
                return [Endpoint(path=f"/api/r{i}", method="POST", body=("role",), source="app.js")
                        for i in range(_MAX_EVIDENCE + 1)]

            def get_graphql_ops(self):
                return []

        finding, = _scan_guarded_fields(_E())
        assert finding.raw["evidence"][-1] == "… and 1 more"
        assert finding.cwe == "CWE-915"


class TestCloudBuckets:
    def test_open_s3_bucket_is_critical(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "buckettest.s3.amazonaws.com":
                    return httpx.Response(
                        200, text="<ListBucketResult><Contents><Key>dump.sql</Key></Contents></ListBucketResult>"
                    )
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = cloud_buckets.run(eng)
        hit = [f for f in findings if f.severity == Severity.CRITICAL]
        assert hit and hit[0].raw["bucket"] == "buckettest" and hit[0].raw["provider"] == "Amazon S3"
        assert "dump.sql" in hit[0].raw["objects"]

    def test_private_bucket_is_low(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "buckettest.s3.amazonaws.com":
                    return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = cloud_buckets.run(eng)
        assert any(f.severity == Severity.LOW and f.raw.get("bucket") == "buckettest" for f in findings)

    def test_no_bucket_is_silent(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert cloud_buckets.run(eng) == []


class TestGitDumper:
    def _index_blob(self) -> bytes:
        import struct

        name = b"app.py"
        entry = b"\x00" * 60 + struct.pack(">H", len(name)) + name
        total = 62 + len(name)
        entry += b"\x00" * (((total // 8) + 1) * 8 - total)
        return b"DIRC" + struct.pack(">II", 2, 1) + entry

    def test_exposed_git_extracts_creds_and_files(self):
        from scanner.recon import git_dumper

        blob = self._index_blob()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/.git/HEAD":
                    return httpx.Response(200, text="ref: refs/heads/main\n")
                if p == "/.git/config":
                    return httpx.Response(
                        200, text='[remote "origin"]\n\turl = https://deploy:s3cretpw@github.com/acme/app.git\n'
                    )
                if p == "/.git/logs/HEAD":
                    return httpx.Response(
                        200, text=("0" * 40 + " " + "a" * 40 + " Joe <joe@acme.com> 1620000000 +0000\tcommit: init\n")
                    )
                if p == "/.git/index":
                    return httpx.Response(200, content=blob)
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://gd.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = git_dumper.run(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["leaked_credentials"]
        assert "app.py" in findings[0].raw["files"]
        assert "joe@acme.com" in findings[0].raw["emails"]

    def test_no_git_is_silent(self):
        from scanner.recon import git_dumper

        eng = ScanEngine("http://gd.test", rate_delay=0)
        eng._client = httpx.Client(transport=_All404(), follow_redirects=False, verify=False)
        assert git_dumper.run(eng) == []


class TestWayback:
    def test_archived_urls_and_params(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "web.archive.org":
                    body = '[["original"],["http://t.test/p?id=1&q=2"],["http://t.test/admin/backup.sql"]]'
                    return httpx.Response(200, text=body)
                return httpx.Response(404)

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = wayback.run(eng)
        info = next((f for f in findings if f.severity == Severity.INFO), None)
        assert info and "id" in info.raw["parameters"] and "q" in info.raw["parameters"]
        assert any(f.severity == Severity.MEDIUM and any("backup.sql" in p for p in f.raw["paths"]) for f in findings)

    def test_no_archive_is_silent(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text='[["original"]]')  # header only, no URLs

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert wayback.run(eng) == []


class TestWaybackBranches:
    """Error/empty branches of the Wayback CDX fetch."""

    def test_no_host_is_silent(self):
        from scanner.recon import wayback

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng.url = "not a url with a host"
        assert wayback.run(eng) == []

    def test_cdx_http_error_is_silent(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("archive unreachable")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert wayback.run(eng) == []

    def test_cdx_non_200_is_silent(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(503, text="busy")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert wayback.run(eng) == []

    def test_cdx_bad_json_is_silent(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<<not json>>")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert wayback.run(eng) == []

    @pytest.mark.parametrize("url", [
        "http://t.test/app.log",
        "http://t.test/config/settings.yaml",
        "http://t.test/deploy/docker-compose.yml",
        "http://t.test/app.ini",
        "http://t.test/nginx.conf",
        "http://t.test/server.key",
        "http://t.test/tls/site.pem",
        "http://t.test/cert.crt",
        "http://t.test/keystore.p12",
        "http://t.test/release/app.war",
        "http://t.test/lib/core.jar",
        "http://t.test/backup/db.sqlite",
        "http://t.test/archive.tgz",
        "http://t.test/old.rar",
        "http://t.test/.ssh/id_rsa",
        "http://t.test/.htpasswd",
        "http://t.test/api/swagger.json",
        "http://t.test/v2/openapi.yaml",
        "http://t.test/actuator/health",
        "http://t.test/jenkins/login",
        "http://t.test/phpmyadmin/",
        "http://t.test/adminer.php",
        "http://t.test/credentials",
        "http://t.test/etc/passwd",
        "http://t.test/db-dump/",
    ])
    def test_interesting_re_matches_sensitive_artifacts(self, url):
        from scanner.recon.wayback import _INTERESTING_RE

        assert _INTERESTING_RE.search(url), f"{url} should be flagged as interesting"

    @pytest.mark.parametrize("url", [
        "http://t.test/index.html",
        "http://t.test/assets/logo.png",
        "http://t.test/search?key=1",       # 'key' as a query NAME, not a .key file
        "http://t.test/products/123",
        "http://t.test/about-us",
        "http://t.test/style.css",
    ])
    def test_interesting_re_ignores_ordinary_urls(self, url):
        from scanner.recon.wayback import _INTERESTING_RE

        assert not _INTERESTING_RE.search(url), f"{url} should NOT be flagged"


class TestGitDumperBranches:
    """Binary-index parser edges and the request-error guard."""

    def test_get_swallows_http_error(self):
        from scanner.recon import git_dumper

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("http://gd.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert git_dumper._get(eng, "/.git/HEAD") is None
        assert git_dumper.run(eng) == []  # _git_exposed is False

    def test_parse_index_rejects_non_dirc(self):
        from scanner.recon import git_dumper

        assert git_dumper._parse_index(b"") == []
        assert git_dumper._parse_index(b"XXXXshort") == []

    def test_parse_index_truncated_entry_stops(self):
        import struct

        from scanner.recon import git_dumper

        data = b"DIRC" + struct.pack(">II", 2, 1)  # header claims 1 entry, but none follows
        assert git_dumper._parse_index(data) == []

    def test_parse_index_name_length_zero_reads_to_nul(self):
        import struct

        from scanner.recon import git_dumper

        # name_len field = 0 → parser falls back to reading the NUL-terminated name.
        entry = b"\x00" * 60 + b"\x00\x00" + b"app.py\x00"
        data = b"DIRC" + struct.pack(">II", 2, 1) + entry
        assert git_dumper._parse_index(data) == ["app.py"]

    def test_parse_index_name_length_zero_no_nul_stops(self):
        import struct

        from scanner.recon import git_dumper

        entry = b"\x00" * 60 + b"\x00\x00" + b"nonul"  # no terminating NUL after the name field
        data = b"DIRC" + struct.pack(">II", 2, 1) + entry
        assert git_dumper._parse_index(data) == []


class TestCloudBucketsBranches:
    """Helper-level and non-S3 provider branches of cloud_buckets."""

    def test_domain_label_strips_www_prefix(self):
        from scanner.recon import cloud_buckets

        assert cloud_buckets._domain_label("www.example.com") == "example"
        assert cloud_buckets._domain_label("shop.example.co.uk") == "shop"

    def test_candidate_names_tolerates_source_blob_error(self, monkeypatch):
        from scanner.recon import cloud_buckets

        def _boom(engine):
            raise RuntimeError("no source")

        monkeypatch.setattr(cloud_buckets, "source_blob", _boom)
        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        names = cloud_buckets._candidate_names(eng)
        assert "buckettest" in names and names["buckettest"] == "guessed"

    def test_get_swallows_http_error(self):
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert cloud_buckets._get(eng, "https://x.s3.amazonaws.com/") is None

    def test_referenced_bucket_overrides_guess(self, monkeypatch):
        from scanner.recon import cloud_buckets

        # A bucket URL in the site source is the target's for sure → origin "referenced".
        monkeypatch.setattr(
            cloud_buckets, "source_blob",
            lambda engine: 'var cdn = "https://acmeassets.s3.us-east-1.amazonaws.com/logo.png";',
        )
        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        names = cloud_buckets._candidate_names(eng)
        assert names.get("acmeassets") == "referenced"

    def test_open_gcs_bucket_is_critical(self):
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "storage.googleapis.com" and req.url.path == "/buckettest":
                    return httpx.Response(200, text="<ListBucketResult><Name>a.txt</Name></ListBucketResult>")
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = cloud_buckets.run(eng)
        hit = [f for f in findings if f.severity == Severity.CRITICAL]
        assert hit and hit[0].raw["provider"] == "Google Cloud Storage"

    def test_private_gcs_bucket_is_low(self):
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "storage.googleapis.com" and req.url.path == "/buckettest":
                    return httpx.Response(403, text="AccessDenied: no permission")
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = cloud_buckets.run(eng)
        assert any(f.severity == Severity.LOW and f.raw["provider"] == "Google Cloud Storage"
                   for f in findings)

    def test_open_azure_blob_is_critical(self):
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "buckettest.blob.core.windows.net":
                    return httpx.Response(200, text="<EnumerationResults><Name>x</Name></EnumerationResults>")
                return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = cloud_buckets.run(eng)
        assert any(f.raw["provider"] == "Azure Blob" for f in findings)

    def test_no_candidates_is_silent(self, monkeypatch):
        from scanner.recon import cloud_buckets

        monkeypatch.setattr(cloud_buckets, "_candidate_names", lambda eng: {})
        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        assert cloud_buckets.run(eng) == []

    def test_probe_exception_is_swallowed(self, monkeypatch):
        from scanner.recon import cloud_buckets

        monkeypatch.setattr(cloud_buckets, "_candidate_names", lambda eng: {"buckettest": "guessed"})

        def _boom(engine, name, origin="guessed"):
            raise RuntimeError("probe blew up")

        monkeypatch.setattr(cloud_buckets, "_probe_bucket", _boom)
        eng = ScanEngine("http://buckettest.com", rate_delay=0)
        assert cloud_buckets.run(eng) == []  # exception caught, no findings


class TestWafDetect:
    @staticmethod
    def _eng(home_status: int, headers: dict | None = None, probe_status: int | None = None):
        import scanner.recon.waf_detect as waf

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.query and probe_status is not None:  # the malicious probe
                    return httpx.Response(probe_status, text="blocked")
                return httpx.Response(home_status, text="<html></html>", headers=headers or {})

        eng = ScanEngine("https://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return eng, waf

    def test_header_fingerprint(self):
        eng, waf = self._eng(200, headers={"cf-ray": "abc-123"})
        assert any("Cloudflare" in f.title for f in waf.run(eng))

    def test_no_waf_is_info_not_low(self):
        eng, waf = self._eng(200, probe_status=200)
        f = [x for x in waf.run(eng) if "No WAF" in x.title]
        assert f and f[0].severity == Severity.INFO

    def test_503_site_not_flagged_as_waf(self):
        eng, waf = self._eng(503, probe_status=503)  # site down, not a WAF
        assert not any("Generic WAF" in f.title for f in waf.run(eng))

    def test_payload_block_is_generic_waf(self):
        eng, waf = self._eng(200, probe_status=406)  # clean 200, malicious 406
        assert any("Generic WAF" in f.title for f in waf.run(eng))

    def test_cookie_fingerprint_incapsula(self):
        eng, waf = self._eng(200, headers={"set-cookie": "incap_ses_123=abc; path=/"})
        assert any("Imperva" in f.title for f in waf.run(eng))

    def test_azure_front_door_fingerprint(self):
        eng, waf = self._eng(200, headers={"x-azure-ref": "0abc"})
        assert any("Azure" in f.title for f in waf.run(eng))

    def test_via_cloudfront_fingerprint(self):
        eng, waf = self._eng(200, headers={"via": "1.1 abc.cloudfront.net (CloudFront)"})
        assert any("CloudFront" in f.title for f in waf.run(eng))

    def test_blanket_403_homepage_is_not_a_waf(self):
        """A site whose clean homepage already 403s must not be read as a WAF reacting to the probe."""
        eng, waf = self._eng(403, probe_status=403)  # homepage itself blocks → ambiguous, not a WAF
        titles = [f.title for f in waf.run(eng)]
        assert not any("Generic WAF" in t for t in titles)
        assert any("No WAF" in t for t in titles)

    def test_probe_request_error_degrades_to_no_waf(self):
        """A transport error on the active probe is swallowed and reported as no WAF, not a crash."""
        import scanner.recon.waf_detect as waf

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.query:  # the malicious probe
                    raise httpx.ConnectError("probe refused")
                return httpx.Response(200, text="<html></html>")

        eng = ScanEngine("https://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert any("No WAF" in f.title for f in waf.run(eng))

    def test_baseline_request_error_returns_empty(self):
        """If even the clean homepage can't be fetched, the module yields nothing rather than raising."""
        import scanner.recon.waf_detect as waf

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("origin down")

        eng = ScanEngine("https://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert waf.run(eng) == []


class TestEmailExposure:
    def _eng(self, url, emails=None, pages=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(emails=set(emails or []), pages=pages or {}))
        return eng

    def test_no_emails_returns_single_info(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://example.com", emails=[], pages={"https://example.com/": "<html></html>"}))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "None Found" in findings[0].title and findings[0].raw["pages_crawled"] == 1

    def test_on_domain_email_is_low(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://example.com", emails=["ceo@example.com"]))
        f = findings[0]
        assert f.severity == Severity.LOW and f.raw["on_domain"] is True
        assert "on-domain" in f.title and f.raw["domain"] == "example.com"

    def test_subdomain_email_counts_as_on_domain(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://www.example.com", emails=["it@mail.example.com"]))
        assert findings[0].raw["on_domain"] is True and findings[0].severity == Severity.LOW

    def test_third_party_email_is_info(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://example.com", emails=["someone@gmail.com"]))
        f = findings[0]
        assert f.severity == Severity.INFO and f.raw["on_domain"] is False
        assert "on-domain" not in f.title

    def test_sorted_and_mixed(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://example.com", emails=["zed@gmail.com", "admin@example.com"]))
        # emails are sorted, so admin@example.com comes first
        assert findings[0].raw["email"] == "admin@example.com"
        assert {f.raw["on_domain"] for f in findings} == {True, False}

    def test_malformed_address_without_at(self):
        from scanner.web.email_exposure import run

        findings = run(self._eng("https://example.com", emails=["notanemail"]))
        assert findings[0].raw["domain"] == "" and findings[0].raw["on_domain"] is False


class TestCmsDetect:
    @pytest.fixture(autouse=True)
    def _no_cve_lookup(self, monkeypatch):
        """A detected version triggers a live NVD query; these tests are about detection only."""
        from scanner.vulns import cve_mapping

        monkeypatch.setattr(cve_mapping, "lookup", lambda *args: [])

    def _eng(self, home_html="", home_headers=None, paths=None):
        """home_html/home_headers answer engine.get(); paths maps extra path -> (status, text)."""
        home_headers = home_headers or {}
        paths = paths or {}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p in ("", "/"):
                    return httpx.Response(200, text=home_html, headers=home_headers)
                if p in paths:
                    status, text = paths[p]
                    return httpx.Response(status, text=text)
                return httpx.Response(404, text="nf")

        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return eng

    def test_no_cms_returns_empty(self):
        from scanner.web.cms_detect import run

        assert run(self._eng(home_html="<html><body>plain site</body></html>")) == []

    def test_catch_all_200_is_not_a_false_wordpress(self):
        """A server that answers 200 to every path (soft-404 / catch-all) must not be reported as
        WordPress just because /wp-login.php "exists" (regression — the 2026-12 lab saw exactly this).
        The path probe now requires a WordPress login marker in the body, which the catch-all page
        lacks."""
        from scanner.web.cms_detect import run

        catch_all = "<html><body>welcome to my site</body></html>"

        class _CatchAll(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=catch_all)  # 200 + same body for EVERY path

        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=_CatchAll(), follow_redirects=True, verify=False)
        assert run(eng) == []

    def test_request_failure_returns_empty(self):
        from scanner.web.cms_detect import run

        class _Boom(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=_Boom(), follow_redirects=True, verify=False)
        assert run(eng) == []

    def test_wordpress_with_version_and_readme(self, monkeypatch):
        from scanner.vulns import cve_mapping
        from scanner.web import cms_detect

        calls = {}
        monkeypatch.setattr(cve_mapping, "lookup", lambda name, ver, eng: calls.setdefault("args", (name, ver)) or [])
        html = (
            '<html><head><meta name="generator" content="WordPress 6.4.2">'
            '</head><body>/wp-content/themes/x</body></html>'
        )
        eng = self._eng(home_html=html, paths={"/wp-login.php": (200, "login"), "/readme.html": (200, "Version 6.4.2")})
        findings = cms_detect.run(eng)
        assert findings[0].raw["cms"] == "WordPress" and findings[0].raw["version"] == "6.4.2"
        assert "html:wp-paths" in findings[0].raw["signals"]
        assert calls["args"] == ("WordPress", "6.4.2")

    def test_wordpress_version_from_readme_when_generator_absent(self):
        from scanner.web.cms_detect import run

        html = '<html><body>powered by /wp-includes/js</body></html>'
        # A real readme.html names WordPress in its heading — the version alone is not trusted.
        eng = self._eng(home_html=html,
                        paths={"/readme.html": (200, "<h1>WordPress</h1>\nVersion 5.9")})
        f = run(eng)[0]
        assert f.raw["cms"] == "WordPress" and f.raw["version"] == "5.9"
        assert "path:readme.html" in f.raw["signals"]

    def test_joomla_detected_with_manifest_version(self):
        from scanner.web.cms_detect import run

        html = '<html><head><meta name="generator" content="Joomla! - Open Source"></head></html>'
        manifest = "<extension><version>4.3.1</version></extension>"
        # The admin page carries a Joomla login marker so the path signal is trusted.
        eng = self._eng(
            home_html=html,
            paths={"/administrator/": (200, '<form action="index.php?option=com_login">'),
                   "/administrator/manifests/files/joomla.xml": (200, manifest)},
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "Joomla" and f.raw["version"] == "4.3.1"
        assert "path:/administrator/" in f.raw["signals"]

    def test_drupal_detected_via_header_and_changelog(self):
        from scanner.web.cms_detect import run

        eng = self._eng(
            home_html='<html><body>Drupal.settings = {}</body></html>',
            home_headers={"x-generator": "Drupal 9 (https://drupal.org)", "x-drupal-cache": "HIT"},
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "Drupal" and f.raw["version"] == "9"
        assert "header:x-drupal-cache" in f.raw["signals"]

    def test_drupal_version_from_changelog(self):
        from scanner.web.cms_detect import run

        eng = self._eng(
            home_html='<html><body>/sites/default/files</body></html>',
            paths={"/CHANGELOG.txt": (200, "Drupal 7.95, 2023-06-07")},
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "Drupal" and f.raw["version"] == "7.95"

    def test_magento_detected_with_version(self):
        from scanner.web.cms_detect import run

        # /magento_version returns a "Magento/<edition> <version>" string, not a bare number.
        eng = self._eng(
            home_html='<html><body>Mage.Cookies()</body></html>',
            paths={"/magento_version": (200, "Magento/2.4.6 (Community)")},
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "Magento" and f.raw["version"] == "2.4.6"
        assert "path:magento_version" in f.raw["signals"]

    def test_shopify_hosted_platform(self):
        from scanner.web.cms_detect import run

        eng = self._eng(
            home_html='<html><body>cdn.shopify.com/s/files</body></html>',
            home_headers={"x-shopify-stage": "production"},
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "Shopify" and "hosted platform" in f.recommendation

    def test_wix_hosted_platform(self):
        from scanner.web.cms_detect import run

        eng = self._eng(
            home_html='<html><body>static.wixstatic.com/x</body></html>', home_headers={"x-wix-request-id": "abc"}
        )
        assert run(eng)[0].raw["cms"] == "Wix"

    def test_squarespace_via_generator(self):
        from scanner.web.cms_detect import run

        html = '<html><head><meta name="generator" content="Squarespace"></head></html>'
        assert run(self._eng(home_html=html))[0].raw["cms"] == "Squarespace"

    def test_ghost_with_version(self):
        from scanner.web.cms_detect import run

        html = '<html><head><meta name="generator" content="Ghost 5.75"></head><body>/ghost/api/content</body></html>'
        f = run(self._eng(home_html=html))[0]
        assert f.raw["cms"] == "Ghost" and f.raw["version"] == "5.75"

    def test_typo3_with_version(self):
        from scanner.web.cms_detect import run

        html = (
            '<html><head><meta name="generator" content="TYPO3 11.5 CMS"></head><body>/typo3temp/assets</body></html>'
        )
        f = run(self._eng(home_html=html))[0]
        assert f.raw["cms"] == "TYPO3" and f.raw["version"] == "11.5"

    def test_prestashop_via_powered_by(self):
        from scanner.web.cms_detect import run

        eng = self._eng(
            home_html='<html><body>/modules/ps_banner</body></html>', home_headers={"x-powered-by": "PrestaShop 1.7.8"}
        )
        f = run(eng)[0]
        assert f.raw["cms"] == "PrestaShop" and f.raw["version"] == "1.7.8"

    def test_detector_exception_is_skipped(self, monkeypatch):
        from scanner.web import cms_detect

        # Force the WordPress detector to raise; run() must swallow it and continue.
        monkeypatch.setitem(
            cms_detect._DETECTORS, "WordPress", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        )
        eng = self._eng(home_html='<html><head><meta name="generator" content="Ghost"></head></html>')
        assert cms_detect.run(eng)[0].raw["cms"] == "Ghost"

    def test_cve_lookup_failure_is_swallowed(self, monkeypatch):
        from scanner.vulns import cve_mapping
        from scanner.web import cms_detect

        monkeypatch.setattr(cve_mapping, "lookup", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("cve down")))
        html = '<html><head><meta name="generator" content="Ghost 5.1"></head></html>'
        f = cms_detect.run(self._eng(home_html=html))
        assert f and f[0].raw["cms"] == "Ghost"


class TestDnsCheckTaxonomy:
    """dns_check findings used to carry no CWE/OWASP tag. The module now has a taxonomy default
    (email spoofing, CWE-290) with per-finding overrides for differently-natured findings (AXFR =
    information disclosure, CWE-200)."""

    def test_email_spoofing_finding_gets_default_cwe(self, monkeypatch):
        from scanner.recon import dns_check

        # Missing SPF → an email-spoofing weakness → the module default CWE-290/A05.
        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: [])
        f = dns_check._check_spf("example.com")
        assert f.cwe == "CWE-290"
        assert f.owasp == "A05:2021 Security Misconfiguration"
        assert f.mitre == ["T1590"]

    def test_dmarc_finding_also_tagged(self, monkeypatch):
        from scanner.recon import dns_check

        monkeypatch.setattr(dns_check, "_resolve_txt", lambda name: ["v=DMARC1; p=none"])
        f = dns_check._check_dmarc("example.com")
        assert f.cwe == "CWE-290" and f.owasp == "A05:2021 Security Misconfiguration"

    def test_axfr_finding_overrides_to_info_disclosure(self, monkeypatch):
        from scanner.recon import dns_check

        class _Name:
            def __init__(self, t):
                self._t = t

            def to_text(self):
                return self._t

        class _Zone:
            nodes = {_Name("@"): 1, _Name("internal-admin"): 1}

        monkeypatch.setattr(dns_check, "_nameservers", lambda d: ["ns1.example.com"])
        monkeypatch.setattr(dns_check.dns.resolver, "resolve", lambda *a, **k: ["10.0.0.1"])
        monkeypatch.setattr(dns_check.dns.query, "xfr", lambda *a, **k: iter([]))
        monkeypatch.setattr(dns_check.dns.zone, "from_xfr", lambda xfr: _Zone())
        f = dns_check._check_zone_transfer("example.com")
        # AXFR is information disclosure, NOT a spoofing weakness → CWE-200 override.
        assert f.cwe == "CWE-200"
        assert f.mitre == ["T1590.002"]
        assert f.owasp == "A05:2021 Security Misconfiguration"


class TestReconTaxonomyDefaults:
    """robots_txt / sitemap / cms_detect / favicon_hash used to carry no CWE/OWASP tag. Each now has
    an information-exposure (CWE-200) module default; none of them sets a CWE of its own, so the
    default applies to every finding."""

    @pytest.mark.parametrize("module,mitre", [
        ("robots_txt", ["T1083"]),
        ("sitemap", ["T1083"]),
        ("cms_detect", ["T1592.002"]),
        ("favicon_hash", ["T1592.002"]),
    ])
    def test_module_default_tags(self, module, mitre):
        from scanner.engine import Finding, Severity

        f = Finding(module=module, title="t", description="d", severity=Severity.INFO,
                    recommendation="", raw={})
        assert f.cwe == "CWE-200"
        assert f.owasp == "A05:2021 Security Misconfiguration"
        assert f.mitre == mitre

    def test_robots_findings_inherit_the_default(self):
        """Run the real module and confirm its findings actually surface the new tag (no override)."""
        from scanner.web import robots_txt

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/robots.txt":
                    return httpx.Response(200, text="User-agent: *\nDisallow: /admin/\n")
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://rt.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = robots_txt.run(eng)
        assert findings
        assert all(f.cwe == "CWE-200" and f.owasp.startswith("A05") for f in findings)


class TestTechStack:
    """Offline unit tests for the Wappalyzer-style fingerprint passes (no live traffic)."""

    @staticmethod
    def _soup(html: str):
        from bs4 import BeautifulSoup
        return BeautifulSoup(html, "html.parser")

    def test_from_headers_version_and_seen_dedup(self):
        from scanner.recon.tech_stack import _from_headers

        seen: set[str] = set()
        fs = _from_headers(httpx.Headers({"server": "Apache/2.4.49", "x-powered-by": "PHP/7.4.3"}), seen)
        techs = {f.raw["technology"]: f.raw["version"] for f in fs}
        assert techs["Apache"] == "2.4.49" and techs["PHP"] == "7.4.3"
        assert "Apache" in seen
        # A second pass with Apache already seen adds nothing for it.
        fs2 = _from_headers(httpx.Headers({"server": "Apache/2.4.49"}), seen)
        assert not fs2

    def test_from_extra_headers(self):
        from scanner.recon.tech_stack import _from_extra_headers

        seen: set[str] = set()
        fs = _from_extra_headers(
            httpx.Headers({"x-aspnet-version": "4.0.30319", "cf-ray": "abc123-LHR"}), seen)
        techs = {f.raw["technology"]: f.raw["version"] for f in fs}
        assert techs["ASP.NET"] == "4.0.30319"
        assert techs["Cloudflare"] == ""  # no version pattern → bare detection

    def test_from_meta_tags(self):
        from scanner.recon.tech_stack import _from_meta_tags

        soup = self._soup('<meta name="generator" content="WordPress 6.4.2">')
        fs = _from_meta_tags(soup, set())
        assert fs and fs[0].raw["technology"] == "WordPress" and fs[0].raw["version"] == "6.4.2"

    def test_from_meta_tags_empty_returns_nothing(self):
        from scanner.recon.tech_stack import _from_meta_tags

        assert _from_meta_tags(self._soup("<html><body>no meta</body></html>"), set()) == []

    def test_from_scripts_src_and_inline(self):
        from scanner.recon.tech_stack import _from_scripts

        soup = self._soup('<script src="/js/jquery-3.6.0.min.js"></script>'
                          '<script src="/_next/static/x.js"></script>')
        fs = _from_scripts(soup, set())
        techs = {f.raw["technology"]: f.raw["version"] for f in fs}
        assert techs["jQuery"] == "3.6.0min" or techs["jQuery"].startswith("3.6.0")
        assert "Next.js" in techs

    def test_from_cookies(self):
        from scanner.recon.tech_stack import _from_cookies

        cookies = httpx.Cookies()
        cookies.set("PHPSESSID", "x")
        cookies.set("laravel_session", "y")
        fs = _from_cookies(cookies, set())
        techs = {f.raw["technology"] for f in fs}
        assert "PHP" in techs and "Laravel" in techs

    def test_from_link_tags(self):
        from scanner.recon.tech_stack import _from_link_tags

        soup = self._soup('<link rel="stylesheet" href="/css/bootstrap-5.3.2.min.css">')
        fs = _from_link_tags(soup, set())
        assert fs and fs[0].raw["technology"] == "Bootstrap"
        assert fs[0].raw["version"].startswith("5.3.2")

    def test_from_js_vars(self):
        from scanner.recon.tech_stack import _from_js_vars

        html = 'var x = 1; jQuery.fn.jquery = "3.5.1"; React.version = "18.2.0";'
        fs = _from_js_vars(html, set())
        techs = {f.raw["technology"]: f.raw["version"] for f in fs}
        assert techs["jQuery"] == "3.5.1" and techs["React"] == "18.2.0"

    def test_from_html_comments(self):
        from scanner.recon.tech_stack import _from_html_comments

        fs = _from_html_comments("<!-- WordPress 6.1.1 -->", set())
        assert fs and fs[0].raw["technology"] == "WordPress" and fs[0].raw["version"] == "6.1.1"

    def test_from_html_comments_none(self):
        from scanner.recon.tech_stack import _from_html_comments

        assert _from_html_comments("<html>no comments here</html>", set()) == []

    def test_from_url_patterns(self):
        from scanner.recon.tech_stack import _from_url_patterns

        fs = _from_url_patterns('<a href="/wp-content/themes/x">', set())
        assert fs and fs[0].raw["technology"] == "WordPress" and fs[0].raw["source"] == "url_pattern"

    def test_run_integration_and_request_failure(self, engine_factory, base_url, monkeypatch):
        from scanner.recon import tech_stack

        eng = engine_factory({
            base_url: httpx.Response(
                200, headers={"server": "nginx/1.25.3", "x-powered-by": "Express"},
                text='<meta name="generator" content="Drupal 10"><!-- Joomla! 4.2.1 -->'),
        })
        fs = tech_stack.run(eng)
        techs = {f.raw["technology"] for f in fs}
        assert {"Nginx", "Express", "Drupal", "Joomla"} <= techs

        # A request error returns an empty list, not an exception.
        def boom():
            raise httpx.ConnectError("down")
        monkeypatch.setattr(eng, "get", boom)
        assert tech_stack.run(eng) == []


class TestBasicInfo:
    """Offline coverage for the surface-metadata recon module (IP, headers, title, TTL/OS)."""

    def test_guess_os_maps_common_ttls(self):
        from scanner.recon.basic_info import _guess_os

        assert "Linux" in _guess_os(64)
        assert "Windows" in _guess_os(128)
        assert "Cisco" in _guess_os(255)
        assert _guess_os(200) == "Unknown (TTL=200)"

    def test_resolve_ip_dedupes_results(self, monkeypatch):
        from scanner.recon import basic_info

        def fake_getaddrinfo(host, port):
            return [
                (2, 1, 6, "", ("93.184.216.34", 0)),
                (2, 1, 6, "", ("93.184.216.34", 0)),  # duplicate collapses
                (10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
            ]

        monkeypatch.setattr(basic_info.socket, "getaddrinfo", fake_getaddrinfo)
        ips = basic_info._resolve_ip("example.com")
        assert set(ips) == {"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"}

    def test_resolve_ip_handles_failure(self, monkeypatch):
        from scanner.recon import basic_info

        def boom(host, port):
            raise basic_info.socket.gaierror("no such host")

        monkeypatch.setattr(basic_info.socket, "getaddrinfo", boom)
        assert basic_info._resolve_ip("nope.invalid") == []

    def test_ping_ttl_parses_reply(self, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info.subprocess, "check_output",
                            lambda *a, **k: b"Reply from 1.2.3.4: bytes=32 time=1ms TTL=57")
        assert basic_info._ping_ttl("1.2.3.4") == 57

    def test_ping_ttl_returns_none_on_no_match_or_error(self, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info.subprocess, "check_output", lambda *a, **k: b"no ttl here")
        assert basic_info._ping_ttl("1.2.3.4") is None

        def boom(*a, **k):
            raise basic_info.subprocess.TimeoutExpired(cmd="ping", timeout=5)

        monkeypatch.setattr(basic_info.subprocess, "check_output", boom)
        assert basic_info._ping_ttl("1.2.3.4") is None

    def test_run_full_metadata(self, engine_factory, base_url, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info, "_resolve_ip", lambda host: ["93.184.216.34"])
        monkeypatch.setattr(basic_info, "_ping_ttl", lambda ip: 64)
        eng = engine_factory({
            base_url: httpx.Response(
                200,
                headers={"server": "nginx/1.25.3", "x-powered-by": "PHP/8.2",
                         "content-type": "text/html; charset=utf-8"},
                text="<html><head><title>  Example Domain  </title></head></html>"),
        })
        titles = {f.title: f for f in basic_info.run(eng)}
        assert "IP Address" in titles and "93.184.216.34" in titles["IP Address"].raw["ips"]
        assert "HTTP Response Time" in titles
        assert titles["Server Header"].raw["server"] == "nginx/1.25.3"
        assert titles["X-Powered-By Header"].raw["x_powered_by"] == "PHP/8.2"
        assert "text/html" in titles["Content-Type"].raw["content_type"]
        assert titles["Page Title"].raw["page_title"] == "Example Domain"
        assert "Linux" in titles["OS Fingerprint (TTL)"].title or \
               "Linux" in titles["OS Fingerprint (TTL)"].description

    def test_run_no_dns_skips_ip_and_ttl(self, engine_factory, base_url, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info, "_resolve_ip", lambda host: [])
        # _ping_ttl must never be called when there is no IP.
        monkeypatch.setattr(basic_info, "_ping_ttl",
                            lambda ip: (_ for _ in ()).throw(AssertionError("ping called")))
        eng = engine_factory({base_url: httpx.Response(200, text="<html></html>")})
        titles = {f.title for f in basic_info.run(eng)}
        assert "IP Address" not in titles and "OS Fingerprint (TTL)" not in titles
        assert "HTTP Response Time" in titles

    def test_run_survives_request_failure(self, engine_factory, base_url, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info, "_resolve_ip", lambda host: ["10.0.0.1"])
        monkeypatch.setattr(basic_info, "_ping_ttl", lambda ip: None)
        eng = engine_factory({base_url: httpx.Response(200, text="<html></html>")})

        def boom():
            raise httpx.ConnectError("down")

        monkeypatch.setattr(eng, "get", boom)
        titles = {f.title for f in basic_info.run(eng)}
        # IP still resolved, HTTP block swallowed the error, no crash.
        assert "IP Address" in titles and "HTTP Response Time" not in titles

    def test_run_survives_title_parse_failure(self, engine_factory, base_url, monkeypatch):
        from scanner.recon import basic_info

        monkeypatch.setattr(basic_info, "_resolve_ip", lambda host: [])
        monkeypatch.setattr(basic_info, "BeautifulSoup",
                            lambda *a, **k: (_ for _ in ()).throw(ValueError("bad html")))
        eng = engine_factory({base_url: httpx.Response(200, text="<title>x</title>")})
        titles = {f.title for f in basic_info.run(eng)}
        # The title parse blew up but the rest of the response block still produced findings.
        assert "HTTP Response Time" in titles and "Page Title" not in titles


class TestWhoisLookup:
    """Offline coverage for WHOIS parsing, domain reduction and expiry logic."""

    @pytest.mark.parametrize("host,expected,platform", [
        ("example.com", "example.com", False),
        ("www.example.com", "example.com", False),
        ("a.b.example.com", "example.com", False),
        ("shop.example.co.uk", "example.co.uk", False),
        ("foo.vercel.app", None, True),
        ("netlify.app", None, True),
        ("93.184.216.34", None, False),
        ("", None, False),
    ])
    def test_registrable_domain(self, host, expected, platform):
        from scanner.recon.whois_lookup import _registrable_domain

        domain, is_platform = _registrable_domain(host)
        assert domain == expected and is_platform == platform

    def test_normalize_date_unwraps_and_filters(self):
        from scanner.recon.whois_lookup import _normalize_date

        dt = datetime(2020, 1, 1, tzinfo=timezone.utc)
        assert _normalize_date([dt, "later"]) == dt
        assert _normalize_date(dt) == dt
        assert _normalize_date([]) is None
        assert _normalize_date("not a date") is None

    @staticmethod
    def _eng(url="https://example.com"):
        from _support import ScanEngine
        return ScanEngine(url, rate_delay=0)

    def test_run_skips_when_lib_missing(self, monkeypatch):
        from scanner.recon import whois_lookup

        monkeypatch.setattr(whois_lookup, "whois", None)
        out = whois_lookup.run(self._eng())
        assert len(out) == 1 and "Skipped" in out[0].title

    def test_run_skips_platform_subdomain(self, monkeypatch):
        from scanner.recon import whois_lookup

        monkeypatch.setattr(whois_lookup, "whois", object())  # present but never called
        out = whois_lookup.run(self._eng("https://foo.vercel.app"))
        assert len(out) == 1 and "Not Applicable" in out[0].title
        assert "hosting platform" in out[0].description

    def test_run_skips_bare_ip(self, monkeypatch):
        from scanner.recon import whois_lookup

        monkeypatch.setattr(whois_lookup, "whois", object())
        out = whois_lookup.run(self._eng("https://93.184.216.34"))
        assert len(out) == 1 and "not a registrable domain" in out[0].description

    def test_run_full_record_and_expiry_warning(self, monkeypatch):
        import types

        from scanner.recon import whois_lookup

        soon = datetime.now(timezone.utc) + timedelta(days=10)
        created = datetime(2015, 6, 1, tzinfo=timezone.utc)
        fake = types.SimpleNamespace(
            registrar="Example Registrar LLC",
            creation_date=[created],
            expiration_date=soon,
            name_servers=["NS1.EXAMPLE.COM", "ns2.example.com", None],
            country="US",
        )
        monkeypatch.setattr(whois_lookup, "whois",
                            types.SimpleNamespace(whois=lambda domain: fake))
        out = {f.title: f for f in whois_lookup.run(self._eng())}
        assert out["WHOIS Registrar"].raw["registrar"] == "Example Registrar LLC"
        assert out["Domain Creation Date"].raw["creation_date"].startswith("2015-06-01")
        assert out["Domain Expiration Date"].raw["days_remaining"] <= 10
        assert out["Name Servers"].raw["name_servers"] == ["ns1.example.com", "ns2.example.com"]
        assert out["Registrant Country"].raw["country"] == "US"
        warn = out["Domain Expiring Soon"]
        assert warn.severity == Severity.MEDIUM

    def test_run_no_expiry_warning_when_far_out(self, monkeypatch):
        import types

        from scanner.recon import whois_lookup

        far = datetime.now(timezone.utc) + timedelta(days=400)
        fake = types.SimpleNamespace(
            registrar=None, creation_date=None, expiration_date=far,
            name_servers=None, country=None,
        )
        monkeypatch.setattr(whois_lookup, "whois",
                            types.SimpleNamespace(whois=lambda domain: fake))
        titles = {f.title for f in whois_lookup.run(self._eng())}
        assert "Domain Expiration Date" in titles and "Domain Expiring Soon" not in titles

    def test_run_returns_empty_on_query_error(self, monkeypatch):
        import types

        from scanner.recon import whois_lookup

        def boom(domain):
            raise OSError("socket error")

        monkeypatch.setattr(whois_lookup, "whois", types.SimpleNamespace(whois=boom))
        assert whois_lookup.run(self._eng()) == []
