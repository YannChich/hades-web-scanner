"""test_vulns — WebScan unit tests.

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


class TestSSRFAccuracy:
    def test_ssrf_detect_ignores_reflected_payload(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test

        inj = Injector(
            label="URL parameter 'RetURL'",
            param="RetURL",
            inject=lambda p: _resp(_REFLECTED_PAGE),
            proof=lambda p: "https://t/?RetURL=" + p,
            url="https://t/?RetURL=1",
        )
        assert _test(inj) is None  # a reflected URL is NOT SSRF

    def test_ssrf_detect_flags_real_metadata(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _PAYLOADS, _test

        aws_payload = _PAYLOADS[0][0]
        inj = Injector(
            label="URL parameter 'url'",
            param="url",
            inject=lambda p: _resp(_REAL_AWS_META if p == aws_payload else "", 200),
            proof=lambda p: "https://t/?url=" + p,
            url="https://t/?url=1",
        )
        f = _test(inj)
        assert f is not None and "AWS" in f.raw["signal"]

    @staticmethod
    def _payload_for(signal_substr):
        from scanner.vulns.ssrf_detect import _PAYLOADS

        for payload, _re, signal in _PAYLOADS:
            if signal_substr in signal:
                return payload, signal
        raise AssertionError(f"no payload with signal containing {signal_substr!r}")

    @pytest.mark.parametrize(
        "provider,body",
        [
            ("DigitalOcean", '{"droplet_id":123,"region":"nyc1","floating_ip":{"ipv4":{}}}'),
            ("Oracle OCI", '{"availabilityDomain":"AD-1","compartmentId":"ocid1.tenancy.oc1..","ociAdId":"x"}'),
            ("Alibaba", "image-id\nregion-id\nzone-id\ninstance/instance-type\n"),
            ("Azure", '{"compute": {"azEnvironment":"AzurePublicCloud","vmId":"abc","subscriptionId":"s"}}'),
        ],
    )
    def test_ssrf_detects_more_cloud_providers(self, provider, body):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test

        payload, signal = self._payload_for(provider)
        inj = Injector(
            label="URL parameter 'url'",
            param="url",
            inject=lambda p, pay=payload, b=body: _resp(b if p == pay else "", 200),
            proof=lambda p: "https://t/?url=" + p,
            url="https://t/?url=1",
        )
        f = _test(inj)
        assert f is not None and f.raw["signal"] == signal

    def test_ssrf_catches_decimal_ip_bypass(self):
        """A server that blocks the literal 169.254.169.254 but follows its decimal encoding is caught."""
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test

        decimal_payload, signal = self._payload_for("decimal-IP")
        inj = Injector(
            label="URL parameter 'url'",
            param="url",
            inject=lambda p: _resp(_REAL_AWS_META if p == decimal_payload else "", 200),
            proof=lambda p: "https://t/?url=" + p,
            url="https://t/?url=1",
        )
        f = _test(inj)
        assert f is not None and f.raw["signal"] == signal

    def test_engage_ssrf_ignores_reflected_page(self):
        from scanner.offensive.engage import _exploit_ssrf
        from scanner.vulns._common import Injector

        inj = Injector(
            label="URL parameter 'RetURL'",
            param="RetURL",
            inject=lambda p: _resp(_REFLECTED_PAGE),
            proof=lambda p: "https://t/?RetURL=" + p,
            url="https://t/?RetURL=1",
        )
        assert _exploit_ssrf(inj, None) is None

    def test_engage_ssrf_proves_on_real_metadata(self):
        from scanner.offensive.engage import _exploit_ssrf
        from scanner.vulns._common import Injector

        inj = Injector(
            label="URL parameter 'url'",
            param="url",
            inject=lambda p: _resp("ami-id\ninstance-id\nlocal-ipv4\niam/security-credentials/role"),
            proof=lambda p: "https://t/?url=" + p,
            url="https://t/?url=1",
        )
        res = _exploit_ssrf(inj, None)
        assert res is not None and res.raw["engage_category"] == "ssrf_read"


class TestSSIDetect:
    """ssi_detect — Server-Side Includes injection (CWE-97), proof-by-evaluation."""

    @staticmethod
    def _server(mode="date", benign_date=False):
        """A server that is SSI-vulnerable for one directive family (*mode*). `benign_date=True`
        simulates a dynamic page that already shows a DD-Mon-YYYY date for ANY value."""
        from urllib.parse import unquote

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = unquote(parse_qs(urlparse(str(req.url)).query).get("p", [""])[0])
                body = "<html><body>Results for: "
                if benign_date:
                    body += "cached 01-Jan-2026 — "
                if '<!--#echo var="DATE_GMT"' in val:
                    body += "Thursday, 03-Dec-2026 14:30:00 GMT" if mode == "date" else val
                elif "<!--#printenv" in val:
                    body += (
                        "SERVER_SOFTWARE=Apache/2.4.52\nDOCUMENT_ROOT=/var/www/html\nSERVER_PROTOCOL=HTTP/1.1"
                        if mode == "env"
                        else val
                    )
                else:
                    body += val
                return httpx.Response(200, text=body + "</body></html>", headers={"content-type": "text/html"})

        return _T()

    def test_date_directive_evaluated_is_high_verified(self, base_url):
        from scanner.vulns.ssi_detect import run

        eng = _inj_engine(base_url, self._server("date"), f"{base_url}/p?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high, "an evaluated SSI date directive must be flagged HIGH"
        f = high[0]
        assert f.verified is True and f.cwe == "CWE-97"
        assert f.raw["vector"] == "echo DATE_GMT"
        assert "nuclei" in f.redteam_tools

    def test_date_local_only_server_detected(self, base_url):
        """A server that leaves DATE_GMT empty but evaluates DATE_LOCAL must still be caught."""
        from urllib.parse import unquote

        from scanner.vulns.ssi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = unquote(parse_qs(urlparse(str(req.url)).query).get("p", [""])[0])
                if '<!--#echo var="DATE_LOCAL"' in val:
                    out = "Thursday, 03-Dec-2026 09:30:00 EST"
                elif '<!--#echo var="DATE_GMT"' in val:
                    out = ""  # GMT not populated → empty, no token
                else:
                    out = val
                return httpx.Response(200, text=f"<html>On: {out}</html>", headers={"content-type": "text/html"})

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["vector"] == "echo DATE_LOCAL"

    def test_printenv_directive_evaluated(self, base_url):
        from scanner.vulns.ssi_detect import run

        eng = _inj_engine(base_url, self._server("env"), f"{base_url}/p?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["vector"] == "printenv"
        assert "CGI environment" in high[0].raw["verification"]

    def test_literal_reflection_not_flagged(self, base_url):
        """A server that echoes the directive verbatim (never evaluates it) must NOT false-positive."""
        from scanner.vulns.ssi_detect import run

        eng = _inj_engine(base_url, self._server("none"), f"{base_url}/p?p=1")
        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.HIGH]
        assert any("None Detected" in f.title for f in findings)

    def test_baseline_date_suppresses_fp(self, base_url):
        """A dynamic page already showing a date for any value must not be mistaken for SSI."""
        from scanner.vulns.ssi_detect import run

        eng = _inj_engine(base_url, self._server("date", benign_date=True), f"{base_url}/p?p=1")
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]

    def test_safe_mode_skips(self, base_url):
        import config
        from scanner.vulns.ssi_detect import run

        eng = _inj_engine(base_url, self._server("date"), f"{base_url}/p?p=1")
        eng._rate_limiter._delay = config.SAFE_MODE_RATE_DELAY
        findings = run(eng)
        assert findings and findings[0].severity == Severity.INFO and "Safe Mode" in findings[0].title

    def test_wired_into_profile_and_taxonomy(self):
        import config

        assert "scanner.vulns.ssi_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["ssi_detect"]["cwe"] == "CWE-97"


class TestSSRFOutOfBand:
    """ssrf_detect's gated (--exploit + --oob-host) out-of-band confirmation pass."""

    @staticmethod
    def _callback_transport(param, *, meta=False):
        """A target that fetches any http://127.0.0.1 URL in *param* (blind SSRF). When *meta*,
        it also returns AWS metadata for the in-band metadata payload so an in-band finding exists."""

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                val = (parse_qs(urlparse(str(request.url)).query).get(param) or [""])[0]
                if val.startswith("http://127.0.0.1"):
                    try:
                        httpx.get(val, timeout=2)
                    except Exception:
                        pass
                    return httpx.Response(200, text="ok")
                if meta and "169.254.169.254" in val:
                    return httpx.Response(200, text="ami-id\ninstance-id\nlocal-ipv4\niam/security-credentials/role")
                return httpx.Response(200, text="ok")

        return _T()

    def _engine(self, transport, *, exploit, host="127.0.0.1"):
        eng = ScanEngine("http://target.test/vuln?url=1", rate_delay=0, exploit=exploit, oob_host=host, oob_port=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        eng.oob_wait = 0.5
        return eng

    def test_blind_ssrf_proven_out_of_band(self):
        from scanner.vulns import ssrf_detect

        eng = self._engine(self._callback_transport("url"), exploit=True)
        findings = ssrf_detect.run(eng)
        oob = [f for f in findings if f.raw.get("oob_confirmed")]
        assert oob, "a blind SSRF should be proven via the out-of-band callback"
        assert oob[0].severity is Severity.HIGH
        assert oob[0].verified is True
        assert oob[0].raw.get("source_ip") == "127.0.0.1"

    def test_in_band_finding_upgraded_by_callback(self):
        from scanner.vulns import ssrf_detect

        eng = self._engine(self._callback_transport("url", meta=True), exploit=True)
        findings = ssrf_detect.run(eng)
        real = [f for f in findings if f.raw.get("parameter") == "url" and f.raw.get("oob_confirmed")]
        assert real, "the in-band SSRF finding should be upgraded, not duplicated"
        assert real[0].severity is Severity.HIGH  # MEDIUM in-band → HIGH once OOB-proven
        assert "169.254.169.254" in str(real[0].raw.get("payload", "")) or real[0].raw.get("signal")

    def test_no_oob_without_exploit_flag(self):
        from scanner.vulns import ssrf_detect

        eng = self._engine(self._callback_transport("url"), exploit=False)
        findings = ssrf_detect.run(eng)
        assert not any(f.raw.get("oob_confirmed") for f in findings)


class TestXxeOutOfBand:
    """xxe_detect's gated (--exploit + --oob-host) out-of-band confirmation pass."""

    @staticmethod
    def _callback_transport(*, disclose=False):
        """A target whose XML parser resolves an external SYSTEM entity to a remote host (blind XXE).
        When *disclose*, it also returns /etc/passwd for a file:// entity so an in-band finding exists."""
        import re as _re

        passwd = "root:x:0:0:root:/root:/bin/bash\n"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                body = req.content.decode(errors="ignore")
                if disclose and "file:///etc/passwd" in body:
                    return httpx.Response(200, text=f"<hades>{passwd}</hades>")
                m = _re.search(r'ENTITY xxe SYSTEM "(http://127\.0\.0\.1[^"]+)"', body)
                if m:
                    try:
                        httpx.get(m.group(1), timeout=2)
                    except Exception:
                        pass
                return httpx.Response(200, text="<ok/>")

        return _T()

    def _engine(self, base_url, transport, *, exploit):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0, exploit=exploit, oob_host="127.0.0.1", oob_port=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[], forms=[]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        eng.oob_wait = 0.5
        return eng

    def test_blind_xxe_proven_out_of_band(self, base_url):
        from scanner.vulns.xxe_detect import run

        findings = run(self._engine(base_url, self._callback_transport(), exploit=True))
        oob = [f for f in findings if f.raw.get("oob_confirmed")]
        assert oob, "a blind XXE should be proven via the out-of-band callback"
        assert oob[0].severity is Severity.HIGH
        assert oob[0].verified is True
        assert oob[0].raw.get("source_ip") == "127.0.0.1"

    def test_in_band_finding_upgraded_by_callback(self, base_url):
        from scanner.vulns.xxe_detect import run

        findings = run(self._engine(base_url, self._callback_transport(disclose=True), exploit=True))
        upgraded = [f for f in findings if f.raw.get("oob_confirmed")]
        assert upgraded, "the in-band XXE finding should be upgraded, not duplicated"
        assert upgraded[0].severity is Severity.HIGH
        # one finding for the endpoint, not an in-band + a separate OOB duplicate
        assert len([f for f in findings if f.severity is Severity.HIGH]) == 1

    def test_no_oob_without_exploit_flag(self, base_url):
        from scanner.vulns.xxe_detect import run

        findings = run(self._engine(base_url, self._callback_transport(), exploit=False))
        assert not any(f.raw.get("oob_confirmed") for f in findings)


class TestXxeDetect:
    def _eng(self, base_url, transport, parametrised=None, forms=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(
                parametrised_urls=parametrised or [],
                forms=forms or [],
            )
        )
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_file_disclosure_is_high_and_verified(self, base_url):
        """An external entity that returns /etc/passwd content is confirmed XXE (HIGH, verified)."""
        from scanner.vulns.xxe_detect import run

        passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                body = req.content.decode(errors="ignore")
                if "file:///etc/passwd" in body:
                    return httpx.Response(200, text=f"<hades>{passwd}</hades>")
                return httpx.Response(200, text="<ok/>")

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high, "Expected HIGH finding for file disclosure via XXE"
        assert high[0].raw["verified"] is True
        assert "passwd" in high[0].raw["signal"].lower()

    def test_entity_expansion_canary_is_verified_medium(self, base_url):
        """A parser that expands our benign internal entity proves entity processing (MEDIUM, verified)."""
        import re as _re

        from scanner.vulns.xxe_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                body = req.content.decode(errors="ignore")
                # Simulate real expansion: return ONLY the expanded value as element text,
                # never the raw <!ENTITY ...> declaration (which would be mere reflection).
                m = _re.search(r"HADES-XXE-[0-9a-f]+", body)
                if m and "ENTITY probe" in body:
                    return httpx.Response(200, text=f"<hades>{m.group(0)}</hades>")
                return httpx.Response(200, text="<ok/>")

        findings = run(self._eng(base_url, _T()))
        med = [f for f in findings if f.severity == Severity.MEDIUM and f.raw.get("verified")]
        assert med and "expansion" in med[0].title.lower()

    def test_reflected_request_body_is_not_flagged(self, base_url):
        """A server that echoes the raw XML body verbatim (no parsing) must NOT be flagged."""
        from scanner.vulns.xxe_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=req.content.decode(errors="ignore"))

        findings = run(self._eng(base_url, _T()))
        assert all(f.severity == Severity.INFO for f in findings)

    def test_parser_error_signature_is_unverified_medium(self, base_url):
        """A parser error that appears ONLY for our DTD probe (not a benign DTD-free body) is an
        unverified MEDIUM indicator."""
        from scanner.vulns.xxe_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                body = req.content.decode(errors="ignore")
                # Realistic parser: the external-entity error fires only when a DTD/ENTITY is declared,
                # never for the benign <hades>ok</hades> baseline the module posts.
                if "ENTITY" in body or "DOCTYPE" in body:
                    return httpx.Response(500, text="Warning: simplexml_load_string(): failed to load external entity")
                return httpx.Response(200, text="<ok/>")

        findings = run(self._eng(base_url, _T()))
        med = [f for f in findings if f.severity == Severity.MEDIUM]
        assert med and med[0].raw["verified"] is False

    def test_generic_xml_error_page_is_not_flagged(self, base_url):
        """An endpoint that returns the external-entity error for ANY body (even a DTD-free one) is a
        static/generic error page, not entity evidence — it must be suppressed."""
        from scanner.vulns.xxe_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(500, text="Warning: simplexml_load_string(): failed to load external entity")

        findings = run(self._eng(base_url, _T()))
        assert all(f.severity == Severity.INFO for f in findings)

    def test_clean_target_reports_none(self, base_url):
        from scanner.vulns.xxe_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<response>ok</response>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "none detected" in findings[0].title.lower()

    def test_safe_mode_skips_scan(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.xxe_detect import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "safe mode" in findings[0].title.lower()

    def test_candidates_prefer_xml_looking_paths(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.xxe_detect import _candidates

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(parametrised_urls=[f"{base_url}/page?id=1", f"{base_url}/api/soap?wsdl=1"])
        )
        cands = _candidates(eng)
        assert cands[0].endswith("/api/soap")


class TestCVE:
    def test_profile_registered_and_menu(self):
        from config import PROFILE_MODULES

        assert PROFILE_MODULES["cve_scan"] == ["scanner.cve.detector"]

    def test_db_schema_created(self, tmp_path):
        from scanner.cve.db import get_conn

        conn = get_conn(tmp_path / "v.sqlite")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"cves", "cpe_matches", "cpe_dictionary", "exploit_intel", "aliases", "sync_state"} <= tables
        conn.close()

    def test_kev_parser_ingest(self, tmp_path):
        from scanner.cve import kev_parser
        from scanner.cve.db import get_conn

        conn = get_conn(tmp_path / "v.sqlite")
        assert kev_parser.ingest(conn, _MOCK_KEV) == 1
        row = conn.execute("SELECT kev, kev_product FROM exploit_intel WHERE cve_id='CVE-2021-23017'").fetchone()
        assert row["kev"] == 1 and row["kev_product"] == "nginx"
        conn.close()

    def test_epss_parser(self, tmp_path):
        from scanner.cve import epss_parser
        from scanner.cve.db import get_conn

        assert epss_parser.parse(_MOCK_EPSS) == [("CVE-2021-23017", 0.91, 0.99), ("CVE-0000-0001", 0.02, 0.10)]
        conn = get_conn(tmp_path / "v.sqlite")
        epss_parser.ingest(conn, _MOCK_EPSS)
        assert conn.execute("SELECT epss FROM exploit_intel WHERE cve_id='CVE-2021-23017'").fetchone()["epss"] == 0.91
        conn.close()

    def test_epss_parser_skips_junk_lines(self):
        from scanner.cve import epss_parser

        csv_text = (
            "#model_version:v2025.03.14\n"       # comment line, skipped
            "cve,epss,percentile\n"               # header, skipped
            "\n"                                   # blank line, skipped
            "CVE-1,notanumber,0.5\n"              # bad float -> ValueError, skipped
            "CVE-2,0.3\n"                          # too few columns, skipped
            "CVE-3,0.42,0.88\n"                   # the one good row
        )
        assert epss_parser.parse(csv_text) == [("CVE-3", 0.42, 0.88)]

    def test_nvd_parser(self, tmp_path):
        from scanner.cve import nvd_parser
        from scanner.cve.db import get_conn

        cve_row, matches = nvd_parser.parse_vulnerability(_MOCK_NVD["vulnerabilities"][0])
        assert cve_row["cvss_score"] == 9.8 and cve_row["cwe"] == "CWE-787"
        assert matches[0]["vendor"] == "nginx" and matches[0]["version_end_excluding"] == "1.21.0"
        conn = get_conn(tmp_path / "v.sqlite")
        assert nvd_parser.ingest(conn, _MOCK_NVD) == 1
        assert conn.execute("SELECT COUNT(*) FROM cpe_matches WHERE vendor='nginx'").fetchone()[0] == 1
        conn.close()

    def test_alias_and_cpe_matching(self):
        from scanner.cve.alias_matcher import normalize
        from scanner.cve.cpe_matcher import candidates
        from scanner.cve.models import DetectedTech

        assert normalize("nginx")["cpe_prefix"] == "cpe:2.3:a:nginx:nginx"
        cands = candidates(DetectedTech(name="nginx", version="1.18.0", source="Server header"))
        assert cands and cands[0].product == "nginx"
        # nginx is indexed in NVD under both `nginx:nginx` and (post-F5-acquisition) `f5:nginx`;
        # candidates() must emit the alternate vendor or most modern nginx CVEs are missed.
        vendors = {c.vendor for c in cands}
        assert {"nginx", "f5"} <= vendors

    def test_expanded_alias_coverage(self):
        """Newly-mapped web/service products must resolve to their NVD-verified CPEs."""
        from scanner.cve.cpe_matcher import candidates
        from scanner.cve.models import DetectedTech

        expect = {
            "OpenSSH": "openbsd:openssh",
            "PrestaShop": "prestashop:prestashop",
            "Symfony": "sensiolabs:symfony",
            "OpenCart": "opencart:opencart",
            "Jenkins": "jenkins:jenkins",
            "MariaDB": "mariadb:mariadb",
            "Varnish": "varnish-cache:varnish",
            "Exim": "exim:exim",
            "vsftpd": "beasts:vsftpd",
        }
        for name, prefix in expect.items():
            cands = candidates(DetectedTech(name=name, source="banner", evidence=name))
            assert cands and any(c.cpe_prefix == f"cpe:2.3:a:{prefix}" for c in cands), name

    def test_apache_http_vs_tomcat_ambiguity(self):
        from scanner.cve.cpe_matcher import candidates
        from scanner.cve.models import DetectedTech

        http = candidates(DetectedTech(name="Apache", type="web_server", source="Server header"))
        assert http and http[0].product == "http_server"
        tomcat = candidates(DetectedTech(name="Apache Tomcat", source="header"))
        assert tomcat and tomcat[0].product == "tomcat"
        # bare 'apache' whose evidence mentions tomcat must NOT be matched as http_server
        ambiguous = candidates(DetectedTech(name="Apache", source="Server: Apache-Coyote tomcat"))
        assert ambiguous == []
        # 'apache' with no web/server/http evidence at all is too ambiguous to match.
        assert candidates(DetectedTech(name="Apache", source="banner", evidence="foo")) == []

    def test_normalize_edge_cases(self, monkeypatch, tmp_path):
        from scanner.cve import alias_matcher as am

        # Empty name -> None; unknown name -> None.
        assert am.normalize("") is None
        assert am.normalize("  ") is None
        assert am.normalize("definitely-not-a-product-xyz") is None

        # Whole-word fallback: a known alias appearing as one word in a longer name resolves.
        entry = am.normalize("nginx server")
        assert entry and entry["cpe_prefix"].startswith("cpe:2.3:a:nginx")

        # load_aliases tolerates a missing/garbage file (OSError/ValueError -> {}).
        am.load_aliases.cache_clear()
        monkeypatch.setattr(am, "ALIASES_PATH", tmp_path / "does-not-exist.json")
        assert am.load_aliases() == {}
        am.load_aliases.cache_clear()
        bad = tmp_path / "bad.json"
        bad.write_text("{ not valid json", encoding="utf-8")
        monkeypatch.setattr(am, "ALIASES_PATH", bad)
        assert am.load_aliases() == {}
        am.load_aliases.cache_clear()   # restore the real table for later tests

    def test_cpe_candidates_java_javascript_and_node_guards(self):
        from scanner.cve.cpe_matcher import candidates
        from scanner.cve.models import DetectedTech

        # 'java' with JavaScript-ish evidence must NOT resolve (no Java CVEs for JS).
        assert candidates(DetectedTech(name="java", type="js_library",
                                       source="x", evidence="javascript")) == []
        # 'javascript'/'js' never resolve to a product.
        assert candidates(DetectedTech(name="javascript", source="x")) == []
        assert candidates(DetectedTech(name="js", source="x")) == []
        # A Node.js runtime alias must not be matched from a generic JS-library detection.
        assert candidates(DetectedTech(name="node.js", type="js_library", source="x")) == []

    def test_version_compare_and_range(self):
        from scanner.cve.version_matcher import in_affected_range, version_compare, version_known

        assert version_compare("1.18.0", "1.21.0") < 0
        assert version_compare("1.0.0", "1.0.0-rc1") > 0  # release > pre-release
        assert version_compare("2.0", "2.0.0") == 0
        assert not version_known("") and version_known("1.2.3")
        m = {"version_start_including": "0.6.18", "version_end_excluding": "1.21.0"}
        assert in_affected_range("1.18.0", m) is True
        assert in_affected_range("1.21.0", m) is False  # excluded upper bound
        assert in_affected_range("0.5", m) is False

    def test_version_compare_prerelease_word_ordering(self):
        from scanner.cve.version_matcher import version_compare

        # Pre-release words sort by rank: alpha < beta < rc.
        assert version_compare("1.0.0-alpha", "1.0.0-beta") < 0
        assert version_compare("1.0.0-rc", "1.0.0-beta") > 0
        # Equal ranks fall back to a lexical tie-break (unknown words rank the same).
        assert version_compare("1.0.0-foo", "1.0.0-foo") == 0
        assert version_compare("1.0.0-foo", "1.0.0-bar") > 0
        # A numeric token at a slot beats a word at the same slot (both directions).
        assert version_compare("1.0.0", "1.0.rc") > 0   # numeric '0' vs word 'rc'
        assert version_compare("1.0.rc", "1.0.0") < 0

    def test_in_affected_range_all_bound_branches(self):
        from scanner.cve.version_matcher import in_affected_range

        # Unknown version -> never in range.
        assert in_affected_range("", {"version_end_excluding": "2.0"}) is False
        # Exact-version match.
        assert in_affected_range("1.2.3", {"exact_version": "1.2.3"}) is True
        assert in_affected_range("1.2.4", {"exact_version": "1.2.3"}) is False
        # Vulnerable but unbounded -> every version affected.
        assert in_affected_range("9.9.9", {}) is True
        # start_including lower bound (below -> excluded).
        assert in_affected_range("1.0", {"version_start_including": "1.5"}) is False
        # start_excluding (equal to the bound -> excluded).
        assert in_affected_range("1.5", {"version_start_excluding": "1.5"}) is False
        # end_including (above -> excluded; equal -> included).
        assert in_affected_range("2.1", {"version_end_including": "2.0"}) is False
        assert in_affected_range("2.0", {"version_end_including": "2.0"}) is True
        # end_excluding (equal -> excluded).
        assert in_affected_range("2.0", {"version_end_excluding": "2.0"}) is False

    def test_affected_range_str_variants(self):
        from scanner.cve.version_matcher import affected_range_str

        assert affected_range_str({"exact_version": "1.2.3"}) == "= 1.2.3"
        full = affected_range_str({
            "version_start_including": "1.0",
            "version_start_excluding": "0.9",
            "version_end_including": "2.0",
            "version_end_excluding": "2.1",
        })
        assert ">= 1.0" in full and "> 0.9" in full and "<= 2.0" in full and "< 2.1" in full
        # No bounds at all -> the catch-all label.
        assert affected_range_str({}) == "all versions"

    def test_classify_levels(self):
        from scanner.cve.version_matcher import classify

        m = {"version_end_excluding": "1.21.0"}
        assert classify("1.18.0", m, 0.9) == "CONFIRMED"
        assert classify("1.18.0", m, 0.6) == "LIKELY"
        assert classify("", m, 0.9) == "POSSIBLE"  # unknown version
        assert classify("2.0.0", m, 0.9) is None  # not in range -> skip

    def test_priority_scoring(self):
        from scanner.cve.prioritizer import priority_score, severity_from_score

        hi = priority_score(9.8, 0.91, kev=True, internet_exposed=True, confidence="CONFIRMED")
        lo = priority_score(9.8, 0.91, kev=True, internet_exposed=True, confidence="POSSIBLE")
        assert hi >= 90 and severity_from_score(hi) == "critical"
        assert lo < hi  # confidence multiplier bites
        assert severity_from_score(5) == "info" and severity_from_score(45) == "medium"
        # The full severity ladder, including the high/low bands.
        assert severity_from_score(95) == "critical"
        assert severity_from_score(70) == "high"
        assert severity_from_score(10) == "low"
        # A missing CVSS/EPSS contributes nothing but never crashes.
        assert priority_score(None, None, kev=False, internet_exposed=False,
                              confidence="INFO") == 0

    def test_unknown_version_top10_noise_control(self):
        from scanner.cve.detector import _finalize
        from scanner.cve.models import CveFinding

        items = [
            CveFinding(
                cve_id=f"CVE-2020-{i:04d}",
                vendor="nginx",
                product="nginx",
                detected_version="unknown",
                affected_range="all",
                cvss_score=5.0,
                cvss_vector="",
                severity="medium",
                cwe="",
                epss=0.1 * (i % 9),
                epss_percentile=0.5,
                kev=(i == 3),
                confidence="POSSIBLE",
                priority_score=10 + i,
                priority_severity="low",
                evidence="",
                impact="",
                remediation="",
            )
            for i in range(25)
        ]
        kept, notes = _finalize(items)
        assert len(kept) == 10  # capped to top 10
        assert notes and notes[0] == ("nginx", 25)
        assert any(c.kev for c in kept)  # the KEV one survives the cut

    def test_report_to_finding(self):
        from scanner.cve.models import CveFinding
        from scanner.cve.report import to_finding
        from scanner.engine import Severity

        cf = CveFinding(
            cve_id="CVE-2021-23017",
            vendor="nginx",
            product="nginx",
            detected_version="1.18.0",
            affected_range="< 1.21.0",
            cvss_score=9.8,
            cvss_vector="CVSS:3.1",
            severity="critical",
            cwe="CWE-787",
            epss=0.91,
            epss_percentile=0.99,
            kev=True,
            confidence="CONFIRMED",
            priority_score=97,
            priority_severity="critical",
            evidence="Server: nginx/1.18.0",
            impact="off-by-one",
            remediation="upgrade",
            references=["https://nvd"],
        )
        f = to_finding(cf, "https://t")
        assert f.module == "cve_vulnerability" and f.severity is Severity.CRITICAL
        assert f.raw["cve_id"] == "CVE-2021-23017" and f.raw["kev"] is True
        assert f.raw["priority_score"] == 97 and f.cwe == "CWE-787"
        assert f.raw["confidence"] == "high"  # mapped for the scorer

    def test_report_to_finding_no_version_no_epss_no_kev(self):
        """A POSSIBLE finding with no version/epss/kev takes the terse description branches."""
        from scanner.cve.models import CveFinding
        from scanner.cve.report import to_finding

        cf = CveFinding(
            cve_id="CVE-2022-0001",
            vendor="apache",
            product="httpd",
            detected_version="",
            affected_range="all",
            cvss_score=None,
            cvss_vector="",
            severity="medium",
            cwe="",
            epss=None,
            epss_percentile=None,
            kev=False,
            confidence="POSSIBLE",
            priority_score=30,
            priority_severity="low",
            evidence="",
            impact="",
            remediation="",
            references=[],
        )
        f = to_finding(cf, "https://t")
        assert "CVSS n/a" in f.description and "EPSS" not in f.description
        assert "CISA KEV" not in f.description
        assert f.raw["confidence"] == "low" and f.raw["proof_url"] == ""

    def test_report_render_panel(self, capsys):
        """render_panel reconstructs the CVE panel from each Finding's raw (lines 60-77)."""
        from scanner.cve.models import CveFinding
        from scanner.cve.report import render_panel, to_finding

        crit = to_finding(CveFinding(
            cve_id="CVE-2021-23017", vendor="nginx", product="nginx",
            detected_version="1.18.0", affected_range="< 1.21.0", cvss_score=9.8,
            cvss_vector="CVSS:3.1", severity="critical", cwe="CWE-787", epss=0.91,
            epss_percentile=0.99, kev=True, confidence="CONFIRMED", priority_score=97,
            priority_severity="critical", evidence="Server: nginx/1.18.0", impact="x",
            remediation="upgrade", references=["https://nvd"]), "https://t")
        # A second one with no epss/cvss/kev to drive the 'n/a'/'no' branches.
        low = to_finding(CveFinding(
            cve_id="CVE-2022-0002", vendor="apache", product="httpd",
            detected_version="", affected_range="all", cvss_score=None,
            cvss_vector="", severity="medium", cwe="", epss=None,
            epss_percentile=None, kev=False, confidence="LIKELY", priority_score=40,
            priority_severity="medium", evidence="", impact="", remediation="",
            references=[]), "https://t")

        render_panel([crit, low])
        out = capsys.readouterr().out
        assert "CVE Vulnerability Intelligence" in out
        assert "CVE-2021-23017" in out
        assert "1 critical" in out and "1 in CISA KEV" in out

    def test_report_render_panel_noop_when_no_cve(self, capsys):
        """No CVE findings (or only the info-category ones) renders nothing."""
        from scanner.cve.report import render_panel
        from scanner.engine import Finding, Severity

        # An unrelated finding plus a cve 'info'-category one: both filtered out.
        unrelated = Finding(module="headers_check", title="x", description="",
                             severity=Severity.LOW, recommendation="")
        info = Finding(module="cve_vulnerability", title="i", description="",
                       severity=Severity.INFO, recommendation="",
                       raw={"cve_category": "info", "cve_id": "CVE-0000-0000"})
        render_panel([unrelated, info])
        assert capsys.readouterr().out == ""

    def test_update_if_missing_and_stale(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        built = {"n": 0}
        monkeypatch.setattr(fd, "build_database", lambda: built.__setitem__("n", built["n"] + 1) or True)
        assert fd.update_vulndb_if_missing() is True and built["n"] == 1  # missing -> build
        monkeypatch.setattr(fd, "db_age_days", lambda *a: 10.0)
        monkeypatch.setattr(fd, "db_exists", lambda *a: True)
        assert fd.update_vulndb_if_stale(7) is True and built["n"] == 2  # stale -> build again

    def test_detector_end_to_end(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.cve.db import get_conn
        from scanner.cve.epss_parser import ingest as epss_ingest
        from scanner.cve.kev_parser import ingest as kev_ingest
        from scanner.cve.nvd_parser import ingest as nvd_ingest
        from scanner.engine import ScanEngine

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        seed = get_conn(db_file)
        nvd_ingest(seed, _MOCK_NVD)
        kev_ingest(seed, _MOCK_KEV)
        epss_ingest(seed, _MOCK_EPSS)
        seed.close()
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        monkeypatch.setattr(fd, "query_nvd", lambda *a, **k: {})  # rely on the seeded data
        monkeypatch.setattr(detector, "_NVD_DELAY", 0)
        monkeypatch.setattr("scanner.recon.port_scan.run", lambda engine: [])

        class _ServerTransport(httpx.BaseTransport):  # fresh response per request
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(
                    200, text="<html></html>", headers={"server": "nginx/1.18.0", "content-type": "text/html"}
                )

        eng = ScanEngine("https://target.test", rate_delay=0)
        eng._client = httpx.Client(transport=_ServerTransport(), follow_redirects=True, verify=False)
        findings = detector.run(eng)
        cves = [f for f in findings if f.module == "cve_vulnerability" and f.raw.get("cve_id")]
        assert any(f.raw["cve_id"] == "CVE-2021-23017" and f.raw["kev"] for f in cves)
        assert any(f.raw["cve_confidence"] == "CONFIRMED" for f in cves)

    def test_service_banner_parsing(self):
        from scanner.cve.detector import _parse_banner

        assert ("OpenSSH", "8.2p1") in _parse_banner("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")
        assert ("ProFTPD", "1.3.5") in _parse_banner("220 ProFTPD 1.3.5 Server ready")
        assert ("vsftpd", "3.0.3") in _parse_banner("220 (vsFTPd 3.0.3)")
        assert any(n == "Exim" and v == "4.94" for n, v in _parse_banner("220 mail ESMTP Exim 4.94"))
        assert ("Postfix", "") in _parse_banner("220 mail.example.com ESMTP Postfix")
        assert _parse_banner("HTTP/1.1 200 OK") == []  # no false product from a protocol token

    def test_nvd_date_windows(self):
        from datetime import datetime, timezone

        from scanner.cve.feed_downloader import _date_windows, _nvd_date

        d = datetime(2024, 1, 1, tzinfo=timezone.utc)
        assert _nvd_date(d) == "2024-01-01T00:00:00.000+00:00"
        # a > 110-day span must be split into multiple NVD-legal windows (each < 120 days)
        wins = _date_windows(datetime(2023, 1, 1, tzinfo=timezone.utc), datetime(2024, 1, 1, tzinfo=timezone.utc))
        assert len(wins) >= 3 and all(isinstance(a, str) and isinstance(b, str) for a, b in wins)

    @staticmethod
    def _mk_nvd_vuln(i: int) -> dict:
        return {
            "cve": {
                "id": f"CVE-9999-{1000 + i}",
                "published": "2024-01-01T00:00:00",
                "lastModified": "2024-02-01T00:00:00",
                "descriptions": [{"lang": "en", "value": f"test vuln {i}"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}, "baseSeverity": "HIGH"}
                    ]
                },
                "weaknesses": [{"description": [{"value": "CWE-79"}]}],
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/x"}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                        "versionStartIncluding": "0.1.0",
                                        "versionEndExcluding": "1.21.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }

    def test_full_corpus_pagination_then_offline_match(self, tmp_path, monkeypatch):
        """Bulk-load paginates the whole corpus locally, then the detector matches with no network."""
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.cve.models import DetectedTech
        from scanner.engine import ScanEngine

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)  # no real sleeping
        corpus = [self._mk_nvd_vuln(i) for i in range(3)]

        def fake_get(_client, params):  # 2 CVEs per page
            start = params["startIndex"]
            page = corpus[start : start + 2]
            return {
                "totalResults": len(corpus),
                "resultsPerPage": len(page),
                "startIndex": start,
                "vulnerabilities": page,
            }

        monkeypatch.setattr(fd, "_nvd_get", fake_get)

        ingested = fd.build_full_nvd()
        assert ingested == 3
        assert fd.nvd_corpus_size() == 3 and fd.has_full_nvd() is True

        # Detector must now run fully offline — query_nvd is forbidden.
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)

        def _boom(*a, **k):
            raise AssertionError("query_nvd must not be called when the full corpus is present")

        monkeypatch.setattr(fd, "query_nvd", _boom)
        monkeypatch.setattr(
            detector,
            "_collect_tech",
            lambda eng: [
                DetectedTech(
                    name="nginx",
                    version="1.18.0",
                    type="web_server",
                    source="Server header",
                    confidence=0.9,
                    evidence="Server: nginx/1.18.0",
                )
            ],
        )

        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        cves = [f for f in findings if f.raw.get("cve_id")]
        assert cves and all(c.raw["cve_id"].startswith("CVE-9999-") for c in cves)
        assert any("offline" in f.description for f in findings if "Summary" in f.title)

    @staticmethod
    def _nginx_vuln(cve_id: str) -> dict:
        return {
            "cve": {
                "id": cve_id,
                "published": "2021-01-01T00:00:00",
                "lastModified": "2021-02-01T00:00:00",
                "descriptions": [{"lang": "en", "value": "x"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"}, "baseSeverity": "HIGH"}
                    ]
                },
                "weaknesses": [],
                "references": [],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                        "versionEndExcluding": "1.21.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }

    def test_cve_year_filter_excludes_pre_2020(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.cve.db import get_conn, set_sync_state
        from scanner.cve.models import DetectedTech
        from scanner.cve.nvd_parser import ingest as nvd_ingest
        from scanner.engine import ScanEngine

        assert detector._cve_year("CVE-2019-1111") == 2019 and detector._cve_year("CVE-7C51") == 0
        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        seed = get_conn(db_file)
        nvd_ingest(seed, {"vulnerabilities": [self._nginx_vuln("CVE-2019-1111")]})
        nvd_ingest(seed, {"vulnerabilities": [self._nginx_vuln("CVE-2021-2222")]})
        set_sync_state(seed, "nvd_full", 2)
        seed.close()
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        monkeypatch.setattr(fd, "query_nvd", lambda *a, **k: {})
        monkeypatch.setattr(
            detector,
            "_collect_tech",
            lambda eng: [
                DetectedTech(
                    name="nginx", version="1.18.0", type="web_server", source="hdr", confidence=0.9, evidence="x"
                )
            ],
        )

        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        ids = {f.raw["cve_id"] for f in findings if f.raw.get("cve_id")}
        assert "CVE-2021-2222" in ids and "CVE-2019-1111" not in ids

    def test_html_badge_links(self):
        from scanner.output import report_html as rh

        assert rh._cwe_url("CWE-79") == "https://cwe.mitre.org/data/definitions/79.html"
        assert rh._mitre_url("T1190") == "https://attack.mitre.org/techniques/T1190/"
        assert rh._mitre_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
        assert rh._owasp_url("A06:2021 Vulnerable and Outdated Components").endswith(
            "A06_2021-Vulnerable_and_Outdated_Components/"
        )
        assert rh._cve_url("CVE-2021-23017") == "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
        assert rh._cve_url("CVE-7C51") == ""  # internal Hades id -> not a CVE link
        assert rh._cvss_url(_FakeF("CVSS:3.1/AV:N/AC:L")).startswith("https://www.first.org/cvss/calculator/3.1#")
        # A rendered CVE finding wraps its badges in <a href> links.
        from scanner.engine import Finding, Severity

        f = Finding(
            module="cve_vulnerability",
            title="CVE-2021-23017",
            description="d",
            severity=Severity.HIGH,
            recommendation="",
            cwe="CWE-787",
            owasp="A06:2021 Vulnerable and Outdated Components",
            mitre=["T1190"],
            cvss=9.8,
            raw={"cve_id": "CVE-2021-23017", "cvss_vector": "CVSS:3.1/AV:N"},
        )
        html_out = rh._refs_html(f, "#ff0000")
        assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-23017"' in html_out
        assert "cwe.mitre.org/data/definitions/787.html" in html_out
        assert "attack.mitre.org/techniques/T1190/" in html_out


class TestCveDetector:
    """Orchestration edge paths in scanner/cve/detector.py (offline)."""

    def test_collect_tech_headers_and_banner(self, monkeypatch):
        import importlib

        from scanner.cve import detector
        from scanner.engine import Finding, ScanEngine, Severity

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html></html>", headers={
                    "server": "nginx/1.18.0",
                    "x-powered-by": "PHP/7.4.3",
                    "content-type": "text/html",
                })

        eng = ScanEngine("https://target.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        # tech_stack / cms_detect contribute a named technology with a version.
        real_import = importlib.import_module

        def fake_import(path):
            if path == "scanner.recon.tech_stack":
                class _M:
                    @staticmethod
                    def run(engine):
                        return [Finding(module="tech_stack", title="WordPress 6.4",
                                        description="", severity=Severity.INFO, recommendation="",
                                        raw={"technology": "WordPress", "version": "6.4",
                                             "category": "cms", "source": "generator"})]
                return _M
            if path == "scanner.web.cms_detect":
                class _M2:
                    @staticmethod
                    def run(engine):
                        return []
                return _M2
            if path == "scanner.recon.port_scan":
                class _M3:
                    @staticmethod
                    def run(engine):
                        return [Finding(module="port_scan", title="ssh", description="",
                                        severity=Severity.INFO, recommendation="",
                                        raw={"banner": "SSH-2.0-OpenSSH_8.2p1", "port": 22,
                                             "service": "ssh"})]
                return _M3
            return real_import(path)

        monkeypatch.setattr(detector.importlib, "import_module", fake_import)
        techs = detector._collect_tech(eng)
        names = {t.name.lower() for t in techs}
        assert "nginx" in names        # Server header
        assert "php" in names          # X-Powered-By header
        assert "wordpress" in names    # tech_stack module
        assert any("openssh" in t.name.lower() for t in techs)  # port banner

    def test_collect_tech_swallows_header_error(self, monkeypatch):
        from scanner.cve import detector
        from scanner.engine import ScanEngine

        eng = ScanEngine("https://target.test", rate_delay=0)

        def _boom():
            raise RuntimeError("network down")

        monkeypatch.setattr(eng, "get", _boom)
        # Every sub-collector import also fails -> empty, but no exception escapes.
        monkeypatch.setattr(detector.importlib, "import_module",
                            lambda p: (_ for _ in ()).throw(ImportError(p)))
        assert detector._collect_tech(eng) == []

    def test_run_db_unavailable(self, monkeypatch):
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.engine import ScanEngine

        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: False)
        monkeypatch.setattr(detector, "db_exists", lambda *a: False)
        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        assert len(findings) == 1 and "Database Unavailable" in findings[0].title

    def test_run_no_techs(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.engine import ScanEngine

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        monkeypatch.setattr(fd, "has_full_nvd", lambda: True)   # offline, no network
        monkeypatch.setattr(detector, "_collect_tech", lambda eng: [])
        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        assert len(findings) == 1 and "No Technologies Identified" in findings[0].title

    def test_run_cve_vulnerability_full_delegates(self, monkeypatch):
        from scanner.cve import detector

        sentinel = ["x"]
        monkeypatch.setattr(detector, "run", lambda engine: sentinel)
        assert detector.run_cve_vulnerability_full(object()) is sentinel

    def test_run_on_demand_nvd_fetch(self, tmp_path, monkeypatch):
        """offline=False: run() fetches NVD per candidate, ingests, and matches (lines 239-242)."""
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.cve.models import DetectedTech
        from scanner.engine import ScanEngine

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        monkeypatch.setattr(fd, "has_full_nvd", lambda: False)   # on-demand mode
        monkeypatch.setattr(detector, "_NVD_DELAY", 0)
        queries = {"n": 0}

        def fake_query_nvd(virtual_match="", keyword="", results=2000):
            queries["n"] += 1
            return _MOCK_NVD   # the nginx CVE payload

        monkeypatch.setattr(fd, "query_nvd", fake_query_nvd)
        monkeypatch.setattr(
            detector, "_collect_tech",
            lambda eng: [DetectedTech(name="nginx", version="1.18.0", type="web_server",
                                      source="Server header", confidence=0.9,
                                      evidence="Server: nginx/1.18.0")],
        )
        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        assert queries["n"] >= 1   # NVD was queried on demand
        cves = [f for f in findings if f.raw.get("cve_id") == "CVE-2021-23017"]
        assert cves and cves[0].raw["detected_version"] == "1.18.0"


class TestCveDb:
    """The local SQLite CVE database helpers (scanner/cve/db.py)."""

    def test_db_exists_missing_and_unsynced_and_synced(self, tmp_path):
        from scanner.cve.db import db_exists, get_conn, set_sync_state

        db_file = tmp_path / "v.sqlite"
        assert db_exists(db_file) is False       # file not created yet

        conn = get_conn(db_file)                 # created, but no sync_state rows
        try:
            assert db_exists(db_file) is False
            set_sync_state(conn, "cisa_kev", 5)  # now a recognised feed is synced
        finally:
            conn.close()
        assert db_exists(db_file) is True

    def test_db_exists_corrupt_file(self, tmp_path):
        from scanner.cve.db import db_exists

        bad = tmp_path / "corrupt.sqlite"
        bad.write_bytes(b"not a sqlite database at all")
        assert db_exists(bad) is False           # sqlite error -> False

    def test_db_age_days_missing_and_unsynced(self, tmp_path):
        from scanner.cve.db import db_age_days, get_conn

        db_file = tmp_path / "v.sqlite"
        assert db_age_days(db_file) is None       # no file

        get_conn(db_file).close()                 # file but no sync rows
        assert db_age_days(db_file) is None

    def test_db_age_days_recent_and_naive(self, tmp_path):
        from datetime import datetime

        from scanner.cve.db import db_age_days, get_conn, set_sync_state

        db_file = tmp_path / "v.sqlite"
        conn = get_conn(db_file)
        try:
            set_sync_state(conn, "cisa_kev", 1)   # last_sync = now (tz-aware)
        finally:
            conn.close()
        age = db_age_days(db_file)
        assert age is not None and 0 <= age < 1

        # A naive stored timestamp is coerced to UTC, not crashed on.
        conn = get_conn(db_file)
        try:
            conn.execute(
                "UPDATE sync_state SET last_sync=? WHERE source='cisa_kev'",
                (datetime(2024, 1, 1, 0, 0, 0).isoformat(),),  # naive
            )
            conn.commit()
        finally:
            conn.close()
        naive_age = db_age_days(db_file)
        assert naive_age is not None and naive_age > 100  # well over a year old

    def test_db_age_days_corrupt_file(self, tmp_path):
        from scanner.cve.db import db_age_days

        bad = tmp_path / "corrupt.sqlite"
        bad.write_bytes(b"\x00\x01garbage")
        assert db_age_days(bad) is None           # sqlite error -> None


class TestFeedDownloader:
    """The free-feed / NVD sync helpers (scanner/cve/feed_downloader.py).

    Fully offline: httpx is stubbed via a fake _client and NVD pages via _nvd_get,
    and the sqlite DB lives under tmp_path.
    """

    class _FakeResp:
        def __init__(self, *, status=200, json_data=None, content=b""):
            self.status_code = status
            self._json = json_data if json_data is not None else {}
            self.content = content

        def raise_for_status(self):
            return self

        def json(self):
            return self._json

    class _FakeClient:
        """Context-manager stand-in for httpx.Client; routes get() through a handler."""

        def __init__(self, handler):
            self._handler = handler

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, params=None):
            return self._handler(url, params)

    def test_nvd_delay_and_client_headers_with_key(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        monkeypatch.setenv("NVD_API_KEY", "secret-key")
        assert fd._nvd_delay() == fd._NVD_KEY_DELAY
        c = fd._client()
        try:
            assert c.headers["apiKey"] == "secret-key"
        finally:
            c.close()

    def test_nvd_delay_without_key(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        monkeypatch.delenv("NVD_API_KEY", raising=False)
        assert fd._nvd_delay() == fd._NVD_NOKEY_DELAY

    def test_download_kev(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(
            fd, "_client",
            lambda: self._FakeClient(lambda u, p: self._FakeResp(json_data={"vulnerabilities": []})),
        )
        assert fd.download_kev() == {"vulnerabilities": []}

    def test_download_epss_gzip_and_plain(self, monkeypatch):
        import gzip

        from scanner.cve import feed_downloader as fd

        gz = gzip.compress(b"cve,epss,percentile\nCVE-1,0.5,0.9\n")
        monkeypatch.setattr(
            fd, "_client",
            lambda: self._FakeClient(lambda u, p: self._FakeResp(content=gz)),
        )
        assert "CVE-1,0.5,0.9" in fd.download_epss()

        # Already-plain CSV (not gzip) falls back to a straight decode.
        monkeypatch.setattr(
            fd, "_client",
            lambda: self._FakeClient(lambda u, p: self._FakeResp(content=b"plain,csv\n")),
        )
        assert fd.download_epss() == "plain,csv\n"

    def test_query_nvd_virtual_match_and_keyword_and_empty(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        seen = {}

        def handler(url, params):
            seen.update(params)
            return self._FakeResp(json_data={"totalResults": 1})

        monkeypatch.setattr(fd, "_client", lambda: self._FakeClient(handler))
        assert fd.query_nvd(virtual_match="cpe:2.3:a:nginx:nginx")["totalResults"] == 1
        assert seen["virtualMatchString"] == "cpe:2.3:a:nginx:nginx"
        assert fd.query_nvd(keyword="nginx")["totalResults"] == 1
        assert seen["keywordSearch"] == "nginx"
        # Neither arg -> no request, empty dict.
        assert fd.query_nvd() == {}

    def test_query_nvd_non_200_and_exception(self, monkeypatch):
        import httpx

        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(
            fd, "_client",
            lambda: self._FakeClient(lambda u, p: self._FakeResp(status=500)),
        )
        assert fd.query_nvd(keyword="x") == {}

        def _boom(u, p):
            raise httpx.ConnectError("down")

        monkeypatch.setattr(fd, "_client", lambda: self._FakeClient(_boom))
        assert fd.query_nvd(keyword="x") == {}

    def test_nvd_get_ok_nonretry_and_retry_fail(self, monkeypatch):
        import httpx

        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(fd.time, "sleep", lambda *_a: None)

        # 200 -> parsed body immediately.
        ok = self._FakeClient(lambda u, p: self._FakeResp(json_data={"ok": 1}))
        assert fd._nvd_get(ok, {}) == {"ok": 1}

        # A non-retryable status (404) returns {} without retrying.
        calls = {"n": 0}

        def _404(u, p):
            calls["n"] += 1
            return self._FakeResp(status=404)

        assert fd._nvd_get(self._FakeClient(_404), {}) == {}
        assert calls["n"] == 1

        # A retryable error exhausts the retry budget and returns {}.
        def _boom(u, p):
            raise httpx.ReadTimeout("slow")

        tries = {"n": 0}

        def _counting(u, p):
            tries["n"] += 1
            return _boom(u, p)

        assert fd._nvd_get(self._FakeClient(_counting), {}) == {}
        assert tries["n"] == fd._NVD_MAX_RETRY

    def test_has_full_nvd_and_corpus_size_no_db(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "missing.sqlite")
        assert fd.has_full_nvd() is False
        assert fd.nvd_corpus_size() == 0

    def test_has_full_nvd_sqlite_error(self, tmp_path, monkeypatch):
        import sqlite3

        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        # db_exists gates both helpers; force it True so the sqlite-error branch runs.
        monkeypatch.setattr(fd, "db_exists", lambda *a: True)

        class _BadConn:
            def execute(self, *a):
                raise sqlite3.OperationalError("no such table")

            def close(self):
                pass

        monkeypatch.setattr(fd, "get_conn", lambda *a, **k: _BadConn())
        assert fd.has_full_nvd() is False
        assert fd.nvd_corpus_size() == 0

    def test_sync_aliases(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        conn = fd.get_conn(db_file)
        try:
            n = fd.sync_aliases(conn)
            assert n > 0
            stored = conn.execute("SELECT COUNT(*) FROM aliases").fetchone()[0]
            assert stored == n
            # Idempotent: a second sync upserts, not duplicates.
            assert fd.sync_aliases(conn) == n
            assert conn.execute("SELECT COUNT(*) FROM aliases").fetchone()[0] == n
        finally:
            conn.close()

    def test_build_database_success_and_failure(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "download_kev", lambda: {"vulnerabilities": []})
        monkeypatch.setattr(fd, "download_epss", lambda: "cve,epss,percentile\n")
        assert fd.build_database() is True

        # A download failure is caught, reported, and returns False (never raises).
        def _boom():
            raise RuntimeError("network down")

        monkeypatch.setattr(fd, "download_kev", _boom)
        assert fd.build_database() is False

    def test_update_vulndb_if_missing_present(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        fd.get_conn(db_file).close()        # db now exists
        monkeypatch.setattr(fd, "db_exists", lambda *a: True)
        # Present -> returns True without building.
        monkeypatch.setattr(fd, "build_database", lambda: pytest.fail("should not build"))
        assert fd.update_vulndb_if_missing() is True

    def test_update_vulndb_if_stale_age_none_and_fresh(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        # age None -> delegate to if_missing.
        monkeypatch.setattr(fd, "db_age_days", lambda *a: None)
        monkeypatch.setattr(fd, "update_vulndb_if_missing", lambda: "delegated")
        assert fd.update_vulndb_if_stale(7) == "delegated"

        # Fresh DB (age below threshold) -> True, no rebuild.
        monkeypatch.setattr(fd, "db_age_days", lambda *a: 2.0)
        monkeypatch.setattr(fd, "build_database", lambda: pytest.fail("should not build"))
        assert fd.update_vulndb_if_stale(7) is True

    def test_update_vulndb_if_stale_triggers_incremental_nvd(self, monkeypatch):
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(fd, "db_age_days", lambda *a: 30.0)
        monkeypatch.setattr(fd, "build_database", lambda: True)
        monkeypatch.setattr(fd, "has_full_nvd", lambda: True)
        called = {"sync": 0}
        monkeypatch.setattr(fd, "sync_full_nvd", lambda: called.__setitem__("sync", 1))
        assert fd.update_vulndb_if_stale(7) is True
        assert called["sync"] == 1

        # If the incremental refresh raises, it is swallowed (best-effort).
        def _boom():
            raise RuntimeError("nvd flaky")

        monkeypatch.setattr(fd, "sync_full_nvd", _boom)
        assert fd.update_vulndb_if_stale(7) is True

    def test_sync_full_nvd_force_full_and_incremental(self, tmp_path, monkeypatch):
        from datetime import datetime, timezone

        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)

        seen = {"since": "unset"}

        def fake_build(progress=None, since=None, max_pages=None):
            seen["since"] = since
            return 5

        monkeypatch.setattr(fd, "build_full_nvd", fake_build)

        # No prior sync state -> full build (since is None).
        assert fd.sync_full_nvd() == 5
        assert seen["since"] is None

        # Seed a last_sync so the incremental branch fires.
        conn = fd.get_conn(db_file)
        fd.set_sync_state(conn, "nvd_full", 1)
        conn.execute(
            "UPDATE sync_state SET last_sync=? WHERE source='nvd_full'",
            (datetime(2024, 1, 1, tzinfo=timezone.utc).isoformat(),),
        )
        conn.commit()
        conn.close()
        assert fd.sync_full_nvd() == 5
        assert isinstance(seen["since"], datetime)  # incremental pull with a start date

        # A naive last_sync (no tzinfo) is coerced to UTC before the delta.
        conn = fd.get_conn(db_file)
        conn.execute(
            "UPDATE sync_state SET last_sync=? WHERE source='nvd_full'",
            ("2024-01-01T00:00:00",),   # naive ISO string
        )
        conn.commit()
        conn.close()
        assert fd.sync_full_nvd() == 5
        assert seen["since"].tzinfo is not None

    def test_sync_full_nvd_sqlite_error_reading_state(self, tmp_path, monkeypatch):
        import sqlite3

        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        monkeypatch.setattr(fd, "db_exists", lambda *a: True)

        class _BadConn:
            def execute(self, *a):
                raise sqlite3.OperationalError("no sync_state")

            def close(self):
                pass

        monkeypatch.setattr(fd, "get_conn", lambda *a, **k: _BadConn())
        monkeypatch.setattr(fd, "build_full_nvd", lambda **k: 7)
        # last_iso stays None after the error -> full build branch.
        assert fd.sync_full_nvd() == 7

    def test_build_full_nvd_with_since_windows_and_pragma_guard(self, tmp_path, monkeypatch):
        from datetime import datetime, timedelta, timezone

        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)

        corpus = [TestCVE._mk_nvd_vuln(i) for i in range(2)]

        def fake_get(_client, params):
            start = params["startIndex"]
            page = corpus[start : start + 1]   # one per page -> exercises pagination loop
            return {
                "totalResults": len(corpus),
                "resultsPerPage": len(page),
                "startIndex": start,
                "vulnerabilities": page,
            }

        monkeypatch.setattr(fd, "_nvd_get", fake_get)
        prog = []
        since = datetime.now(timezone.utc) - timedelta(days=5)
        ingested = fd.build_full_nvd(progress=lambda d, t, i: prog.append((d, t, i)), since=since)
        assert ingested == 2 and prog  # progress callback fired per page
        assert fd.nvd_corpus_size() == 2

    def test_build_full_nvd_respects_max_pages(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)

        corpus = [TestCVE._mk_nvd_vuln(i) for i in range(10)]

        def fake_get(_client, params):
            start = params["startIndex"]
            page = corpus[start : start + 1]
            return {
                "totalResults": len(corpus),
                "resultsPerPage": len(page),
                "startIndex": start,
                "vulnerabilities": page,
            }

        monkeypatch.setattr(fd, "_nvd_get", fake_get)
        ingested = fd.build_full_nvd(max_pages=2)
        assert ingested == 2   # stopped after 2 pages despite 10 available

    def test_build_full_nvd_empty_first_page(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)
        monkeypatch.setattr(fd, "_nvd_get", lambda c, p: {})  # network returns nothing
        assert fd.build_full_nvd() == 0

    def test_build_full_nvd_pragma_failure_is_swallowed(self, tmp_path, monkeypatch):
        """A DB that rejects the speed PRAGMAs still builds (lines 182-183)."""
        import sqlite3

        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        db_file = tmp_path / "v.sqlite"
        monkeypatch.setattr(cvedb, "DB_PATH", db_file)
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)
        monkeypatch.setattr(fd, "_nvd_get", lambda c, p: {})  # no pages -> breaks early

        real = fd.get_conn(db_file)

        class _PragmaRejectingConn:
            def execute(self, sql, *a):
                if sql.startswith("PRAGMA"):
                    raise sqlite3.OperationalError("pragma not allowed")
                return real.execute(sql, *a)

            def commit(self):
                return real.commit()

            def close(self):
                return real.close()

        monkeypatch.setattr(fd, "get_conn", lambda *a, **k: _PragmaRejectingConn())
        assert fd.build_full_nvd() == 0   # pragma error swallowed, build completes

    def test_build_full_nvd_empty_vulns_breaks(self, tmp_path, monkeypatch):
        """A page that parses but carries no vulnerabilities ends the pull cleanly (line 207)."""
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)
        monkeypatch.setattr(
            fd, "_nvd_get",
            lambda c, p: {"totalResults": 5, "resultsPerPage": 0, "vulnerabilities": []},
        )
        assert fd.build_full_nvd() == 0


class TestOOB:
    def test_profile_registered(self):
        from config import PROFILE_MODULES

        assert PROFILE_MODULES["oob_scan"] == ["scanner.oob.oob_detect"]

    def test_listener_records_callback(self):
        import time

        from scanner.oob.listener import OOBListener

        lis = OOBListener(public_host="127.0.0.1", bind="127.0.0.1")
        lis.start()
        try:
            tok = lis.new_token()
            httpx.get(lis.url_for(tok), timeout=2)
            time.sleep(0.2)
            hits = lis.hits_for(tok)
            assert hits and hits[0].source_ip == "127.0.0.1"
        finally:
            lis.stop()

    def test_tunnel_returns_none_without_tools(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: None)  # no cloudflared/ngrok
        t = tmod.Tunnel()
        assert t.start(12345, timeout=1.0) is None

    def test_detects_blind_ssrf_via_callback(self):
        """A target that fetches the injected URL (blind SSRF) triggers an OAST callback."""
        from urllib.parse import parse_qs, urlparse

        from scanner.engine import ScanEngine
        from scanner.oob import oob_detect

        class _SSRFTarget(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                val = (parse_qs(urlparse(str(request.url)).query).get("cmd") or [""])[0]
                # Simulate SSRF: the server fetches a bare URL supplied in the parameter.
                if val.startswith("http://127.0.0.1"):
                    try:
                        httpx.get(val, timeout=2)
                    except Exception:
                        pass
                return httpx.Response(200, text="ok")

        eng = ScanEngine("http://target.test/vuln?cmd=1", rate_delay=0, oob_host="127.0.0.1", oob_port=0)
        eng._client = httpx.Client(transport=_SSRFTarget(), follow_redirects=True, verify=False)
        eng.oob_wait = 0.6
        findings = oob_detect.run(eng)
        ssrf = [f for f in findings if f.raw.get("oob_category") == "ssrf"]
        assert ssrf, "blind SSRF should be confirmed via the out-of-band callback"
        assert ssrf[0].severity is Severity.HIGH
        assert ssrf[0].raw.get("source_ip")


class TestTunnel:
    """The best-effort public-tunnel helper (scanner/oob/tunnel.py).

    Entirely offline: subprocess.Popen and shutil.which are stubbed so no real
    cloudflared/ngrok binary is launched and no network is touched.
    """

    @staticmethod
    def _fake_popen_factory(lines, *, poll_after=None, raise_oserror=False):
        """Build a stand-in for subprocess.Popen.

        `lines` is the sequence of raw byte lines the process "prints" on its
        combined stdout. `poll_after` makes poll() report the given exit code
        after the reader has drained stdout (process ended). `raise_oserror`
        makes construction raise, simulating a missing/unlaunchable binary.
        """

        class _FakeStdout:
            def __init__(self, data):
                self._it = iter(data)

            def __iter__(self):
                return self._it

        class _FakePopen:
            def __init__(self, argv, **kwargs):
                if raise_oserror:
                    raise OSError("cannot launch")
                self.argv = argv
                self.stdout = _FakeStdout(lines)
                self._terminated = False
                self._polls = 0

            def poll(self):
                self._polls += 1
                if poll_after is not None and self._polls > 1:
                    return poll_after
                return None

            def terminate(self):
                self._terminated = True

        return _FakePopen

    def test_start_prefers_cloudflared(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "cloudflared")
        lines = [
            b"some startup log\n",
            b"your quick tunnel: https://nice-fox-123.trycloudflare.com\n",
            b"INF Registered tunnel connection connIndex=0\n",
        ]
        monkeypatch.setattr(tmod.subprocess, "Popen", self._fake_popen_factory(lines))
        t = tmod.Tunnel()
        url = t.start(8080, timeout=3.0)
        assert url == "https://nice-fox-123.trycloudflare.com"
        assert t.tool == "cloudflared"
        t.stop()

    def test_cloudflared_url_without_ready_line_still_returns(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "cloudflared")
        # URL printed but the edge-registration line never arrives; the reader
        # drains and the loop exits once the (fake) process ends.
        lines = [b"https://edge-not-ready.trycloudflare.com\n"]
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory(lines, poll_after=0),
        )
        t = tmod.Tunnel()
        url = t.start(8080, timeout=3.0)
        assert url == "https://edge-not-ready.trycloudflare.com"
        assert t.tool == "cloudflared"

    def test_cloudflared_no_url_falls_back_to_none(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "cloudflared")
        lines = [b"an error occurred, no url here\n"]
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory(lines, poll_after=1),
        )
        t = tmod.Tunnel()
        assert t.start(8080, timeout=2.0) is None
        assert t.url is None

    def test_cloudflared_launch_oserror(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "cloudflared")
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory([], raise_oserror=True),
        )
        t = tmod.Tunnel()
        assert t.start(8080, timeout=2.0) is None

    def test_ngrok_success(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "ngrok")
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory([]),
        )

        class _Resp:
            def json(self):
                return {"tunnels": [
                    {"public_url": "http://skip-me.ngrok.io"},
                    {"public_url": "https://good-one.ngrok.io"},
                ]}

        import httpx as _httpx
        monkeypatch.setattr(_httpx, "get", lambda *a, **k: _Resp())
        t = tmod.Tunnel()
        url = t.start(8080, timeout=3.0)
        assert url == "https://good-one.ngrok.io"
        assert t.tool == "ngrok"
        t.stop()

    def test_ngrok_agent_not_ready_then_none(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "ngrok")
        # Process ends immediately (poll returns 0 after first check) so the
        # wait loop exits and start() returns None.
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory([], poll_after=0),
        )

        def _boom(*a, **k):
            raise RuntimeError("agent API not up")

        import httpx as _httpx
        monkeypatch.setattr(_httpx, "get", _boom)
        t = tmod.Tunnel()
        assert t.start(8080, timeout=1.0) is None

    def test_ngrok_launch_oserror(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        monkeypatch.setattr(tmod.shutil, "which", lambda name: name == "ngrok")
        monkeypatch.setattr(
            tmod.subprocess, "Popen",
            self._fake_popen_factory([], raise_oserror=True),
        )
        t = tmod.Tunnel()
        assert t.start(8080, timeout=2.0) is None

    def test_stop_is_idempotent_and_swallows_errors(self, monkeypatch):
        from scanner.oob import tunnel as tmod

        class _BadProc:
            def terminate(self):
                raise RuntimeError("already gone")

        t = tmod.Tunnel()
        t._proc = _BadProc()
        t.stop()               # swallows the terminate() error
        assert t._proc is None
        t.stop()               # no-op second call


class TestOOBConfirm:
    """The shared OOB-confirmation helper used by the in-band SSRF/XXE modules."""

    class _Eng:
        """Minimal engine stub exposing just the attributes the gate reads."""

        def __init__(self, *, exploit=False, oob_host=None, safe=False):
            self.exploit = exploit
            self.oob_host = oob_host
            self.oob_port = 0
            self._safe = safe

        def is_safe_mode(self):
            return self._safe

    def test_gate_requires_exploit_and_host(self):
        from scanner.oob.oob_confirm import oob_confirmation_enabled

        assert oob_confirmation_enabled(self._Eng()) is False  # neither
        assert oob_confirmation_enabled(self._Eng(exploit=True)) is False  # no host
        assert oob_confirmation_enabled(self._Eng(oob_host="1.2.3.4")) is False  # no exploit
        assert oob_confirmation_enabled(self._Eng(exploit=True, oob_host="1.2.3.4")) is True

    def test_gate_false_in_safe_mode(self):
        from scanner.oob.oob_confirm import oob_confirmation_enabled

        eng = self._Eng(exploit=True, oob_host="1.2.3.4", safe=True)
        assert oob_confirmation_enabled(eng) is False

    def test_gate_reads_environment_host(self, monkeypatch):
        from scanner.oob.oob_confirm import oob_confirmation_enabled

        monkeypatch.setenv("HADES_OOB_HOST", "9.9.9.9")
        assert oob_confirmation_enabled(self._Eng(exploit=True)) is True

    def test_disabled_confirmer_is_safe_noop(self):
        from scanner.oob.oob_confirm import OOBConfirmer

        with OOBConfirmer(self._Eng()) as oob:  # gate not met → never binds a socket
            assert oob.enabled is False
            assert oob.hit("anything") is None
            assert oob.base_url == ""
            oob.wait()  # no-op, no sleep

    def test_enabled_confirmer_records_real_callback(self):
        import time

        from scanner.oob.oob_confirm import OOBConfirmer

        eng = self._Eng(exploit=True, oob_host="127.0.0.1")
        eng.oob_wait = 0.4
        with OOBConfirmer(eng) as oob:
            assert oob.enabled is True
            token, url = oob.mint()
            assert oob.hit(token) is None  # nothing has called back yet
            httpx.get(url, timeout=2)  # simulate the server fetching the URL
            time.sleep(0.2)
            interaction = oob.hit(token)
            assert interaction is not None
            assert interaction.source_ip == "127.0.0.1"

    def test_missing_is_safe_mode_treated_as_not_safe(self):
        """An engine stub without is_safe_mode() must not crash the gate (AttributeError path)."""
        from types import SimpleNamespace

        from scanner.oob.oob_confirm import oob_confirmation_enabled

        eng = SimpleNamespace(exploit=True, oob_host="1.2.3.4", oob_port=0)
        assert oob_confirmation_enabled(eng) is True

    def test_invalid_oob_port_falls_back_to_zero(self):
        """A non-numeric oob_port is tolerated (the confirmer binds an ephemeral port)."""
        from scanner.oob.oob_confirm import OOBConfirmer

        eng = self._Eng(exploit=True, oob_host="127.0.0.1")
        eng.oob_port = "not-a-port"
        oob = OOBConfirmer(eng)
        assert oob._port == 0

    def test_invalid_oob_wait_falls_back_to_default(self):
        """A non-numeric oob_wait is tolerated and falls back to the default grace period."""
        from scanner.oob.oob_confirm import _GRACE, OOBConfirmer

        eng = self._Eng(exploit=True, oob_host="127.0.0.1")
        eng.oob_wait = "soon"
        oob = OOBConfirmer(eng)
        assert oob._wait == _GRACE

    def test_listener_bind_failure_leaves_confirmer_disabled(self, monkeypatch):
        """If the listener can't bind, the confirmer degrades to a safe no-op, never raising."""
        from scanner.oob import oob_confirm
        from scanner.oob.oob_confirm import OOBConfirmer

        def _boom(self):
            raise OSError("address in use")

        monkeypatch.setattr(oob_confirm.OOBListener, "start", _boom)
        eng = self._Eng(exploit=True, oob_host="127.0.0.1")
        with OOBConfirmer(eng) as oob:
            assert oob.enabled is False  # bind failed → disabled, no exception
            assert oob.hit("tok") is None

    def test_mint_while_disabled_raises(self):
        from scanner.oob.oob_confirm import OOBConfirmer

        oob = OOBConfirmer(self._Eng())  # gate not met → disabled
        with pytest.raises(RuntimeError):
            oob.mint()


class TestOOBListener:
    """The self-hosted OAST callback server (scanner/oob/listener.py)."""

    def test_primary_ip_success(self, monkeypatch):
        from scanner.oob import listener as lmod

        class _FakeSock:
            def connect(self, addr):
                self.addr = addr

            def getsockname(self):
                return ("10.1.2.3", 54321)

            def close(self):
                self.closed = True

        monkeypatch.setattr(lmod.socket, "socket", lambda *a, **k: _FakeSock())
        assert lmod.primary_ip() == "10.1.2.3"

    def test_primary_ip_oserror_falls_back_to_loopback(self, monkeypatch):
        from scanner.oob import listener as lmod

        class _FakeSock:
            def connect(self, addr):
                raise OSError("no route to host")

            def getsockname(self):  # pragma: no cover - not reached
                return ("x", 0)

            def close(self):
                self.closed = True

        monkeypatch.setattr(lmod.socket, "socket", lambda *a, **k: _FakeSock())
        assert lmod.primary_ip() == "127.0.0.1"

    def test_external_base_overrides_host_port(self):
        from scanner.oob.listener import OOBListener

        lis = OOBListener(public_host="10.0.0.1", port=9, external_base="https://tunnel.example.com/")
        assert lis.base_url == "https://tunnel.example.com"
        assert lis.url_for("tok") == "https://tunnel.example.com/tok"

    def test_context_manager_binds_and_records(self):
        import time

        from scanner.oob.listener import OOBListener

        with OOBListener(public_host="127.0.0.1", bind="127.0.0.1") as lis:
            tok = lis.new_token()
            httpx.get(lis.url_for(tok), timeout=2)
            time.sleep(0.2)
            assert lis.hits_for(tok)

    def test_stop_swallows_shutdown_errors(self):
        from scanner.oob.listener import OOBListener

        class _BadServer:
            def shutdown(self):
                raise OSError("already closed")

            def server_close(self):  # pragma: no cover - not reached after shutdown raises
                pass

        lis = OOBListener(public_host="127.0.0.1")
        lis._server = _BadServer()
        lis.stop()  # must swallow the OSError

    def test_unique_tokens(self):
        from scanner.oob.listener import OOBListener

        lis = OOBListener(public_host="127.0.0.1")
        assert lis.new_token() != lis.new_token()


class TestOOBDetectBranches:
    """Non-callback branches of the oob_detect profile (offline, no real target)."""

    class _FakeInj:
        def __init__(self, label="q", param="q", boom=False, fetch=False):
            self.label = label
            self.param = param
            self._boom = boom
            self._fetch = fetch

        def inject(self, payload):
            if self._boom:
                raise RuntimeError("inject failed")
            if self._fetch and str(payload).startswith("http"):
                try:
                    httpx.get(payload, timeout=2)
                except Exception:
                    pass

    @staticmethod
    def _engine():
        from scanner.engine import ScanEngine

        eng = ScanEngine("http://target.test/", rate_delay=0)
        eng.oob_wait = 0.2
        return eng

    def test_payloads_for_unknown_class_is_empty(self):
        from scanner.oob import oob_detect

        assert oob_detect._payloads_for("nope", "http://x/") == []

    def test_resolve_oob_invalid_port(self):
        from scanner.oob import oob_detect

        eng = self._engine()
        eng.oob_port = "not-a-number"
        assert oob_detect._resolve_oob(eng) == (None, 0)

    def test_safe_mode_skips_with_info(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: True)
        findings = oob_detect.run(self._engine())
        assert len(findings) == 1
        assert "Safe Mode" in findings[0].title

    def test_no_injectors_info(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        monkeypatch.setattr(oob_detect, "iter_injectors", lambda eng: [])
        findings = oob_detect.run(self._engine())
        assert len(findings) == 1
        assert "No Injectable Inputs" in findings[0].title

    def test_listener_start_failure_info(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        monkeypatch.setattr(oob_detect, "iter_injectors", lambda eng: [self._FakeInj()])

        def _boom(self):
            raise OSError("bind failed")

        monkeypatch.setattr(oob_detect.OOBListener, "start", _boom)
        eng = self._engine()
        eng.oob_host = "127.0.0.1"
        findings = oob_detect.run(eng)
        assert len(findings) == 1
        assert "Listener Failed to Start" in findings[0].title

    def test_tunnel_path_sets_reach_and_stops(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        monkeypatch.setattr(oob_detect, "iter_injectors", lambda eng: [self._FakeInj()])

        stopped = {"v": False}

        class _FakeTunnel:
            tool = "cloudflared"

            def start(self, port):
                return "https://nice-fox.trycloudflare.com"

            def stop(self):
                stopped["v"] = True

        monkeypatch.setattr("scanner.oob.listener.primary_ip", lambda: "127.0.0.1")
        monkeypatch.setattr(oob_detect, "Tunnel", _FakeTunnel)
        eng = self._engine()  # no oob_host → tunnel path
        findings = oob_detect.run(eng)
        active = [f for f in findings if "Listener Active" in f.title]
        assert active and active[0].raw.get("tunnel") == "cloudflared"
        assert "tunnel" in active[0].description
        assert stopped["v"] is True

    def test_no_host_no_tunnel_reach(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        monkeypatch.setattr(oob_detect, "iter_injectors", lambda eng: [self._FakeInj()])

        class _DeadTunnel:
            tool = None

            def start(self, port):
                return None

            def stop(self):
                pass

        monkeypatch.setattr("scanner.oob.listener.primary_ip", lambda: "127.0.0.1")
        monkeypatch.setattr(oob_detect, "Tunnel", _DeadTunnel)
        eng = self._engine()
        findings = oob_detect.run(eng)
        active = [f for f in findings if "Listener Active" in f.title]
        assert active and "local network" in active[0].description

    def test_inject_exception_is_swallowed(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        monkeypatch.setattr(oob_detect, "iter_injectors", lambda eng: [self._FakeInj(boom=True)])
        monkeypatch.setattr(oob_detect, "Tunnel", None)  # skip tunnel for speed
        eng = self._engine()
        eng.oob_host = "127.0.0.1"
        eng.oob_tunnel = False
        findings = oob_detect.run(eng)  # inject() raises per payload but run() survives
        assert any("Listener Active" in f.title for f in findings)

    def test_duplicate_label_callback_deduped(self, monkeypatch):
        from scanner.oob import oob_detect

        monkeypatch.setattr(oob_detect, "is_safe_mode", lambda eng: False)
        # Two injectors share one label AND each actually fetches the SSRF callback URL, so both
        # produce a hit for the same (vclass, label) key — the second must be deduped.
        monkeypatch.setattr(
            oob_detect, "iter_injectors",
            lambda eng: [self._FakeInj(label="dup", fetch=True),
                         self._FakeInj(label="dup", fetch=True)],
        )
        eng = self._engine()
        eng.oob_host = "127.0.0.1"
        eng.oob_tunnel = False
        eng.oob_wait = 0.5
        findings = oob_detect.run(eng)
        ssrf = [f for f in findings if f.raw.get("oob_category") == "ssrf"]
        assert len(ssrf) == 1  # deduped to a single finding despite two hits


class TestSqliDetect:
    def test_sql_error_in_response_is_critical(self, base_url):
        """Injected parameter returning a MySQL error must produce a Critical finding."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        sql_error_html = '<html><body>You have an error in your SQL syntax near &quot;1&apos;&quot;</body></html>'

        # The DB error must be INTRODUCED by a breaking payload — the clean baseline is error-free,
        # otherwise a page that always prints that text would be a false positive.
        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                q = str(request.url)
                if "%27" in q or "%22" in q or "'" in q or '"' in q:
                    return httpx.Response(200, text=sql_error_html)
                return httpx.Response(200, text="<html><body>ok, record found</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(
                parametrised_urls=[f"{base_url}/search?id=1"],
            )
        )
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)

        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert critical, "Expected Critical finding for SQL error in response"
        assert any("sql" in f.title.lower() for f in critical)

    @pytest.mark.parametrize("error_text,expected_db", [
        # PostgreSQL / MSSQL / SQLite / modern-PHP / JDBC signatures that the error-based stage
        # previously missed, so a genuinely vulnerable page on those back-ends reported nothing
        # (2026-12 lab false negative).
        ('ERROR: syntax error at or near ":"', "PostgreSQL"),
        ("Incorrect syntax near ')'.", "MSSQL"),
        ("Conversion failed when converting the varchar value 'x' to data type int.", "MSSQL"),
        ('unrecognized token: "1\'"', "SQLite"),
        ("Fatal error: Uncaught mysqli_sql_exception: bad query", "MySQL"),
        ("java.sql.SQLSyntaxErrorException: You have a bad query", "Java/JDBC"),
    ])
    def test_error_based_detects_each_backend(self, base_url, error_text, expected_db):
        """Each supported DBMS error signature, introduced only by a breaking payload, is a Critical
        error-based finding tagged with the right back-end."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                q = str(request.url)
                if "%27" in q or "%22" in q or "'" in q or '"' in q:
                    return httpx.Response(200, text=f"<html><body>{error_text}</body></html>")
                return httpx.Response(200, text="<html><body>ok, record found</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        error_based = [f for f in findings if f.raw.get("technique") == "error-based"]
        assert error_based, f"expected an error-based finding for {expected_db}"
        assert error_based[0].severity == Severity.CRITICAL
        assert error_based[0].raw["database"] == expected_db

    def test_preexisting_sql_error_text_is_not_false_positive(self, base_url):
        """A page that always prints SQL-error-like text (clean baseline included) is not SQLi."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        err = "<html>You have an error in your SQL syntax near the manual</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text=err)  # identical for baseline AND injected

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = run(eng)
        assert not any(f.raw.get("technique") == "error-based" for f in findings)

    def test_no_params_returns_info(self, base_url):
        """No parametrised URLs from the crawl must return an Info finding, not Critical."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())

        findings = run(eng)

        assert all(f.severity == Severity.INFO for f in findings)

    def test_safe_mode_skips_scan(self):
        """Safe mode (rate_delay >= SAFE_MODE_RATE_DELAY) must skip injection."""
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.sqli_detect import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        eng.get = MagicMock(return_value=httpx.Response(200, text=""))

        findings = run(eng)

        assert len(findings) == 1
        assert findings[0].severity == Severity.INFO
        assert "safe mode" in findings[0].title.lower()

    def test_boolean_based_blind_detected(self, base_url):
        """TRUE≈baseline and FALSE≠baseline must be detected as boolean-based blind SQLi."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        long_page = "<html>" + "A" * 600 + "record found</html>"
        short_page = "<html>no record</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("id", [""])[0]
                # No SQL error strings anywhere (so error-based must not fire).
                if "1=2" in val:  # FALSE condition → different page
                    return httpx.Response(200, text=short_page)
                return httpx.Response(200, text=long_page)  # baseline & TRUE

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        crit = [f for f in findings if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["technique"] == "boolean-based blind"

    def test_waf_block_on_false_payload_is_not_boolean_sqli(self, base_url):
        """A WAF 403 block on the FALSE payload (not the TRUE one) must not fake a boolean split."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        baseline = "<html>" + "A" * 600 + " record found</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("id", [""])[0]
                if "1=2" in val:  # FALSE condition happens to trip the WAF
                    return httpx.Response(403, text="<html>Request blocked. Generated by cloudfront</html>")
                return httpx.Response(200, text=baseline)

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert not any(f.raw.get("technique") == "boolean-based blind" for f in findings)

    def test_generic_error_page_is_not_error_based_sqli(self, base_url):
        """An endpoint that returns a DB-error-looking page for ANY odd input (not just a SQL
        metacharacter) must not be flagged error-based — the benign control value triggers it too."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        err = "<html>Database error: you have an error in your SQL syntax</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                val = parse_qs(urlparse(str(request.url)).query).get("id", [""])[0]
                # Anything that isn't the plain baseline '1' yields the generic DB error page —
                # including the benign control value 'hades9271control'.
                if val and val != "1":
                    return httpx.Response(200, text=err)
                return httpx.Response(200, text="<html>ok, record found</html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not any(f.raw.get("technique") == "error-based" for f in run(eng))

    def test_time_based_requires_reproduced_delay(self, base_url, monkeypatch):
        """A one-off slow response (network spike) that does not reproduce must not be time-based SQLi."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import sqli_detect

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng.request = MagicMock(return_value=httpx.Response(200, text="<html>same</html>"))

        calls = {"long": 0}

        def flaky_timed(engine, url):
            from urllib.parse import unquote

            u = unquote(url)
            if "SLEEP(5)" in u or "0:0:5" in u or "pg_sleep(5)" in u:
                calls["long"] += 1
                return 5.2 if calls["long"] == 1 else 0.1  # slow once, then fast (a spike, not SQLi)
            if "SLEEP(2)" in u or "0:0:2" in u or "pg_sleep(2)" in u:
                return 2.1
            return 0.1

        monkeypatch.setattr(sqli_detect, "_timed_get", flaky_timed)
        assert not any(f.raw.get("technique") == "time-based blind" for f in sqli_detect.run(eng))

    def test_dynamic_page_does_not_fake_boolean_sqli(self, base_url):
        """A page whose body changes every request (CSRF token / timestamp) must not be read as a
        boolean-blind split: the stability probe sees two clean responses already differ and skips it."""
        import itertools

        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        counter = itertools.count()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("id", [""])[0]
                n = next(counter)
                # No SQL errors. The FALSE payload happens to look short; everything else is padded
                # with a per-request-varying amount of filler so no two responses match.
                if "1=2" in val:
                    return httpx.Response(200, text="<html>no record</html>")
                pad = "A" * (600 + (n % 7) * 40)  # length varies every request → dynamic page
                return httpx.Response(200, text=f"<html>{pad}record found token={n}</html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = run(eng)
        assert not any(f.raw.get("technique") == "boolean-based blind" for f in findings)

    def test_finding_includes_sqlmap_and_proof_link(self, base_url):
        from scanner.output.console import _verify_url
        from scanner.vulns.sqli_detect import _finding

        f = _finding(f"{base_url}/c?id=1", "id", "boolean-based blind", "1 AND 1=1", "")
        assert f.raw["sqlmap"].startswith('sqlmap -u "') and "--technique=B" in f.raw["sqlmap"]
        assert f.raw["proof_url"] and "id=" in f.raw["proof_url"]
        # The proof URL is what becomes the clickable link in the verification table.
        assert _verify_url(f, base_url) == f.raw["proof_url"]

    def test_time_based_blind_detected(self, base_url, monkeypatch):
        """A sleep payload whose delay scales with the requested time is time-based blind SQLi."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import sqli_detect

        # Benign responses so error/boolean stages do not fire.
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng.request = MagicMock(return_value=httpx.Response(200, text="<html>same</html>"))

        def fake_timed(engine, url):
            from urllib.parse import unquote

            u = unquote(url)
            if "SLEEP(5)" in u or "0:0:5" in u or "pg_sleep(5)" in u:
                return 5.2
            if "SLEEP(2)" in u or "0:0:2" in u or "pg_sleep(2)" in u:
                return 2.1
            return 0.1

        monkeypatch.setattr(sqli_detect, "_timed_get", fake_timed)
        findings = sqli_detect.run(eng)
        crit = [f for f in findings if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["technique"] == "time-based blind"


class TestXpathDetect:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?name=bob"]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_error_signature_is_high(self, base_url):
        """An XPath engine error introduced only by a metacharacter is a High error-based finding."""
        from scanner.vulns.xpath_detect import run

        err = "<html>Warning: SimpleXMLElement::xpath(): Invalid predicate in /var/www/login.php</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                if "%27" in q or "%22" in q or "'" in q or '"' in q or "%5D" in q or "]" in q:
                    return httpx.Response(200, text=err)
                return httpx.Response(200, text="<html><body>welcome bob</body></html>")

        findings = run(self._eng(base_url, _T()))
        hits = [f for f in findings if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].severity == Severity.HIGH
        assert hits[0].raw["engine"] == "PHP/libxml2"
        assert hits[0].raw["verified"] is True
        assert "xpath" in hits[0].title.lower()

    @pytest.mark.parametrize("error_text,expected_engine", [
        ("System.Xml.XPath.XPathException: Expression must evaluate to a node-set.", ".NET"),
        ("javax.xml.xpath.XPathExpressionException: bad expr", "Java/JAXP"),
        ("net.sf.saxon.trans.XPathException: XPST0003 syntax error", "Saxon"),
        ("xmlXPathEval: evaluation failed", "libxml2"),
    ])
    def test_error_based_detects_each_engine(self, base_url, error_text, expected_engine):
        """Each supported XPath engine signature, introduced only by a breaking payload, is tagged."""
        from scanner.vulns.xpath_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                if "%27" in q or "%22" in q or "'" in q or '"' in q or "%5D" in q or "]" in q:
                    return httpx.Response(200, text=f"<html>{error_text}</html>")
                return httpx.Response(200, text="<html>ok</html>")

        hits = [f for f in run(self._eng(base_url, _T())) if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].raw["engine"] == expected_engine

    def test_preexisting_xpath_error_text_is_not_false_positive(self, base_url):
        """A page that always prints an XPath-error-like string is not injection."""
        from scanner.vulns.xpath_detect import run

        err = "<html>SimpleXMLElement::xpath(): Invalid predicate — see the manual</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=err)  # identical for baseline AND injected

        assert not any(f.raw.get("technique") == "error-based" for f in run(self._eng(base_url, _T())))

    def test_generic_error_page_on_any_odd_input_is_not_xpath(self, base_url):
        """An endpoint that errors for ANY odd input (benign control included) is not XPath injection."""
        from scanner.vulns.xpath_detect import run

        err = "<html>System.Xml.XPath.XPathException: something broke</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                # The benign control value "hades9271control" also trips the error page.
                if "name=bob" in q and "hades" not in q:
                    return httpx.Response(200, text="<html>welcome bob</html>")
                return httpx.Response(200, text=err)

        assert not any(f.raw.get("technique") == "error-based" for f in run(self._eng(base_url, _T())))

    def test_boolean_based_blind_detected(self, base_url):
        """TRUE≈baseline and FALSE≠baseline (no error strings) is boolean-based blind XPath injection."""
        from scanner.vulns.xpath_detect import run

        long_page = "<html>" + "A" * 600 + "profile of bob</html>"
        short_page = "<html>not found</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                val = parse_qs(urlparse(str(request.url)).query).get("name", [""])[0]
                if "1'='2" in val or "1=2" in val or '1"="2' in val:  # FALSE condition
                    return httpx.Response(200, text=short_page)
                return httpx.Response(200, text=long_page)  # baseline & TRUE

        hits = [f for f in run(self._eng(base_url, _T())) if f.raw.get("technique") == "boolean-based blind"]
        assert hits and hits[0].severity == Severity.HIGH
        assert hits[0].raw["verified"] is True

    def test_waf_block_on_false_payload_is_not_boolean_xpath(self, base_url):
        """A WAF 403 block on only the FALSE payload must not fake a boolean split."""
        from scanner.vulns.xpath_detect import run

        baseline = "<html>" + "A" * 600 + " profile of bob</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                val = parse_qs(urlparse(str(request.url)).query).get("name", [""])[0]
                if "1'='2" in val or "1=2" in val or '1"="2' in val:
                    return httpx.Response(403, text="<html>Request blocked. Generated by cloudfront</html>")
                return httpx.Response(200, text=baseline)

        assert not any(f.raw.get("technique") == "boolean-based blind"
                       for f in run(self._eng(base_url, _T())))

    def test_dynamic_page_is_not_boolean_xpath(self, base_url):
        """A page whose two clean fetches already differ (dynamic) must skip the boolean stage."""
        from scanner.vulns.xpath_detect import run

        class _T(httpx.BaseTransport):
            _n = 0

            def handle_request(self, request):
                _T._n += 1
                return httpx.Response(200, text=f"<html>token {_T._n} " + "A" * 200 + "</html>")

        assert not any(f.raw.get("technique") == "boolean-based blind"
                       for f in run(self._eng(base_url, _T())))

    def test_no_params_returns_info(self, base_url):
        """No parametrised URLs returns an Info finding, never High."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.xpath_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        assert all(f.severity == Severity.INFO for f in run(eng))

    def test_safe_mode_skips_scan(self):
        """Safe mode must skip active probing and return a single Info finding."""
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.xpath_detect import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "safe mode" in findings[0].title.lower()

    def test_clean_endpoint_reports_none(self, base_url):
        """A well-behaved endpoint (no errors, stable, no split) reports an Info 'None Detected'."""
        from scanner.vulns.xpath_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html><body>welcome bob</body></html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert any("none detected" in f.title.lower() for f in findings)

    def test_taxonomy_tag_is_cwe_643(self, base_url):
        """A finding inherits the CWE-643 / A03 taxonomy from config."""
        from scanner.vulns._common import Injector
        from scanner.vulns.xpath_detect import _finding

        inj = Injector(label="URL parameter 'name' of /s", param="name",
                       inject=lambda _p: None, proof=lambda p: f"{base_url}/s?name={p}",
                       url=f"{base_url}/s?name=bob", title="name in /s")
        f = _finding(inj, "error-based", "'", "libxml2", ["x"])
        assert f.cwe == "CWE-643"
        assert "A03" in f.owasp

    def test_form_injection_has_no_proof_url(self, base_url):
        """A finding on a POST form field carries no clickable proof URL (proof is None)."""
        from scanner.vulns._common import Injector
        from scanner.vulns.xpath_detect import _finding

        inj = Injector(label="form field 'user' (POST /login)", param="user",
                       inject=lambda _p: None, proof=None, url=None, title="user in /login")
        f = _finding(inj, "error-based", "'", "libxml2", ["x"])
        assert f.raw["proof_url"] is None
        assert "reproduces the injection" in f.description

    def test_boolean_split_that_does_not_reproduce_is_discarded(self, base_url):
        """A one-off boolean split that fails to reproduce on the second round is not a finding."""
        from scanner.vulns.xpath_detect import run

        long_page = "<html>" + "A" * 600 + "profile of bob</html>"
        short_page = "<html>not found</html>"
        state = {"false_seen": 0}

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                val = parse_qs(urlparse(str(request.url)).query).get("name", [""])[0]
                is_false = "1'='2" in val or "1=2" in val or '1"="2' in val
                if is_false:
                    state["false_seen"] += 1
                    # First FALSE round diverges (split holds); later rounds match baseline (no reproduce).
                    return httpx.Response(200, text=short_page if state["false_seen"] == 1 else long_page)
                return httpx.Response(200, text=long_page)

        assert not any(f.raw.get("technique") == "boolean-based blind"
                       for f in run(self._eng(base_url, _T())))

    def test_error_based_through_post_login_form(self, base_url):
        """XPath injection is detected through a POST login form field, not just URL params —
        an XML-backed login is the classic XPath sink."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns.xpath_detect import run

        err = "<html>Warning: SimpleXMLElement::xpath(): Invalid predicate in /var/www/login.php</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                body = request.content.decode("utf-8", "replace") if request.method == "POST" else ""
                # A broken XPath metacharacter in the submitted username triggers the engine error.
                if request.method == "POST" and ("%27" in body or "'" in body
                                                 or "%22" in body or '"' in body or "%5D" in body):
                    return httpx.Response(200, text=err)
                return httpx.Response(200, text="<html><body>login</body></html>")

        form = Form(action=f"{base_url}/login", method="post",
                    fields={"user": "bob", "pass": "x"}, source_url=f"{base_url}/login")
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[], forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        hits = [f for f in run(eng) if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].severity == Severity.HIGH
        assert hits[0].raw["proof_url"] is None          # POST form → no clickable GET link
        assert "form field" in hits[0].raw["location"]


class TestLdapDetect:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/u?user=bob"]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_error_signature_is_high_verified(self, base_url):
        """An LDAP engine error introduced only by a filter metacharacter is a HIGH verified finding."""
        from scanner.vulns.ldap_detect import run

        err = "<html>javax.naming.directory.InvalidSearchFilterException: invalid filter</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                # A control value "hades9271control" has none of these metachars → clean page.
                if any(c in q for c in ("%28", "%29", "%2A", "(", ")", "*")):
                    return httpx.Response(200, text=err)
                return httpx.Response(200, text="<html>welcome bob</html>")

        hits = [f for f in run(self._eng(base_url, _T())) if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].severity == Severity.HIGH
        assert hits[0].raw["engine"] == "Java/JNDI"
        assert hits[0].raw["verified"] is True

    @pytest.mark.parametrize("error_text,expected_engine", [
        ("Warning: ldap_search(): Bad search filter in /var/www/auth.php", "PHP/libldap"),
        ("LDAP: error code 32 - No Such Object", "Generic LDAP"),
        ("System.DirectoryServices.DirectoryServicesCOMException: bad filter", ".NET DirectoryServices"),
    ])
    def test_error_based_detects_each_engine(self, base_url, error_text, expected_engine):
        from scanner.vulns.ldap_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                if any(c in q for c in ("%28", "%29", "%2A", "(", ")", "*")):
                    return httpx.Response(200, text=f"<html>{error_text}</html>")
                return httpx.Response(200, text="<html>ok</html>")

        hits = [f for f in run(self._eng(base_url, _T())) if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].raw["engine"] == expected_engine

    def test_generic_error_on_any_odd_input_is_not_ldap(self, base_url):
        """An endpoint that errors for ANY odd input (benign control included) is not LDAP injection."""
        from scanner.vulns.ldap_detect import run

        err = "<html>LDAP: error code 1 - Operations error</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = str(request.url)
                if "user=bob" in q and "hades" not in q:
                    return httpx.Response(200, text="<html>welcome bob</html>")
                return httpx.Response(200, text=err)  # control + payloads all error

        assert not any(f.raw.get("technique") == "error-based" for f in run(self._eng(base_url, _T())))

    def test_wildcard_divergence_indicator(self, base_url):
        """A '*' response reproducibly different from a non-matching control is a MEDIUM unverified indicator."""
        from scanner.vulns.ldap_detect import run

        found = "<html>" + "A" * 600 + " directory results</html>"
        empty = "<html>no user found</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                val = parse_qs(urlparse(str(request.url)).query).get("user", [""])[0]
                if val == "*":
                    return httpx.Response(200, text=found)           # wildcard → matches all
                if val == "hades9271nomatch":
                    return httpx.Response(200, text=empty)           # no match
                return httpx.Response(200, text=found)               # baseline (bob exists)

        hits = [f for f in run(self._eng(base_url, _T()))
                if f.raw.get("technique") == "wildcard-divergence"]
        assert hits and hits[0].severity == Severity.MEDIUM
        assert hits[0].raw["verified"] is False

    def test_wildcard_same_as_control_is_not_flagged(self, base_url):
        """When '*' and the non-matching control return the same page, no indicator fires."""
        from scanner.vulns.ldap_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>" + "A" * 300 + " search box</html>")

        assert not any(f.raw.get("technique") == "wildcard-divergence"
                       for f in run(self._eng(base_url, _T())))

    def test_dynamic_page_is_not_wildcard_indicator(self, base_url):
        """A page whose two clean fetches already differ (dynamic) skips the wildcard stage."""
        from scanner.vulns.ldap_detect import run

        class _T(httpx.BaseTransport):
            _n = 0

            def handle_request(self, request):
                _T._n += 1
                return httpx.Response(200, text=f"<html>nonce {_T._n} " + "A" * 200 + "</html>")

        assert not any(f.raw.get("technique") == "wildcard-divergence"
                       for f in run(self._eng(base_url, _T())))

    def test_safe_mode_skips_scan(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.ldap_detect import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "safe mode" in findings[0].title.lower()

    def test_no_params_returns_info(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.ldap_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        assert all(f.severity == Severity.INFO for f in run(eng))

    def test_clean_endpoint_reports_none(self, base_url):
        from scanner.vulns.ldap_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>welcome bob</html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert any("none detected" in f.title.lower() for f in findings)

    def test_taxonomy_tag_is_cwe_90(self, base_url):
        from scanner.vulns._common import Injector
        from scanner.vulns.ldap_detect import _error_finding

        inj = Injector(label="URL parameter 'user' of /u", param="user",
                       inject=lambda _p: None, proof=lambda p: f"{base_url}/u?user={p}",
                       url=f"{base_url}/u?user=bob", title="user in /u")
        f = _error_finding(inj, "*)(", "Java/JNDI", ["injected into URL parameter 'user': *)("])
        assert f.cwe == "CWE-90"
        assert "A03" in f.owasp

    def test_form_wildcard_indicator_has_no_proof_url(self, base_url):
        """A wildcard-divergence indicator on a POST form field carries no clickable proof URL."""
        from scanner.vulns._common import Injector
        from scanner.vulns.ldap_detect import _wildcard_finding

        inj = Injector(label="form field 'user' (POST /login)", param="user",
                       inject=lambda _p: None, proof=None, url=None, title="user in /login")
        f = _wildcard_finding(inj, ["x"])
        assert f.raw["proof_url"] is None
        assert f.raw["verified"] is False

    def test_error_based_through_post_login_form(self, base_url):
        """LDAP injection is detected through a POST login form field — a directory-backed login
        is the classic LDAP sink, not just a URL search parameter."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns.ldap_detect import run

        err = "<html>javax.naming.directory.InvalidSearchFilterException: bad filter</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                body = request.content.decode("utf-8", "replace") if request.method == "POST" else ""
                # An unbalanced LDAP filter metacharacter in the submitted username raises.
                if request.method == "POST" and ("(" in body or ")" in body or "%28" in body
                                                 or "%29" in body):
                    return httpx.Response(200, text=err)
                return httpx.Response(200, text="<html><body>login</body></html>")

        form = Form(action=f"{base_url}/login", method="post",
                    fields={"user": "bob", "pass": "x"}, source_url=f"{base_url}/login")
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[], forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        hits = [f for f in run(eng) if f.raw.get("technique") == "error-based"]
        assert hits and hits[0].severity == Severity.HIGH
        assert hits[0].raw["engine"] == "Java/JNDI"
        assert hits[0].raw["proof_url"] is None
        assert "form field" in hits[0].raw["location"]


class TestCstiDetect:
    """Client-side template injection — pure core offline + the browser driver against a fake page."""

    # ---- pure, browser-independent helpers ----
    def test_marker_payload_builds_each_syntax(self):
        from scanner.vulns import csti_detect as c

        assert c._marker_payload("{{{{{e}}}}}", "1*2") == "{{1*2}}"
        assert c._marker_payload("${{{e}}}", "1*2") == "${1*2}"

    def test_evaluated_requires_product_and_absent_literal(self):
        from scanner.vulns.csti_detect import evaluated

        assert evaluated("result is 77503253 now", "77503253", "9787*7919") is True
        # literal echoed back (not evaluated) → not a hit
        assert evaluated("you typed {{9787*7919}} = 77503253", "77503253", "9787*7919") is False
        # product absent → not a hit
        assert evaluated("nothing here", "77503253", "9787*7919") is False
        assert evaluated("", "77503253", "9787*7919") is False

    def test_detect_framework_labels_known_signatures(self):
        from scanner.vulns.csti_detect import detect_framework

        assert detect_framework("<html ng-app='x'>") == "AngularJS"
        assert detect_framework('<div v-model="q">') == "Vue"
        assert detect_framework("<html><body>plain</body></html>") == ""

    def test_reflects_pre_filter(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.csti_detect import _reflects

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = parse_qs(urlparse(str(request.url)).query).get("q", [""])[0]
                # Reflects the value back into the HTML.
                return httpx.Response(200, text=f"<html><body>you said {q}</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?q=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert _reflects(eng, f"{base_url}/s?q=1", "q") is True

        class _NoReflect(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html><body>static</body></html>")

        eng._client = httpx.Client(transport=_NoReflect(), follow_redirects=False, verify=False)
        assert _reflects(eng, f"{base_url}/s?q=1", "q") is False

    # ---- browser driver against a fake page (mirrors dom_xss's offline browser tests) ----
    def _fake_context(self, evaluate: bool, baseline_has_product: bool = False):
        """A fake Playwright context whose pages 'render' an injected param: when *evaluate* is set,
        a {{a*b}} / ${a*b} marker is replaced by its product (as a real client framework would)."""
        import re as _re

        class _Page:
            def __init__(self):
                self._body = ""

            def goto(self, url, timeout=None, wait_until=None):
                q = parse_qs(urlparse(url).query).get("q", [""])[0]
                rendered = q
                if evaluate:
                    rendered = _re.sub(r"[{$]{1,2}(\d+)\*(\d+)}{1,2}",
                                       lambda m: str(int(m.group(1)) * int(m.group(2))), q)
                if baseline_has_product and "base" in q:
                    rendered = "77503253"      # product present independent of our payload
                self._body = f"<html><body>{rendered}</body></html>"

            def wait_for_timeout(self, ms):
                pass

            def inner_text(self, selector):
                # crude body-text extraction for the fake
                return self._body.split("<body>")[1].split("</body>")[0]

            def content(self):
                return self._body

            def close(self):
                pass

        class _Ctx:
            def new_page(self):
                return _Page()

        return _Ctx()

    def test_verify_param_confirms_evaluation(self, base_url):
        from scanner.vulns.csti_detect import _verify_param

        hit = _verify_param(self._fake_context(evaluate=True), f"{base_url}/s?q=1", "q", "AngularJS")
        assert hit is not None
        assert hit.param == "q"
        assert hit.framework == "AngularJS"
        assert "{{9787*7919}}" == hit.payload or hit.payload.startswith("{{")

    def test_verify_param_literal_echo_is_not_a_hit(self, base_url):
        from scanner.vulns.csti_detect import _verify_param

        # evaluate=False → the marker is echoed literally, never computed → no CSTI.
        assert _verify_param(self._fake_context(evaluate=False), f"{base_url}/s?q=1", "q", "") is None

    def test_verify_param_baseline_product_suppresses(self, base_url):
        from scanner.vulns.csti_detect import _verify_param

        # The product already appears for a benign baseline value → not attributable to our payload.
        ctx = self._fake_context(evaluate=True, baseline_has_product=True)
        assert _verify_param(ctx, f"{base_url}/s?q=1", "q", "") is None

    def test_render_swallows_inner_text_and_content_errors(self):
        """_render falls back to empty text/HTML when the page accessors raise, and never raises."""
        from scanner.vulns.csti_detect import _render

        class _Page:
            def goto(self, url, timeout=None, wait_until=None):
                pass

            def wait_for_timeout(self, ms):
                pass

            def inner_text(self, sel):
                raise RuntimeError("no body")

            def content(self):
                raise RuntimeError("no content")

            def close(self):
                raise RuntimeError("close failed")  # even a close error is swallowed

        class _Ctx:
            def new_page(self):
                return _Page()

        assert _render(_Ctx(), "http://t/p?q=1") == "\n"   # empty text + empty html

    def test_verify_param_first_syntax_skipped_second_confirms(self, base_url):
        """When the first template syntax isn't evaluated the loop advances to the next one."""
        import re as _re

        from scanner.vulns.csti_detect import _verify_param

        class _Page:
            def __init__(self):
                self._body = ""

            def goto(self, url, timeout=None, wait_until=None):
                q = parse_qs(urlparse(url).query).get("q", [""])[0]
                # Only evaluate the ${...} syntax; leave {{...}} echoed literally.
                rendered = q
                if q.startswith("${"):
                    rendered = _re.sub(r"\$\{(\d+)\*(\d+)}",
                                       lambda m: str(int(m.group(1)) * int(m.group(2))), q)
                self._body = rendered

            def wait_for_timeout(self, ms):
                pass

            def inner_text(self, sel):
                return self._body

            def content(self):
                return ""

            def close(self):
                pass

        class _Ctx:
            def new_page(self):
                return _Page()

        hit = _verify_param(_Ctx(), f"{base_url}/s?q=1", "q", "")
        assert hit is not None and hit.payload.startswith("${")

    def test_verify_param_confirm_expression_must_also_compute(self, base_url):
        """A first-product hit whose SECOND independent expression does not compute is discarded."""
        from scanner.vulns.csti_detect import _PRODUCT, _verify_param

        class _Page:
            def __init__(self):
                self._body = ""

            def goto(self, url, timeout=None, wait_until=None):
                q = parse_qs(urlparse(url).query).get("q", [""])[0]
                # Return the first product for ANY marker, but never the second → confirm fails.
                self._body = _PRODUCT if ("{{" in q or "${" in q) else q

            def wait_for_timeout(self, ms):
                pass

            def inner_text(self, sel):
                return self._body

            def content(self):
                return ""

            def close(self):
                pass

        class _Ctx:
            def new_page(self):
                return _Page()

        assert _verify_param(_Ctx(), f"{base_url}/s?q=1", "q", "") is None

    def test_to_finding_is_high_verified(self, base_url):
        from scanner.vulns.csti_detect import CstiHit, to_finding

        f = to_finding(CstiHit(url=f"{base_url}/s?q=1", param="q", payload="{{9787*7919}}",
                               framework="AngularJS", rendered_snippet="77503253"))
        assert f.severity == Severity.HIGH
        assert f.raw["verified"] is True
        assert f.cwe == "CWE-1336"
        assert f.raw["proof_url"].count("q=") == 1

    # ---- run() orchestration paths ----
    def _eng(self, base_url, parametrised=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(parametrised_urls=parametrised or [f"{base_url}/s?q=1"]))
        eng._client = httpx.Client(
            transport=self._support_reflect(), follow_redirects=False, verify=False)
        return eng

    def _support_reflect(self):
        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                q = parse_qs(urlparse(str(request.url)).query).get("q", [""])[0]
                return httpx.Response(200, text=f"<html ng-app><body>{q}</body></html>")
        return _T()

    def test_run_safe_mode_skips(self, base_url):
        from scanner.vulns.csti_detect import run

        eng = self._eng(base_url)
        eng.is_safe_mode = MagicMock(return_value=True)
        findings = run(eng)
        assert findings and findings[0].raw["reason"] == "safe_mode"

    def test_run_no_browser_reports_info(self, base_url, monkeypatch):
        from scanner.vulns import csti_detect as c

        monkeypatch.setattr(c.br, "chromium_available", lambda: False)
        findings = c.run(self._eng(base_url))
        assert findings and findings[0].raw["reason"] == "no_browser"

    def test_run_no_reflected_params_reports_info(self, base_url, monkeypatch):
        from scanner.crawler import CrawlResult
        from scanner.vulns import csti_detect as c

        monkeypatch.setattr(c.br, "chromium_available", lambda: True)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?q=1"]))

        class _NoReflect(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html><body>static</body></html>")

        eng._client = httpx.Client(transport=_NoReflect(), follow_redirects=False, verify=False)
        findings = c.run(eng)
        assert findings and "No Reflected Inputs" in findings[0].title

    def test_run_reports_confirmed_hit(self, base_url, monkeypatch):
        from scanner.vulns import csti_detect as c

        monkeypatch.setattr(c.br, "chromium_available", lambda: True)
        hit = c.CstiHit(url=f"{base_url}/s?q=1", param="q", payload="{{9787*7919}}",
                        framework="AngularJS", rendered_snippet="77503253")
        monkeypatch.setattr(c, "verify", lambda eng, cands: [hit])
        findings = c.run(self._eng(base_url))
        assert any(f.raw.get("verified") and f.severity == Severity.HIGH for f in findings)

    def test_run_none_detected_reports_info(self, base_url, monkeypatch):
        from scanner.vulns import csti_detect as c

        monkeypatch.setattr(c.br, "chromium_available", lambda: True)
        monkeypatch.setattr(c, "verify", lambda eng, cands: [])
        findings = c.run(self._eng(base_url))
        assert findings and "None Detected" in findings[0].title

    def test_verify_returns_empty_without_playwright(self, base_url, monkeypatch):
        """verify() swallows a missing Playwright and returns no hits (never raises)."""
        import builtins

        from scanner.vulns import csti_detect as c

        real_import = builtins.__import__

        def _blocked(name, *a, **k):
            if name == "playwright.sync_api":
                raise ImportError("no playwright")
            return real_import(name, *a, **k)

        monkeypatch.setattr(builtins, "__import__", _blocked)
        assert c.verify(self._eng(base_url), [(f"{base_url}/s?q=1", "q")]) == []

    def test_verify_no_candidates_returns_empty(self, base_url):
        """verify() with no candidates returns [] before touching the browser."""
        from scanner.vulns import csti_detect as c

        assert c.verify(self._eng(base_url), []) == []

    # ---- path-segment and header input classes ----
    def test_inject_path_segment(self, base_url):
        from scanner.vulns.csti_detect import inject_path_segment

        out = inject_path_segment(f"{base_url}/shop/cat/42", 2, "{{9787*7919}}")
        assert "/shop/%7B%7B9787%2A7919%7D%7D/42" in out
        # an out-of-range index leaves the path unchanged
        assert inject_path_segment(f"{base_url}/a/b", 9, "X") == f"{base_url}/a/b"

    def test_place_each_kind(self, base_url):
        from scanner.vulns.csti_detect import CstiTarget, place

        q_url, q_h = place(CstiTarget("query", f"{base_url}/s?q=1", "q"), "P")
        assert "q=P" in q_url and q_h == {}
        p_url, p_h = place(CstiTarget("path", f"{base_url}/a/b", "", 2), "P")
        assert p_url.endswith("/a/P") and p_h == {}
        h_url, h_h = place(CstiTarget("header", f"{base_url}/", "Referer"), "P")
        assert h_url == f"{base_url}/" and h_h == {"Referer": "P"}

    def test_reflects_target_header(self, base_url):
        from scanner.vulns.csti_detect import CstiTarget, _reflects_target

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                ref = request.headers.get("referer", "")
                return httpx.Response(200, text=f"<html><body>from {ref}</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert _reflects_target(eng, CstiTarget("header", f"{base_url}/", "Referer")) is True
        assert _reflects_target(eng, CstiTarget("header", f"{base_url}/", "X-Forwarded-Host")) is False

    def test_reflects_target_path(self, base_url):
        from urllib.parse import unquote, urlparse

        from scanner.vulns.csti_detect import CstiTarget, _reflects_target

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                seg = unquote(urlparse(str(request.url)).path.split("/")[-1])
                return httpx.Response(200, text=f"<html><body>seg {seg}</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert _reflects_target(eng, CstiTarget("path", f"{base_url}/a/b", "", 2)) is True

    def _fake_header_context(self):
        """A fake context whose page reflects the Referer header (evaluating {{a*b}} markers)."""
        import re as _re

        class _Page:
            def __init__(self):
                self._body = ""
                self._extra = {}

            def set_extra_http_headers(self, h):
                self._extra = {k.lower(): v for k, v in h.items()}

            def goto(self, url, timeout=None, wait_until=None, referer=None):
                val = referer if referer is not None else self._extra.get("referer", "")
                rendered = _re.sub(r"[{$]{1,2}(\d+)\*(\d+)}{1,2}",
                                   lambda m: str(int(m.group(1)) * int(m.group(2))), val)
                self._body = f"<html><body>{rendered}</body></html>"

            def wait_for_timeout(self, ms):
                pass

            def inner_text(self, selector):
                return self._body.split("<body>")[1].split("</body>")[0]

            def content(self):
                return self._body

            def close(self):
                pass

        class _Ctx:
            def new_page(self):
                return _Page()

        return _Ctx()

    def test_verify_target_header_confirms(self, base_url):
        from scanner.vulns.csti_detect import CstiTarget, _verify_target

        target = CstiTarget("header", f"{base_url}/", "Referer")
        hit = _verify_target(self._fake_header_context(), target, "AngularJS")
        assert hit is not None
        assert hit.kind == "header" and hit.param == "Referer"
        assert hit.headers == {"Referer": hit.payload}

    def test_to_finding_header_kind(self, base_url):
        from scanner.vulns.csti_detect import CstiHit, to_finding

        hit = CstiHit(url=f"{base_url}/", param="Referer", payload="{{9787*7919}}",
                      framework="AngularJS", rendered_snippet="77503253", kind="header",
                      headers={"Referer": "{{9787*7919}}"})
        f = to_finding(hit)
        assert "Referer header" in f.title
        assert f.raw["input_kind"] == "header" and f.raw["proof_url"] == f"{base_url}/"
        assert f.raw["headers"] == {"Referer": "{{9787*7919}}"}
        assert "sending the header Referer" in f.description

    def test_to_finding_path_kind(self, base_url):
        from scanner.vulns.csti_detect import CstiHit, to_finding

        hit = CstiHit(url=f"{base_url}/shop/x/42", param="", payload="{{9787*7919}}",
                      framework="", rendered_snippet="77503253", kind="path", seg_index=2)
        f = to_finding(hit)
        assert "path segment #2" in f.title
        assert "%7B%7B9787%2A7919%7D%7D" in f.raw["proof_url"]

    def test_candidates_cover_path_and_header(self, base_url):
        from urllib.parse import unquote, urlparse

        from scanner.crawler import CrawlResult
        from scanner.vulns import csti_detect as c

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                u = str(request.url)
                seg = unquote(urlparse(u).path.split("/")[-1])
                ref = request.headers.get("referer", "")
                q = parse_qs(urlparse(u).query).get("q", [""])[0]
                return httpx.Response(200, text=f"<html>q={q} seg={seg} ref={ref}</html>")

        eng = ScanEngine(f"{base_url}/app/home", rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(parametrised_urls=[f"{base_url}/app/home?q=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        kinds = {t.kind for t in c._candidates(eng)}
        assert {"query", "path", "header"} <= kinds


class TestNosqliDetect:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/u?id=1"]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_operator_split_detected_high(self, base_url):
        """$ne (match-all) diverging from $eq (match-none) is operator injection → HIGH, verified."""
        from scanner.vulns.nosqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                keys = parse_qs(urlparse(str(req.url)).query).keys()
                if any("$ne" in k for k in keys):
                    return httpx.Response(200, text="<html>" + "A" * 600 + " all users</html>")
                if any("$eq" in k for k in keys):
                    return httpx.Response(200, text="<html>no results</html>")
                return httpx.Response(200, text="<html>one user: alice</html>")  # baseline

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and high[0].raw["technique"] == "operator split"
        assert high[0].raw["verified"] is True

    def test_error_signature_detected(self, base_url):
        """A Mongo driver error introduced by a quote payload is error-based NoSQLi."""
        from urllib.parse import unquote_plus

        from scanner.vulns.nosqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raw = unquote_plus(str(req.url))
                if "'" in raw or '"' in raw or "$gt" in raw:
                    return httpx.Response(200, text="MongoServerError: unterminated string literal")
                return httpx.Response(200, text="<html>ok</html>")

        findings = run(self._eng(base_url, _T()))
        assert any(f.raw.get("technique") == "error-based" for f in findings)

    def test_preexisting_mongo_text_not_false_positive(self, base_url):
        """A page that always prints a Mongo-error-like string (baseline included) is not NoSQLi."""
        from scanner.vulns.nosqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="MongoError appears on every page")  # identical always

        findings = run(self._eng(base_url, _T()))
        assert not any(f.raw.get("technique") == "error-based" for f in findings)

    def test_normal_param_not_flagged(self, base_url):
        """A parser that ignores the bracketed operator key leaves all responses at baseline → no FP."""
        from scanner.vulns.nosqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>same stable page</html>")

        findings = run(self._eng(base_url, _T()))
        assert all(f.severity == Severity.INFO for f in findings)

    def test_waf_block_on_one_operator_is_not_split(self, base_url):
        """A WAF that blocks $ne (403) but passes $eq must not be read as an operator split."""
        from scanner.vulns.nosqli_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raw = str(req.url)
                if "%24ne" in raw or "$ne" in raw:  # the $ne probe trips the WAF
                    return httpx.Response(403, text="<html>The requested URL was rejected</html>")
                return httpx.Response(200, text="<html>normal application page</html>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.raw.get("technique") == "operator split" for f in findings)

    def test_dynamic_page_does_not_fake_operator_split(self, base_url):
        """A page whose body varies every request must not be read as a $ne/$eq operator split:
        the stability probe sees two clean fetches already differ and skips the split stage."""
        import itertools

        from scanner.vulns.nosqli_detect import run

        counter = itertools.count()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raw = str(req.url)
                n = next(counter)
                if "%24ne" in raw or "$ne" in raw:
                    return httpx.Response(200, text="<html>" + "A" * 600 + "</html>")
                if "%24eq" in raw or "$eq" in raw:
                    return httpx.Response(200, text="<html>no results</html>")
                # baseline body changes length every request → dynamic page, no NoSQL errors
                return httpx.Response(200, text="<html>" + "B" * (100 + (n % 9) * 50) + f" t={n}</html>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.raw.get("technique") == "operator split" for f in findings)

    def test_no_params_returns_info(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.nosqli_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        findings = run(eng)
        assert all(f.severity == Severity.INFO for f in findings)

    def test_safe_mode_skips_scan(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.nosqli_detect import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "safe mode" in findings[0].title.lower()


class TestXssDetect:
    def _eng(self, base_url, transport):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?q=hi"]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_html_context_breakout_is_high(self, base_url):
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                return httpx.Response(200, text=f"<html><body>Results for: {val}</body></html>")

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and high[0].raw["context"] == "html_text"

    def test_waf_block_page_reflecting_payload_is_not_flagged(self, base_url):
        """A WAF/CDN block page (403) that echoes the payload must never be reported as XSS."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                # The block page reflects the payload verbatim but is not code execution.
                return httpx.Response(403, text=f"<html>Request blocked. Generated by cloudfront: {val}</html>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH for f in findings)

    def test_json_api_reflection_is_not_xss(self, base_url):
        """A JSON API that reflects the parameter must not be reported as HTML XSS — a browser renders
        JSON as data, so the reflected markup is inert."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                import json as _json

                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                return httpx.Response(
                    200, text=_json.dumps({"query": val, "results": []}), headers={"content-type": "application/json"}
                )

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH for f in findings)

    def test_attribute_context_breakout_is_high(self, base_url):
        """A reflection inside a double-quoted attribute with an unencoded quote is a HIGH breakout."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                # Reflected inside a quoted attribute value, quote NOT encoded → breakout survives.
                return httpx.Response(200, text=f'<html><input type="text" value="{val}"></html>')

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and high[0].raw["context"].startswith("attr")

    def test_js_string_finding_has_context_specific_recommendation(self, base_url):
        from scanner.vulns.xss_detect import _finding

        f = _finding("URL parameter 'q'", "js_string", "';q();", Severity.HIGH, "high")
        assert "JavaScript-string-encode" in f.recommendation
        assert "Content-Security-Policy" in f.recommendation
        assert "Impact:" in f.description

    def test_html_finding_has_html_encoding_recommendation(self, base_url):
        from scanner.vulns.xss_detect import _finding

        f = _finding("URL parameter 'q'", "attr_double", '">x', Severity.HIGH, "high")
        assert "attribute-encode" in f.recommendation.lower()

    def test_encoded_reflection_is_informational_not_an_alert(self, base_url):
        """A properly-encoded reflection is not a vulnerability: it is reported INFO (a reflection
        point), never a LOW/HIGH alert — this is the main XSS false-positive source removed."""
        import html as htmllib

        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                return httpx.Response(200, text=f"<html>Results: {htmllib.escape(val)}</html>")

        findings = run(self._eng(base_url, _T()))
        assert findings
        assert not any(f.severity in (Severity.HIGH, Severity.MEDIUM, Severity.LOW) for f in findings)
        enc = [f for f in findings if f.raw.get("context") == "reflected"]
        assert enc and enc[0].severity == Severity.INFO
        assert "informational" in enc[0].title.lower()

    def test_no_reflection_is_info(self, base_url):
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>static page, no echo</html>")

        findings = run(self._eng(base_url, _T()))
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_waf_block_page_reflecting_payload_is_not_xss(self, base_url):
        """A CloudFront/WAF 403 block page that echoes the payload must not be reported as XSS."""
        from scanner.vulns.xss_detect import run

        block = (
            "<html><head><title>ERROR: The request could not be satisfied</title></head>"
            "<body><h1>403 ERROR</h1>Request blocked. Generated by cloudfront</body></html>"
        )

        class _T(httpx.BaseTransport):
            def handle_request(self, req):  # reflects nothing useful, always blocked
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                return httpx.Response(403, text=block + f"<!--{val}-->")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH for f in findings)

    def test_js_string_reflection_outside_script_is_not_high(self, base_url):
        """The js-string breakout must land inside <script>; a bare reflection in HTML isn't execution."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                esc = val.replace("'", "\\'")  # script string is correctly escaped
                return httpx.Response(200, text=f"<script>var ref='{esc}';</script><div>{val}</div>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH and f.raw.get("context") == "js_string" for f in findings)

    def test_js_template_literal_breakout_is_high(self, base_url):
        """Input reflected inside a `template literal` with ${...} live → High XSS (js_template)."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                # Reflected unescaped inside a backtick template literal in a <script>.
                return httpx.Response(200, text=f"<script>let s = `hello {val} world`;</script>")

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and high[0].raw["context"] == "js_template"

    def test_js_template_inert_breakout_not_high(self, base_url):
        """A plain-JS `;x();` breakout is inert text inside a template literal — must NOT be High."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                # Backticks preserved, but ${ } is stripped (so substitution can't be injected).
                safe = val.replace("${", "").replace("`", "")
                return httpx.Response(200, text=f"<script>let s = `x {safe} y`;</script>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH for f in findings)

    def test_attribute_event_handler_injection_is_high(self, base_url):
        """When '>' is stripped but the quote survives, an injected event-handler attribute is High."""
        from scanner.vulns.xss_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                val = val.replace(">", "")  # tag-close filtered, quotes allowed
                return httpx.Response(200, text=f'<input type="text" value="{val}">')

        findings = run(self._eng(base_url, _T()))
        high = [f for f in findings if f.severity == Severity.HIGH]
        assert high and high[0].raw["context"] == "attr_double"
        assert "onq" in high[0].raw["payload"]

    def test_stored_xss_via_form_is_high(self, base_url, monkeypatch):
        """Value not echoed in the POST response but rendered unescaped on a display page → Stored XSS."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import dom_xss
        from scanner.vulns.xss_detect import run

        monkeypatch.setattr(dom_xss, "candidates", lambda e: [])  # this test covers the httpx pass only

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.store: list[str] = []

            def handle_request(self, req):
                if req.method == "POST":
                    msg = parse_qs(req.content.decode()).get("message", [""])[0]
                    self.store.append(msg)
                    return httpx.Response(
                        200, text="<html>posted, thanks</html>", headers={"content-type": "text/html"}
                    )
                items = "".join(f"<blockquote>{m}</blockquote>" for m in self.store)
                return httpx.Response(
                    200, text=f"<html><body>{items}</body></html>", headers={"content-type": "text/html"}
                )

        form = Form(action=f"{base_url}/post", method="post", fields={"message": "test"}, source_url=base_url)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        stored = [f for f in findings if f.severity == Severity.HIGH and f.title.startswith("Stored XSS")]
        assert stored, [f.title for f in findings]
        assert stored[0].raw.get("evidence")

    def test_stored_encoded_value_is_informational(self, base_url, monkeypatch):
        """A stored value echoed *escaped* on the display page is INFO (reflection point), never a
        HIGH stored XSS and no longer a LOW alert."""
        import html as htmllib

        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import dom_xss
        from scanner.vulns.xss_detect import run

        monkeypatch.setattr(dom_xss, "candidates", lambda e: [])  # this test covers the httpx pass only

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.store: list[str] = []

            def handle_request(self, req):
                if req.method == "POST":
                    self.store.append(parse_qs(req.content.decode()).get("message", [""])[0])
                    return httpx.Response(200, text="<html>ok</html>", headers={"content-type": "text/html"})
                items = "".join(f"<blockquote>{htmllib.escape(m)}</blockquote>" for m in self.store)
                return httpx.Response(
                    200, text=f"<html><body>{items}</body></html>", headers={"content-type": "text/html"}
                )

        form = Form(action=f"{base_url}/post", method="post", fields={"message": "test"}, source_url=base_url)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert not any(f.title.startswith("Stored XSS:") and f.severity == Severity.HIGH for f in findings)
        assert not any(f.severity == Severity.LOW for f in findings)  # no more LOW noise
        assert any(f.severity == Severity.INFO and f.raw.get("context") == "reflected" for f in findings)


class TestDomXssVectors:
    def test_payload_carries_token(self):
        from scanner.vulns import dom_xss

        p = dom_xss._payload("deadbeefcafe")
        assert "deadbeefcafe" in p and "onerror" in p and "__hadesxss" in p

    def test_fired_token_distinguishes_hook_and_alert(self):
        from scanner.vulns import dom_xss

        assert dom_xss._fired_token(_FakePageEval(["tok1"]), "tok1") == "dom-hook"
        assert dom_xss._fired_token(_FakePageEval(["ALERT:tok2"]), "tok2") == "alert"
        assert dom_xss._fired_token(_FakePageEval(["other"]), "tok3") == ""
        assert dom_xss._fired_token(_FakePageEval([]), "tok4") == ""

    def test_candidates_prioritise_textish_form_pages(self, monkeypatch):
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import dom_xss

        monkeypatch.undo()  # exercise the real candidates()
        f_text = Form(
            action="http://app.test/post", method="post", fields={"message": "x"}, source_url="http://app.test/board"
        )
        f_plain = Form(
            action="http://app.test/sub", method="post", fields={"id": "1"}, source_url="http://app.test/other"
        )
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[f_plain, f_text]))
        cands = dom_xss.candidates(eng)
        assert cands[0] == "http://app.test/board"  # textish form page first
        assert "http://app.test" in cands  # the target itself
        assert cands[-1] == "http://app.test/other"  # non-textish form page last

    def test_to_finding_is_high_with_evidence_and_chain(self):
        from scanner.vulns import dom_xss

        hit = dom_xss.DomXssHit(
            url="http://app.test/level2/frame",
            field="message",
            payload='"><img src=x onerror=...>',
            trigger="dom-hook",
            token="abc123",
        )
        f = dom_xss.to_finding(hit)
        assert f.module == "xss_detect" and f.severity == Severity.HIGH
        assert "browser-verified" in f.title.lower()
        assert f.raw.get("evidence") and f.raw.get("exploitation")
        assert f.raw["trigger"] == "dom-hook"

    def test_fragment_payload_quoting_avoids_attribute_clash(self):
        """In a single-quoted attribute the token must be double-quoted (and vice-versa)."""
        from scanner.vulns import dom_xss

        sq_tmpl = "x' onerror='{cb}"  # single-quoted onerror
        p = dom_xss._det_payload(sq_tmpl, '"', "TOKZ")
        assert 'window.__hadesxss("TOKZ")' in p  # token double-quoted → no early close
        assert dom_xss._poc_payload(sq_tmpl) == "x' onerror='alert(document.domain)"

    def test_to_finding_fragment_vector(self):
        from scanner.vulns import dom_xss

        poc = "https://t/level3/frame#x' onerror='alert(document.domain)"
        hit = dom_xss.DomXssHit(
            url="https://t/level3/frame",
            field="URL fragment (#)",
            payload="x' onerror='...",
            trigger="dom-hook",
            token="tk",
            vector="fragment",
            poc=poc,
        )
        f = dom_xss.to_finding(hit)
        assert f.severity == Severity.HIGH and "URL fragment" in f.title
        assert f.raw["vector"] == "fragment"
        assert f.raw["exploitation"][0]["command"] == poc  # repro is the full hash URL

    def test_set_param_replaces_query_value(self):
        from scanner.vulns import dom_xss

        out = dom_xss._set_param("http://t/level4/frame?timer=3", "timer", "');PWN//")
        assert "timer=" in out and "3" not in out.split("timer=")[1][:3]

    def test_field_templates_cover_event_handler_breakout(self):
        """A form field can feed an event handler, so the templates must include a JS-string breakout."""
        from scanner.vulns import dom_xss

        payloads = [dom_xss._det_payload(t, q, "TOK") for t, q in dom_xss._FIELD_TEMPLATES]
        assert any(p.startswith("');") for p in payloads)  # single-quoted JS string close
        assert any("<img" in p for p in payloads)  # innerHTML / attribute breakout

    def test_input_name_extracts_quoted_name(self):
        from scanner.vulns import xss_detect

        assert xss_detect._input_name("form field 'timer' (GET https://x)") == "timer"
        assert xss_detect._input_name("URL parameter 'timer'") == "timer"
        assert xss_detect._input_name("URL fragment (#)") is None

    def test_to_finding_param_vector_is_reflected_xss(self):
        from scanner.vulns import dom_xss

        poc = "http://t/level4/frame?timer=%27%29%3Balert(document.domain)%3B%2F%2F"
        hit = dom_xss.DomXssHit(
            url="http://t/level4/frame",
            field="URL parameter 'timer'",
            payload="');...//",
            trigger="dom-hook",
            token="tk",
            vector="param",
            poc=poc,
        )
        f = dom_xss.to_finding(hit)
        assert f.severity == Severity.HIGH
        assert f.title.startswith("Reflected XSS (browser-verified)")  # reflected, not DOM-based
        assert "timer" in f.title and f.raw["vector"] == "param"
        assert f.raw["exploitation"][0]["command"] == poc

    def test_run_emits_info_hint_when_browser_unavailable(self, base_url, monkeypatch):
        """With forms present but no browser, xss_detect surfaces a single INFO install hint."""
        from scanner import browser
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import dom_xss
        from scanner.vulns.xss_detect import run

        monkeypatch.setattr(browser, "ensure_chromium", lambda: False)
        monkeypatch.setattr(dom_xss, "candidates", lambda e: ["http://hint.test/board"])

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>nothing reflected</html>", headers={"content-type": "text/html"})

        form = Form(action=f"{base_url}/post", method="post", fields={"message": "test"}, source_url=base_url)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert any(f.severity == Severity.INFO and "no browser" in f.title.lower() for f in findings)


class TestCommandInjection:
    def test_output_based_is_critical(self, base_url):
        from scanner.vulns.command_injection import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                if "id" in q or "whoami" in q:
                    return httpx.Response(200, text="uid=0(root) gid=0(root) groups=0(root)")
                return httpx.Response(200, text="<html>normal</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/c?q=1")
        crit = [f for f in run(eng) if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["technique"] == "output-based"
        assert crit[0].raw["commix"].startswith("commix -u")

    def test_preexisting_command_output_text_is_not_false_positive(self, base_url):
        """A page that always contains command-output-like text (baseline included) is not RCE."""
        from scanner.vulns.command_injection import run

        # Every response — benign baseline AND injected — contains "Directory of " (e.g. a tutorial
        # page). The baseline guard must see the signal already present and refuse to flag it.
        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>Example: Directory of C:\\Users</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/c?q=1")
        assert not [f for f in run(eng) if f.raw.get("technique") == "output-based"]

    def test_time_based_is_critical(self, base_url, monkeypatch):
        from scanner.crawler import CrawlResult
        from scanner.vulns import command_injection

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/c?q=1"]))
        eng.request = MagicMock(return_value=httpx.Response(200, text="benign"))  # output stage fails

        def fake_timed(engine, url, **k):
            from urllib.parse import unquote_plus

            u = unquote_plus(url)
            if "sleep 5" in u or "timeout /t 5" in u or "ping -n 5" in u:
                return 5.2
            if "sleep 2" in u or "timeout /t 2" in u or "ping -n 2" in u:
                return 2.1
            return 0.1

        monkeypatch.setattr(command_injection, "timed_get", fake_timed)
        crit = [f for f in command_injection.run(eng) if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["technique"] == "time-based"

    def test_time_based_requires_reproduced_delay(self, base_url, monkeypatch):
        """A one-off slow response that does not reproduce must not be reported as time-based RCE."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import command_injection

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/c?q=1"]))
        eng.request = MagicMock(return_value=httpx.Response(200, text="benign"))

        calls = {"long": 0}

        def flaky_timed(engine, url, **k):
            from urllib.parse import unquote_plus

            u = unquote_plus(url)
            if "sleep 5" in u or "timeout /t 5" in u or "ping -n 5" in u:
                calls["long"] += 1
                return 5.2 if calls["long"] == 1 else 0.1  # slow once, then fast → a spike
            if "sleep 2" in u or "timeout /t 2" in u or "ping -n 2" in u:
                return 2.1
            return 0.1

        monkeypatch.setattr(command_injection, "timed_get", flaky_timed)
        assert not [f for f in command_injection.run(eng) if f.raw.get("technique") == "time-based"]

    def test_safe_mode_skips(self):
        from config import SAFE_MODE_RATE_DELAY
        from scanner.vulns.command_injection import run

        eng = ScanEngine("https://example.com", rate_delay=SAFE_MODE_RATE_DELAY)
        findings = run(eng)
        assert len(findings) == 1 and "safe mode" in findings[0].title.lower()


class TestSSTI:
    def test_evaluated_expression_is_critical(self, base_url):
        import re as _re

        from scanner.vulns.ssti_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                from urllib.parse import unquote_plus

                q = unquote_plus(parse_qs(urlparse(str(req.url)).query).get("q", [""])[0])
                # A real engine evaluates ANY arithmetic inside a {{ }} expression (so both the primary
                # and the confirmation expression are computed).
                m = _re.search(r"\{\{\s*(\d+)\*(\d+)\s*\}\}", q)
                if m:
                    return httpx.Response(200, text=f"<html>result: {int(m.group(1)) * int(m.group(2))}</html>")
                return httpx.Response(200, text="<html>x</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/t?q=1")
        assert any(f.severity == Severity.CRITICAL for f in run(eng))

    def test_echo_of_product_without_evaluation_is_not_flagged(self, base_url):
        """A page that returns the FIRST magic product for any input but does not actually evaluate
        arithmetic (the confirmation expression's product never appears) must not be flagged."""
        from scanner.vulns.ssti_detect import _PRODUCT, run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                from urllib.parse import unquote_plus

                q = unquote_plus(parse_qs(urlparse(str(req.url)).query).get("q", [""])[0])
                # Returns the first product whenever the first expression is present, but never computes
                # the second expression → confirmation fails → no finding.
                if "9787*7919" in q:
                    return httpx.Response(200, text=f"<html>{_PRODUCT}</html>")
                return httpx.Response(200, text="<html>x</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/t?q=1")
        assert not [f for f in run(eng) if f.severity == Severity.CRITICAL]

    def test_echoed_expression_not_flagged(self, base_url):
        from scanner.vulns.ssti_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]
                return httpx.Response(200, text=f"<html>you said: {q}</html>")  # literal echo

        eng = _inj_engine(base_url, _T(), f"{base_url}/t?q=1")
        assert not [f for f in run(eng) if f.severity == Severity.CRITICAL]

    def test_preexisting_product_not_false_positive(self, base_url):
        """A page that always contains the product number (e.g. a real order id) is not SSTI."""
        from scanner.vulns.ssti_detect import _PRODUCT, run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=f"<html>order {_PRODUCT} confirmed</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/t?q=1")
        assert not [f for f in run(eng) if f.severity == Severity.CRITICAL]

    def test_smarty_bare_brace_evaluated_is_critical(self, base_url):
        """The bare-brace {a*b} (Smarty/Velocity) syntax is evaluated → Critical SSTI."""
        import re as _re

        from scanner.vulns.ssti_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                from urllib.parse import unquote_plus

                val = unquote_plus(parse_qs(urlparse(str(req.url)).query).get("q", [""])[0]).strip()
                # Evaluate ONLY the bare single-brace form, not {{…}}/${…}/#{…}; any arithmetic inside.
                m = _re.match(r"\{(\d+)\*(\d+)\}$", val)
                if m:
                    return httpx.Response(200, text=f"<html>{int(m.group(1)) * int(m.group(2))}</html>")
                return httpx.Response(200, text="<html>x</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/t?q=1")
        assert any(f.severity == Severity.CRITICAL for f in run(eng))


class TestLFI:
    def test_passwd_read_is_high(self, base_url):
        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = parse_qs(urlparse(str(req.url)).query).get("file", [""])[0]
                if "etc/passwd" in q:
                    return httpx.Response(200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
                return httpx.Response(200, text="<html>page</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["signal"].startswith("root:")

    def test_preexisting_passwd_text_is_not_false_positive(self, base_url):
        """A page that always quotes an /etc/passwd line (a tutorial) is not an LFI read."""
        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Baseline AND injected responses both carry the passwd signature → untrustworthy.
                return httpx.Response(200, text="<html>Example: root:x:0:0:root:/root:/bin/bash</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]

    def test_preexisting_winini_text_is_not_false_positive(self, base_url):
        """A docs page that always shows a win.ini snippet ([fonts]/[extensions]) is not an LFI read."""
        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>Sample win.ini: [fonts]\n[extensions]</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]

    def test_static_base64_php_blob_is_not_false_positive(self, base_url):
        """A page that always serves a base64 blob decoding to PHP (regardless of our payload) is not a
        php://filter disclosure — the per-signature baseline guard sees it already present."""
        import base64 as _b64

        from scanner.vulns.lfi_detect import run

        blob = _b64.b64encode(b"<?php echo 'hello'; ?>").decode()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=blob)  # identical for baseline and every payload

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=index")
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]

    def test_windows_winini_read_is_high(self, base_url):
        """A Windows path payload that returns win.ini content is a confirmed HIGH read."""
        from urllib.parse import unquote_plus

        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = unquote_plus(parse_qs(urlparse(str(req.url)).query).get("file", [""])[0])
                if "win.ini" in q:
                    return httpx.Response(200, text="; for 16-bit app support\n[fonts]\n[extensions]\n")
                return httpx.Response(200, text="<html>page</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and "win.ini" in high[0].raw["signal"]

    def test_php_filter_source_disclosure_is_high(self, base_url):
        """A php://filter base64 blob that decodes to PHP source is a confirmed HIGH read."""
        import base64 as _b64
        from urllib.parse import unquote_plus

        from scanner.vulns.lfi_detect import run

        blob = _b64.b64encode(b"<?php $db_password = 'supersecret'; // config ?>").decode()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = unquote_plus(parse_qs(urlparse(str(req.url)).query).get("file", [""])[0])
                if "convert.base64-encode" in q:
                    return httpx.Response(200, text=blob)
                return httpx.Response(200, text="<html>page</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=index")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and "PHP source" in high[0].raw["signal"]

    def test_invalid_url_does_not_kill_module(self, base_url):
        """A malformed URL raises httpx.InvalidURL, which is not an httpx.HTTPError. The shared
        injector plumbing must swallow it so one bad input point is skipped, not the whole LFI pass
        (regression — this previously ended the module mid-scan)."""
        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.InvalidURL("For absolute URLs, path must be empty or begin with '/'")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        findings = run(eng)  # must not raise
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "None Detected" in findings[0].title

    def test_no_lfi_is_info(self, base_url):
        from scanner.vulns.lfi_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>nothing here</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/p?file=home")
        assert all(f.severity == Severity.INFO for f in run(eng))


class TestOpenRedirect:
    def test_open_redirect_is_medium(self, base_url):
        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("u", [""])[0]
                if val.startswith("https://hades-"):
                    return httpx.Response(302, headers={"location": val})
                return httpx.Response(200, text="ok")

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?u=1")
        med = [f for f in run(eng) if f.severity == Severity.MEDIUM]
        assert med and med[0].raw["mechanism"] == "Location header"

    def test_same_host_redirect_not_flagged(self, base_url):
        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(302, headers={"location": "/dashboard"})  # internal only

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?u=1")
        assert not [f for f in run(eng) if f.severity in (Severity.MEDIUM, Severity.HIGH)]

    def test_auth_flow_param_is_high_with_oauth_note(self, base_url):
        """A redirect on a login/return param escalates to HIGH and the finding explains the OAuth risk."""
        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("returnUrl", [""])[0]
                if val.startswith("https://hades-"):
                    return httpx.Response(302, headers={"location": val})
                return httpx.Response(200, text="ok")

        eng = _inj_engine(base_url, _T(), f"{base_url}/login?returnUrl=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high, "login/return param should be HIGH"
        assert "OAuth" in high[0].description or "oauth" in high[0].description.lower()
        assert "allowlist" in high[0].recommendation.lower()

    def test_scheme_relative_bypass_detected(self, base_url):
        """An app that blocks https:// but still follows a scheme-relative //host is an open redirect."""
        from urllib.parse import unquote

        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = unquote(parse_qs(urlparse(str(req.url)).query).get("u", [""])[0])
                if val.startswith("//hades-"):  # only the scheme-relative form is followed
                    return httpx.Response(302, headers={"location": val})
                return httpx.Response(200, text="ok")

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?u=1")
        med = [f for f in run(eng) if f.severity in (Severity.MEDIUM, Severity.HIGH)]
        assert med and med[0].raw["payload"].startswith("//hades-")


class TestCRLFDetect:
    """crlf_detect — CRLF injection / HTTP response-splitting indicators (CWE-113)."""

    @staticmethod
    def _split_server(reflect=("x-hades-crlf", "set-cookie")):
        """A transport that simulates a vulnerable server: it decodes the param value and, for any
        injected header line whose name is in *reflect*, emits it as a real response header (a split).
        ``reflect=()`` makes it a safe server that never splits."""
        from urllib.parse import unquote

        allow = {r.lower() for r in reflect}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = unquote(parse_qs(urlparse(str(req.url)).query).get("p", [""])[0])
                headers = []
                if "\n" in val:
                    for line in val.replace("\r\n", "\n").split("\n")[1:]:
                        if ":" in line:
                            k, v = line.split(":", 1)
                            if k.strip().lower() in allow:
                                headers.append((k.strip(), v.strip()))
                return httpx.Response(200, headers=headers, text="ok")

        return _T()

    def test_header_injection_is_high_and_verified(self, base_url):
        from scanner.vulns.crlf_detect import run

        eng = _inj_engine(base_url, self._split_server(), f"{base_url}/r?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high, "a server that reflects an injected header should be flagged HIGH"
        f = high[0]
        assert f.verified is True
        assert f.cwe == "CWE-113"
        assert "nuclei" in f.redteam_tools
        assert "X-Hades-CRLF" in f.raw["payload"] or "Set-Cookie" in f.raw["payload"]

    def test_set_cookie_injection_detected(self, base_url):
        """A server that rejects an arbitrary custom header but still allows a Set-Cookie split."""
        from scanner.vulns.crlf_detect import run

        eng = _inj_engine(base_url, self._split_server(reflect=("set-cookie",)), f"{base_url}/r?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["vector"] == "set-cookie"

    def test_body_only_reflection_not_flagged(self, base_url):
        """The value echoed only in the body (never as a parsed header) must NOT be a false positive."""
        from scanner.vulns.crlf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("p", [""])[0]
                return httpx.Response(200, text=f"you said: {val}")  # reflected in BODY only

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?p=1")
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]
        assert any(f.severity == Severity.INFO for f in run(eng))

    def test_clean_server_is_info(self, base_url):
        from scanner.vulns.crlf_detect import run

        eng = _inj_engine(base_url, self._split_server(reflect=()), f"{base_url}/r?p=1")
        findings = run(eng)
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "None Detected" in findings[0].title

    def test_safe_mode_skips(self, base_url):
        import config
        from scanner.crawler import CrawlResult
        from scanner.vulns.crlf_detect import run

        eng = ScanEngine(base_url, rate_delay=config.SAFE_MODE_RATE_DELAY)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/r?p=1"]))
        findings = run(eng)
        assert findings[0].severity == Severity.INFO and "Safe Mode" in findings[0].title

    def test_no_params_is_info(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.crlf_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        findings = run(eng)
        assert findings[0].severity == Severity.INFO
        assert "No Injectable Parameters" in findings[0].title

    def test_invalid_url_does_not_kill_module(self, base_url):
        """A malformed URL raises httpx.InvalidURL (outside the HTTPError tree). One such probe must
        be skipped, not propagate out of run() and end the whole module (regression)."""
        from scanner.vulns.crlf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.InvalidURL("For absolute URLs, path must be empty or begin with '/'")

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?p=1")
        findings = run(eng)  # must not raise
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "None Detected" in findings[0].title


class TestSSRF:
    def test_metadata_read_is_medium(self, base_url):
        from scanner.vulns.ssrf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("url", [""])[0]
                if "169.254.169.254" in val:
                    return httpx.Response(200, text="ami-id: ami-123\ninstance-id: i-456\nlocal-ipv4: 10.0.0.5")
                return httpx.Response(200, text="<html>ok</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/fetch?url=http://a")
        med = [f for f in run(eng) if f.severity == Severity.MEDIUM]
        assert med and "metadata" in med[0].raw["signal"].lower()

    def test_no_ssrf_is_info(self, base_url):
        from scanner.vulns.ssrf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html>ok</html>")

        eng = _inj_engine(base_url, _T(), f"{base_url}/fetch?url=http://a")
        assert all(f.severity == Severity.INFO for f in run(eng))

    def test_static_metadata_text_endpoint_is_not_false_positive(self, base_url):
        """A plain-text endpoint that always echoes metadata-like text (a status/monitoring page),
        regardless of the URL we inject, must not be read as SSRF (baseline guard)."""
        from scanner.vulns.ssrf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Same body for the benign baseline value AND the metadata payload → untrustworthy.
                return httpx.Response(
                    200,
                    text="ami-id local-ipv4 instance-id iam/security-credentials/",
                    headers={"content-type": "text/plain"},
                )

        eng = _inj_engine(base_url, _T(), f"{base_url}/fetch?url=http://a")
        assert all(f.severity == Severity.INFO for f in run(eng))


class TestDefaultCreds:
    def test_phpmyadmin_detected_advisory(self, engine_factory, base_url):
        from scanner.vulns.default_creds import run
        from scanner.web import dir_listing  # noqa: F401 - ensure package import path

        eng = engine_factory(
            {
                f"{base_url}/phpmyadmin/": httpx.Response(200, text="<html><title>phpMyAdmin</title></html>"),
            }
        )
        findings = run(eng)
        assert any(f.severity == Severity.MEDIUM and "phpmyadmin" in f.title.lower() for f in findings)

    def test_nothing_detected_is_info(self, engine_factory, base_url):
        from scanner.vulns.default_creds import run

        eng = engine_factory({base_url: httpx.Response(200, text="<html>plain</html>")})
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_newly_added_service_detected(self, engine_factory, base_url):
        """A newly-catalogued interface (Zabbix) is fingerprinted and reports its documented defaults."""
        from scanner.vulns.default_creds import run

        eng = engine_factory(
            {
                f"{base_url}/zabbix/": httpx.Response(200, text="<html><title>Zabbix</title></html>"),
            }
        )
        findings = run(eng)
        zbx = [f for f in findings if "zabbix" in f.title.lower()]
        assert zbx and zbx[0].severity == Severity.MEDIUM
        assert "Admin/zabbix" in zbx[0].raw["default_credentials"]

    def test_detection_via_www_authenticate_realm(self, engine_factory, base_url):
        """A service identified only by its WWW-Authenticate realm (401) is still detected."""
        from scanner.vulns.default_creds import run

        eng = engine_factory(
            {
                f"{base_url}/manager/html": httpx.Response(
                    401, text="", headers={"www-authenticate": 'Basic realm="Tomcat Manager Application"'}
                ),
            }
        )
        findings = run(eng)
        assert any("tomcat" in f.title.lower() and f.severity == Severity.MEDIUM for f in findings)

    def test_homepage_namedrop_is_not_detected(self, engine_factory, base_url):
        """A homepage that merely mentions a product in its body (a blog/marketing page) must NOT be
        fingerprinted as that root-path service."""
        from scanner.vulns.default_creds import run

        # "/" responds with a page that name-drops Grafana/Prometheus/Netdata in body text only.
        eng = engine_factory(
            {
                base_url: httpx.Response(
                    200,
                    text=(
                        "<html><title>Our Blog</title><body>We love Grafana, Prometheus and Netdata "
                        "for monitoring — here is how we use them.</body></html>"
                    ),
                ),
            }
        )
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO

    def test_soft404_routing_is_not_detected(self, engine_factory, base_url):
        """A path that doesn't exist and routes back to the homepage must not fingerprint a service."""
        from scanner.vulns.default_creds import run

        home = "<html><title>Acme</title><body>" + ("welcome " * 200) + "</body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Every path (including /phpmyadmin/) returns the same homepage → soft-404 router.
                return httpx.Response(200, text=home)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO


class TestJwtAttacks:
    def _jwks_engine(self, token: str, jwks: str | None, exploit: bool = False):
        """ScanEngine serving *token* in a JS page and (optionally) a JWKS at the standard path."""
        from scanner.crawler import CrawlResult

        responses = {}
        if jwks is not None:
            responses["http://jwt.test/.well-known/jwks.json"] = httpx.Response(
                200, text=jwks, headers={"content-type": "application/json"}
            )
        eng = ScanEngine("http://jwt.test", rate_delay=0, exploit=exploit)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'var t="{token}";'}))
        eng._client = httpx.Client(
            transport=MockTransport(responses, default_status=404), follow_redirects=True, verify=False
        )
        return eng

    def test_alg_confusion_detected_when_jwks_present(self):
        from scanner.vulns import jwt_attacks

        jwks, token = _rsa_jwks_and_token()
        findings = jwt_attacks.run(self._jwks_engine(token, jwks))
        ac = [f for f in findings if "Algorithm-Confusion" in f.title]
        assert len(ac) == 1
        f = ac[0]
        assert f.severity == Severity.MEDIUM
        assert f.raw.get("jwks_source") == "/.well-known/jwks.json"
        assert f.verified is False  # detection-only without --exploit
        assert "forged_token" not in f.raw
        assert f.cwe == "CWE-347"  # auto-tagged by the module taxonomy

    def test_alg_confusion_not_flagged_without_retrievable_key(self):
        from scanner.vulns import jwt_attacks

        _, token = _rsa_jwks_and_token()
        findings = jwt_attacks.run(self._jwks_engine(token, jwks=None))  # JWKS → 404
        assert not [f for f in findings if "Algorithm-Confusion" in f.title]

    def test_alg_confusion_forge_poc_under_exploit(self):
        from scanner.vulns import jwt_attacks

        jwks, token = _rsa_jwks_and_token()
        findings = jwt_attacks.run(self._jwks_engine(token, jwks, exploit=True))
        ac = [f for f in findings if "Algorithm-Confusion" in f.title]
        assert len(ac) == 1
        f = ac[0]
        assert f.raw.get("forged_token")  # a local HS256 PoC was minted
        assert f.raw.get("confidence") == "high"
        assert "forged" in (f.verification or "").lower()

    def test_symmetric_token_has_no_alg_confusion(self):
        from scanner.vulns import jwt_attacks

        jwks, _ = _rsa_jwks_and_token()
        tok = _make_jwt({"role": "admin"}, secret="secret")  # HS256 — not asymmetric
        findings = jwt_attacks.run(self._jwks_engine(tok, jwks))
        assert not [f for f in findings if "Algorithm-Confusion" in f.title]

    def test_weak_hmac_secret_cracked(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"user": "bob", "role": "admin"}, secret="secret")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'var t="{tok}";'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        findings = jwt_attacks.run(eng)
        assert any(f.raw.get("secret") == "secret" and f.severity == Severity.CRITICAL for f in findings)

    def test_alg_none_is_critical(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"role": "admin"}, alg="none")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'token="{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        findings = jwt_attacks.run(eng)
        assert any(f.raw.get("alg") == "none" and f.severity == Severity.CRITICAL for f in findings)

    def test_strong_secret_not_cracked(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"role": "admin"}, secret="b7f3c1a9e6d4f8821094aa55cc77ee33longrandom")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        assert not [f for f in jwt_attacks.run(eng) if f.raw.get("secret")]

    def test_critical_findings_carry_evidence(self):
        """Both CRITICAL JWT findings must ship a non-empty evidence proof block."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        none_tok = _make_jwt({"role": "admin"}, alg="none")
        weak_tok = _make_jwt({"role": "admin"}, secret="secret")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(pages={"http://jwt.test/a.js": f'a="{none_tok}"; b="{weak_tok}"'})
        )
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        crit = [f for f in jwt_attacks.run(eng) if f.severity == Severity.CRITICAL]
        assert len(crit) == 2
        assert all(f.raw.get("evidence") for f in crit)

    def test_framework_default_secret_cracked(self):
        """A framework-default secret added to the wordlist must now be cracked."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"user": "bob"}, secret="django-insecure")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        findings = jwt_attacks.run(eng)
        assert any(f.raw.get("secret") == "django-insecure" for f in findings)

    def test_jwt_io_example_token_is_skipped(self):
        """The jwt.io sample token (sub 1234567890 / John Doe) embedded in docs must not be analysed —
        it is signed with a wordlist secret and would otherwise be a CRITICAL false positive."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        # Canonical jwt.io sample payload, signed with the wordlist value "your-256-bit-secret".
        tok = _make_jwt({"sub": "1234567890", "name": "John Doe", "iat": 1516239022}, secret="your-256-bit-secret")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/docs.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        assert jwt_attacks.run(eng) == []

    def test_token_source_recorded_in_evidence(self):
        """A finding records where the token was found and warns when it is from page/JS source."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"user": "bob", "role": "admin"}, secret="secret")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        crit = [f for f in jwt_attacks.run(eng) if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw.get("token_source") == "page/JS source"
        assert "documentation/example" in crit[0].description

    def test_sensitive_claim_leak_is_medium(self):
        """A password/api_key claim in the (unencrypted) payload is reported as Medium."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        # Strong secret so the crack does not fire — isolate the sensitive-claim check.
        tok = _make_jwt({"user": "bob", "password": "hunter2"}, secret="b7f3c1a9e6d4f8821094aa55cc77ee33longrandom")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        f = [x for x in jwt_attacks.run(eng) if x.raw.get("sensitive_claims")]
        assert f and f[0].severity == Severity.MEDIUM and "password" in f[0].raw["sensitive_claims"]


class TestAuthBypass:
    def test_path_mutation_bypass_is_high(self):
        from scanner.vulns import auth_bypass

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/admin":
                    return httpx.Response(403, text="Forbidden 403")
                if p == "/admin/":
                    return httpx.Response(200, text="<html>Admin dashboard - secret control panel</html>")
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = auth_bypass.run(eng)
        assert findings and findings[0].severity == Severity.HIGH and findings[0].raw["path"] == "/admin"

    def test_no_bypass_is_silent(self):
        from scanner.vulns import auth_bypass

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path.startswith("/admin"):
                    return httpx.Response(403, text="Forbidden")
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert auth_bypass.run(eng) == []

    def test_homepage_routing_is_not_a_bypass(self):
        """A path mutation that just routes to the generic homepage (200) is not a real bypass."""
        from scanner.vulns import auth_bypass

        home = "<html><body>Welcome home — lots of normal marketing content here.</body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                p = req.url.path
                if p == "/admin":
                    return httpx.Response(403, text="Forbidden")
                if p == "/" or p.lower().startswith("/admin"):
                    return httpx.Response(200, text=home)  # mutations route to the homepage
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert auth_bypass.run(eng) == []

    def test_mutation_to_login_page_is_not_a_bypass(self):
        """A 403 path whose mutation returns a 200 LOGIN page is not a bypass — you still must log in."""
        from scanner.vulns import auth_bypass

        login = (
            "<html><body><h1>Sign in</h1><form>"
            "<input name='user'><input type='password' name='pw'></form></body></html>"
        )

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/admin":
                    return httpx.Response(403, text="Forbidden")
                if p.lower().startswith("/admin"):
                    return httpx.Response(200, text=login)  # mutations land on the login form
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert auth_bypass.run(eng) == []


class TestBruteforce:
    def test_disabled_by_default(self):
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import bruteforce

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        eng = ScanEngine("http://bf.test", rate_delay=0)  # bruteforce defaults to False
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=False, verify=False)
        assert bruteforce.run(eng) == []

    def test_form_spray_finds_admin_admin(self):
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import bruteforce

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                vals = parse_qs(req.content.decode())
                u, p = vals.get("username", [""])[0], vals.get("password", [""])[0]
                if u == "admin" and p == "admin":
                    return httpx.Response(200, text="<html>welcome to your dashboard</html>")
                return httpx.Response(200, text="<html>invalid credentials</html>")

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        eng = ScanEngine("http://bf.test", rate_delay=0, bruteforce=True)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = bruteforce.run(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["username"] == "admin" and findings[0].raw["password"] == "admin"

    def test_no_false_positive_when_attempt_matches_failed_baseline(self):
        """Every login (bad or 'valid') returns the same page that happens to contain 'welcome' — the
        body-difference guard must stop this from reporting a false valid-login."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import bruteforce

        page = "<html><body>Welcome! Please sign in. Dashboard preview below.</body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text=page)  # identical for every credential pair

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        eng = ScanEngine("http://bf.test", rate_delay=0, bruteforce=True)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert bruteforce.run(eng) == []

    def test_basic_auth_spray(self):
        import base64 as _b64

        from scanner.crawler import CrawlResult
        from scanner.vulns import bruteforce

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path != "/admin":
                    return httpx.Response(404, text="nf")
                auth = req.headers.get("authorization")
                if auth and _b64.b64decode(auth.split()[1]).decode() == "admin:admin":
                    return httpx.Response(200, text="ok")
                return httpx.Response(401, headers={"www-authenticate": 'Basic realm="x"'})

        eng = ScanEngine("http://bf.test", rate_delay=0, bruteforce=True)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = bruteforce.run(eng)
        assert any(f.raw.get("kind") == "HTTP Basic-Auth" and f.raw["password"] == "admin" for f in findings)


class TestCveMapping:
    _NVD = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-23017",
                    "published": "2021-05-25T00:00:00",
                    "lastModified": "2021-06-01T00:00:00",
                    "descriptions": [{"lang": "en", "value": "nginx resolver off-by-one"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"},
                                "baseSeverity": "CRITICAL",
                            }
                        ]
                    },
                    "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                    "references": [],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                            "vulnerable": True,
                                            "versionStartIncluding": "0.6.18",
                                            "versionEndExcluding": "1.21.0",
                                        }
                                    ]
                                }
                            ]
                        }
                    ],
                }
            }
        ]
    }

    def test_version_accurate_no_false_positive(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd
        from scanner.engine import ScanEngine
        from scanner.vulns import cve_mapping

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(cve_mapping, "_NVD_DELAY", 0)
        monkeypatch.setattr(fd, "query_nvd", lambda *a, **k: self._NVD)
        eng = ScanEngine("https://target.test", rate_delay=0)

        # Detected version IS in the affected range -> mapped.
        hits = cve_mapping.lookup("nginx", "1.18.0", eng)
        assert any(f.raw.get("cve_id") == "CVE-2021-23017" for f in hits)
        assert all(f.module == "cve_mapping" for f in hits)
        # Patched version is NOT in range -> no finding (the old keywordSearch would have matched).
        assert cve_mapping.lookup("nginx", "1.25.0", eng) == []
        # No CPE alias for an unknown product -> no guessing, no false positive.
        assert cve_mapping.lookup("AcmeCustomServer", "1.0", eng) == []


class TestIdorDetect:
    def _eng(self, responses: dict, **kw) -> ScanEngine:
        kw.setdefault("rate_delay", 0)
        eng = ScanEngine("https://example.com", **kw)
        eng._client = httpx.Client(transport=MockTransport(responses), follow_redirects=True, verify=False)
        return eng

    @staticmethod
    def _crawl(eng, param_urls):
        from scanner.crawler import CrawlResult

        eng._crawl_result = CrawlResult(parametrised_urls=list(param_urls))

    # A big shared template + a small differing owner line ⇒ "different object, same page type".
    _NAV = "<nav>" + "Home Profile Orders Settings Logout " * 18 + "</nav>"

    def _record(self, owner):
        return (
            "<html><body>"
            + self._NAV
            + "<h1>Account</h1><p>Owner: "
            + owner
            + "</p><footer>(c) corp test corp test corp test</footer></body></html>"
        )

    def test_idor_enumeration_detected(self):
        from scanner.vulns import idor_detect

        eng = self._eng(
            {
                "https://example.com/account?id=5": httpx.Response(200, html=self._record("Alice Anderson 5")),
                "https://example.com/account?id=6": httpx.Response(200, html=self._record("Robert Brown 6")),
            }
        )
        self._crawl(eng, ["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        assert findings, "expected an IDOR enumeration finding"
        f = findings[0]
        assert f.module == "idor_detect" and f.severity.value == "high"
        assert "id=6" in f.raw.get("proof_url", "")
        assert "authorization check" in f.recommendation.lower()  # actionable remediation present
        eng.close()

    def test_bola_missing_authz_detected(self):
        from scanner.vulns import idor_detect

        obj = "<html><body>" + ("private account record " * 50) + "<p>Owner id 10</p></body></html>"
        eng = self._eng({"https://example.com/doc?id=10": httpx.Response(200, html=obj)})
        eng._anon_client = httpx.Client(
            transport=MockTransport({"https://example.com/doc?id=10": httpx.Response(200, html=obj)}),
            follow_redirects=True,
            verify=False,
        )
        eng.authenticated = True
        self._crawl(eng, ["https://example.com/doc?id=10"])
        findings = idor_detect.run(eng)
        assert any("without a session" in f.title for f in findings)
        eng.close()

    def test_no_fp_on_identical_pages(self):
        from scanner.vulns import idor_detect

        same = "<html><body>" + ("catalogue product page " * 50) + "</body></html>"
        eng = self._eng(
            {
                "https://example.com/p?id=5": httpx.Response(200, html=same),
                "https://example.com/p?id=6": httpx.Response(200, html=same),
            }
        )
        self._crawl(eng, ["https://example.com/p?id=5"])
        assert idor_detect.run(eng) == []  # identical objects (ratio ~1.0) → not flagged
        eng.close()

    def test_non_id_params_ignored(self):
        from scanner.vulns import idor_detect

        # 'cat' is not an object-reference name → never probed (keeps catalogue params out of noise).
        eng = self._eng(
            {
                "https://example.com/list?cat=5": httpx.Response(200, html=self._record("A 5")),
                "https://example.com/list?cat=6": httpx.Response(200, html=self._record("B 6")),
            }
        )
        self._crawl(eng, ["https://example.com/list?cat=5"])
        assert idor_detect.run(eng) == []
        eng.close()

    def test_skipped_in_safe_mode(self):
        import config
        from scanner.vulns import idor_detect

        eng = self._eng(
            {"https://example.com/account?id=5": httpx.Response(200, html="x" * 400)},
            rate_delay=config.SAFE_MODE_RATE_DELAY,
        )
        self._crawl(eng, ["https://example.com/account?id=5"])
        assert idor_detect.run(eng) == []
        eng.close()

    # ── JSON / API awareness ──────────────────────────────────────────────
    def test_idor_json_api_enumeration(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import idor_detect

        def obj(i, name):
            return httpx.Response(200, json={"id": i, "name": name, "email": f"{name}@corp.test", "role": "user"})

        eng = self._eng(
            {
                "https://example.com/api/users/5": obj(5, "alice"),
                "https://example.com/api/users/6": obj(6, "bob"),
            }
        )
        eng._crawl_result = CrawlResult(internal_links={"https://example.com/api/users/5"})
        findings = idor_detect.run(eng)
        assert findings, "expected a JSON IDOR finding (same schema, different values)"
        assert "/api/users/6" in findings[0].raw["proof_url"]
        assert findings[0].poc.startswith("curl ")
        eng.close()

    def test_bola_json_api_detected(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import idor_detect

        payload = {"id": 10, "iban": "FR7612345", "balance": 4200}
        eng = self._eng({"https://example.com/api/orders/10": httpx.Response(200, json=payload)})
        eng._anon_client = httpx.Client(
            transport=MockTransport({"https://example.com/api/orders/10": httpx.Response(200, json=payload)}),
            follow_redirects=True,
            verify=False,
        )
        eng.authenticated = True
        eng._crawl_result = CrawlResult(internal_links={"https://example.com/api/orders/10"})
        findings = idor_detect.run(eng)
        bola = [f for f in findings if "without a session" in f.title]
        assert bola and bola[0].raw["confidence"] == "high"
        eng.close()

    # ── self-baseline noise floor (dynamic pages) ─────────────────────────
    _SHARED = "<html><body>" + ("stable dashboard navigation footer panel " * 22) + "{body}</body></html>"

    def _fresh_eng(self, handler):
        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=_FreshTransport(handler), follow_redirects=True, verify=False)
        return eng

    def test_self_baseline_ignores_dynamic_noise(self):
        import uuid

        from scanner.crawler import CrawlResult
        from scanner.vulns import idor_detect

        # Every id returns the SAME object; only a per-request token changes (dynamic page).
        def handler(url):
            if "/account" in url and "id=" in url:
                return self._SHARED.format(body=f"<p>Owner: Alice</p><span>{uuid.uuid4()}</span>")
            return None

        eng = self._fresh_eng(handler)
        eng._crawl_result = CrawlResult(parametrised_urls=["https://example.com/account?id=5"])
        assert idor_detect.run(eng) == []  # token-only churn must NOT look like another object
        eng.close()

    def test_self_baseline_still_detects_real_object(self):
        import uuid

        from scanner.crawler import CrawlResult
        from scanner.vulns import idor_detect

        # Same template, but a substantially different data block per id → a real other object.
        blocks = {"5": "Owner: Alice Anderson " * 12, "6": "Owner: Robert Brown plus extra detail " * 12}

        def handler(url):
            for i, blk in blocks.items():
                if f"id={i}" in url:
                    return self._SHARED.format(body=f"<p>{blk}</p><span>{uuid.uuid4()}</span>")
            return None

        eng = self._fresh_eng(handler)
        eng._crawl_result = CrawlResult(parametrised_urls=["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        assert findings and "id=6" in findings[0].raw["proof_url"]
        eng.close()

    # ── gated active cross-object confirmation (--exploit + a session) ────
    def _auth_eng(self, responses, anon_responses, *, exploit=True, **kw):
        kw.setdefault("rate_delay", 0)
        eng = ScanEngine("https://example.com", **kw)
        eng._client = httpx.Client(transport=MockTransport(responses), follow_redirects=True, verify=False)
        eng._anon_client = httpx.Client(transport=MockTransport(anon_responses), follow_redirects=True, verify=False)
        eng.authenticated = True
        eng.exploit = exploit
        return eng

    _LOGIN = '<html><body>Please sign in<form><input type="password" name="pw"></form></body></html>'

    def test_active_confirmation_verifies_session_scoped_idor(self):
        from scanner.vulns import idor_detect

        # id 5 → 6 is a different object WITH the session; anonymously id 6 is denied (login wall)
        # ⇒ the cross-object read is scoped to the session ⇒ confirmed, verified, looted.
        eng = self._auth_eng(
            responses={
                "https://example.com/account?id=5": httpx.Response(200, html=self._record("Alice Anderson 5")),
                "https://example.com/account?id=6": httpx.Response(200, html=self._record("Robert Brown 6")),
            },
            anon_responses={
                "https://example.com/account?id=6": httpx.Response(403, html=self._LOGIN),
            },
        )
        self._crawl(eng, ["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        idor = [f for f in findings if "IDOR" in f.title]
        assert idor, "expected an IDOR enumeration finding"
        f = idor[0]
        assert f.verified is True and f.raw["confidence"] == "high"
        assert f.title.startswith("Confirmed IDOR")
        assert "session" in f.verification.lower()
        assert f.raw.get("active_confirmed") is True
        # proof written to loot/ and carries both the authenticated and the anonymous response
        loot_path = f.raw.get("loot")
        assert loot_path and os.path.exists(loot_path)
        proof = open(loot_path, encoding="utf-8").read()
        assert "WITH scan session" in proof and "WITHOUT session" in proof and "Robert Brown" in proof
        eng.close()

    def test_active_confirmation_skips_public_resource(self):
        from scanner.vulns import idor_detect

        # Anonymous client ALSO reads id 6 (same object) ⇒ the resource is simply public, not a
        # session-scoped cross-object read ⇒ left as the UNVERIFIED indicator, not a confirmation.
        robert = self._record("Robert Brown 6")
        eng = self._auth_eng(
            responses={
                "https://example.com/account?id=5": httpx.Response(200, html=self._record("Alice Anderson 5")),
                "https://example.com/account?id=6": httpx.Response(200, html=robert),
            },
            anon_responses={
                "https://example.com/account?id=6": httpx.Response(200, html=robert),
            },
        )
        self._crawl(eng, ["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        idor = [f for f in findings if "IDOR" in f.title]
        assert idor, "the heuristic enumeration finding must still be reported"
        f = idor[0]
        assert f.verified is False and f.raw["confidence"] == "medium"
        assert f.title.startswith("Possible IDOR")
        assert "loot" not in f.raw
        eng.close()

    def test_active_confirmation_gated_off_without_exploit(self):
        from scanner.vulns import idor_detect

        # A session is established but --exploit is NOT set ⇒ no active confirmation, no loot.
        eng = self._auth_eng(
            responses={
                "https://example.com/account?id=5": httpx.Response(200, html=self._record("Alice Anderson 5")),
                "https://example.com/account?id=6": httpx.Response(200, html=self._record("Robert Brown 6")),
            },
            anon_responses={
                "https://example.com/account?id=6": httpx.Response(403, html=self._LOGIN),
            },
            exploit=False,
        )
        self._crawl(eng, ["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        idor = [f for f in findings if "IDOR" in f.title]
        assert idor and idor[0].verified is False
        assert idor[0].title.startswith("Possible IDOR") and "loot" not in idor[0].raw
        eng.close()

    def test_active_confirmation_gate(self):
        import config
        from scanner.vulns import idor_detect

        eng = ScanEngine("https://example.com", rate_delay=0)
        eng.authenticated = True
        eng.exploit = True
        assert idor_detect.active_idor_confirmation_enabled(eng) is True
        eng.exploit = False
        assert idor_detect.active_idor_confirmation_enabled(eng) is False  # needs --exploit
        eng.exploit = True
        eng.authenticated = False
        assert idor_detect.active_idor_confirmation_enabled(eng) is False  # needs a session
        eng.close()
        safe = ScanEngine("https://example.com", rate_delay=config.SAFE_MODE_RATE_DELAY)
        safe.authenticated = True
        safe.exploit = True
        assert idor_detect.active_idor_confirmation_enabled(safe) is False  # safe mode closes it
        safe.close()

    def test_menu_option_11_maps_to_auth_idor(self):
        from unittest.mock import patch

        import main

        with patch("main.Prompt.ask", return_value="11"):
            assert main.prompt_scan_choice() == ("auth_idor", None)

    def test_extract_login_form_parses_real_form(self):
        from bs4 import BeautifulSoup

        import main

        html = (
            '<form action="/do_login" method="post">'
            '<input type="hidden" name="csrf" value="x">'
            '<input type="text" name="pseudo"><input type="password" name="mdp"></form>'
        )
        action, uf, pf = main._extract_login_form(BeautifulSoup(html, "html.parser"), "https://site.tld/login")
        assert action == "https://site.tld/do_login" and uf == "pseudo" and pf == "mdp"

    def test_discover_login_searches_root_not_deep_path(self):
        from unittest.mock import patch

        import main

        # Target is a deep /signup/ page, but discovery must search the site ROOT and follow the
        # homepage 'login' link — not read the signup form on the targeted page.
        home = '<html><a href="/connexion">Se connecter</a><a href="/about">About</a></html>'
        login = '<form action="/auth" method="post"><input name="pseudo"><input type="password" name="mdp"></form>'

        def fake_fetch(u):
            if u.endswith("/connexion"):
                return httpx.Response(200, html=login)
            if u == "https://t":
                return httpx.Response(200, html=home)
            return httpx.Response(404, text="")

        with patch("main._fetch", side_effect=fake_fetch):
            action, uf, pf = main._discover_login("https://t/signup/create")
        assert action == "https://t/auth" and uf == "pseudo" and pf == "mdp"

    def test_extract_login_form_skips_registration(self):
        from bs4 import BeautifulSoup

        import main

        # A registration form (two password inputs) then a real login form on the same page.
        html = (
            '<form action="/register"><input name="name">'
            '<input type="password" name="pw1"><input type="password" name="pw2"></form>'
            '<form action="/login"><input name="login">'
            '<input type="password" name="pass"></form>'
        )
        action, uf, pf = main._extract_login_form(BeautifulSoup(html, "html.parser"), "https://s.tld/x")
        assert action == "https://s.tld/login" and uf == "login" and pf == "pass"
        # A lone signup form (single password but a signup action) is not treated as login.
        signup = '<form action="/signup"><input name="u"><input type="password" name="p"></form>'
        assert main._extract_login_form(BeautifulSoup(signup, "html.parser"), "https://s.tld/x") is None

    def test_prompt_login_manual_when_form_not_detected(self):
        from unittest.mock import patch

        import main

        # Order: login_url, username field, username value, password field, password value, check.
        answers = ["https://t/login", "pseudo", "testhades", "password", "hades31", "Déconnexion"]
        with (
            patch("main._discover_login", return_value=None),
            patch("main._autodetect_login_form", return_value=None),
            patch("main.Prompt.ask", side_effect=answers),
        ):
            url, data, check = main.prompt_login("https://t")
        assert url == "https://t/login"
        assert data == "pseudo=testhades&password=hades31"  # field names typed manually
        assert check == "Déconnexion"

    def test_prompt_login_autodiscovers_login_page(self):
        from unittest.mock import patch

        import main

        # The login page + fields are found from just the site URL; the user accepts (Enter) and
        # only types the values.
        answers = ["https://t/do_login", "", "testhades", "", "hades31", "Logout"]
        with (
            patch("main._discover_login", return_value=("https://t/do_login", "pseudo", "pwd")),
            patch("main.Prompt.ask", side_effect=answers),
        ):
            url, data, check = main.prompt_login("https://t")
        assert url == "https://t/do_login"  # discovered submit action is used
        assert data == "pseudo=testhades&pwd=hades31"  # discovered field names applied

    def test_prompt_login_blank_url_cancels(self):
        from unittest.mock import patch

        import main

        with patch("main._discover_login", return_value=None), patch("main.Prompt.ask", side_effect=[""]):
            assert main.prompt_login("https://t") == (None, None, None)

    def test_idor_wired(self):
        import config
        from scanner.output.console import _VERIFIABLE_MODULES

        assert "scanner.vulns.idor_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["idor_detect"]["cwe"] == "CWE-639"
        assert "idor_detect" in _VERIFIABLE_MODULES
        assert main_login_flags_registered()


class TestDeserDetect:
    def _eng(self, base_url, parametrised=None, forms=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(parametrised_urls=list(parametrised or []), forms=list(forms or []))
        )

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="ok")

        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        return eng

    def test_php_serialized_param_high(self, base_url):
        from scanner.vulns.deser_detect import run

        eng = self._eng(base_url, parametrised=[f'{base_url}/p?data=O:8:"stdClass":0:{{}}'])
        findings = run(eng)
        hit = [f for f in findings if f.raw.get("format", "").startswith("PHP serialized")]
        assert hit and hit[0].severity == Severity.HIGH and hit[0].raw["verified"] is False

    def test_java_base64_cookie_high(self, base_url):
        import base64

        from scanner.vulns.deser_detect import run

        eng = self._eng(base_url)
        eng._client.cookies.set("session", base64.b64encode(b"\xac\xed\x00\x05sr\x00").decode())
        findings = run(eng)
        hit = [f for f in findings if "Java serialized" in f.raw.get("format", "")]
        assert hit and hit[0].severity == Severity.HIGH and hit[0].raw["location"] == "cookie"
        # Evidence must not leak the full value.
        assert all("full value not stored" in line for line in hit[0].raw["evidence"])

    def test_python_pickle_param_high(self, base_url):
        import base64
        import pickle

        from scanner.vulns.deser_detect import run

        val = base64.b64encode(pickle.dumps({"user": "admin", "roles": [1, 2, 3]})).decode()
        eng = self._eng(base_url, parametrised=[f"{base_url}/q?state={val}"])
        findings = run(eng)
        assert any("Python pickle" in f.raw.get("format", "") for f in findings)

    def test_random_token_not_mistaken_for_pickle(self, base_url):
        """A random base64 token that happens to start with 0x80 but has no pickle STOP opcode must
        not be flagged as pickle."""
        import base64

        from scanner.vulns.deser_detect import run

        # Starts with \x80\x04 (pickle-ish header) but does NOT end with the STOP opcode '.'.
        val = base64.b64encode(b"\x80\x04" + b"\x11" * 30).decode()
        eng = self._eng(base_url, parametrised=[f"{base_url}/q?state={val}"])
        findings = run(eng)
        assert not any("pickle" in f.raw.get("format", "").lower() for f in findings)

    def test_viewstate_name_medium(self, base_url):
        from scanner.vulns.deser_detect import run

        eng = self._eng(base_url, parametrised=[f"{base_url}/a?__VIEWSTATE=/wEPDwUKLTywfakeViewStateQ=="])
        findings = run(eng)
        hit = [f for f in findings if "ViewState" in f.raw.get("format", "")]
        assert hit and hit[0].severity == Severity.MEDIUM

    def test_nodejs_node_serialize_marker_high(self, base_url):
        from urllib.parse import quote

        from scanner.vulns.deser_detect import run

        # The node-serialize RCE shape: a value carrying the distinctive function marker.
        payload = '{"rce":"_$$ND_FUNC$$_function(){require(\'child_process\').exec(\'id\')}()"}'
        eng = self._eng(base_url, parametrised=[f"{base_url}/p?data={quote(payload)}"])
        findings = run(eng)
        hit = [f for f in findings if "node-serialize" in f.raw.get("format", "")]
        assert hit and hit[0].severity == Severity.HIGH and hit[0].raw["verified"] is False

    def test_nodejs_node_serialize_base64_high(self, base_url):
        import base64

        from scanner.vulns.deser_detect import run

        blob = base64.b64encode(
            b'{"rce":"_$$ND_FUNC$$_function(){}()"}').decode()
        eng = self._eng(base_url)
        eng._client.cookies.set("state", blob)
        findings = run(eng)
        assert any("node-serialize" in f.raw.get("format", "") for f in findings)

    def test_dotnet_binaryformatter_base64_high(self, base_url):
        import base64

        from scanner.vulns.deser_detect import run

        # .NET BinaryFormatter SerializationHeaderRecord: 00 01 00 00 00 FF FF FF FF 01 00 00 00 …
        raw = b"\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00\x00\x00\x00\x00"
        eng = self._eng(base_url, parametrised=[f"{base_url}/a?vs={base64.b64encode(raw).decode()}"])
        findings = run(eng)
        hit = [f for f in findings if "BinaryFormatter" in f.raw.get("format", "")]
        assert hit and hit[0].severity == Severity.HIGH

    def test_benign_inputs_no_indicator(self, base_url):
        from scanner.vulns.deser_detect import run

        eng = self._eng(base_url, parametrised=[f"{base_url}/s?q=hello&page=2"])
        eng._client.cookies.set("theme", "darkmode")
        findings = run(eng)
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No Indicators" in findings[0].title

    def test_no_inputs_returns_info(self, base_url):
        from scanner.vulns.deser_detect import run

        findings = run(self._eng(base_url))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No Inspectable Inputs" in findings[0].title


class TestCveMappingBehaviour:
    def test_no_versioned_tech_is_info(self, base_url, monkeypatch):
        from scanner.vulns import cve_mapping

        monkeypatch.setattr("scanner.recon.tech_stack.run", lambda e: [])
        findings = cve_mapping.run(ScanEngine(base_url, rate_delay=0))
        assert findings and findings[0].severity == Severity.INFO
        assert "No Versioned" in findings[0].title

    def test_tech_stack_failure_is_skipped_info(self, base_url, monkeypatch):
        from scanner.vulns import cve_mapping

        def boom(_e):
            raise RuntimeError("tech detection exploded")

        monkeypatch.setattr("scanner.recon.tech_stack.run", boom)
        findings = cve_mapping.run(ScanEngine(base_url, rate_delay=0))
        assert findings and "Skipped" in findings[0].title

    def test_summary_counts_kev(self, base_url, monkeypatch):
        from scanner.vulns import cve_mapping

        tech = Finding("tech_stack", "nginx", "", Severity.INFO, raw={"technology": "nginx", "version": "1.18.0"})
        monkeypatch.setattr("scanner.recon.tech_stack.run", lambda e: [tech])
        cve = Finding("cve_mapping", "CVE-2021-23017", "", Severity.HIGH, raw={"kev": True})
        monkeypatch.setattr(cve_mapping, "lookup", lambda t, v, e: [cve])
        findings = cve_mapping.run(ScanEngine(base_url, rate_delay=0))
        summary = [f for f in findings if "CVE Mapping Summary" in f.title]
        assert summary and "1 in CISA KEV" in summary[0].description

    def test_lookup_unknown_product_returns_nothing(self, base_url):
        from scanner.vulns import cve_mapping

        # A product with no CPE alias must map to nothing (no guessing → no false CVEs).
        assert cve_mapping.lookup("totally-made-up-product-xyz", "1.0.0", ScanEngine(base_url, rate_delay=0)) == []


class TestJwtClaimsPosture:
    def test_claims_exposed_low_when_no_exp(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        strong = "b7f3c1a9e6d4f8821094aa55cc77ee33longrandomsecretvalue"
        tok = _make_jwt({"role": "admin", "user": "bob"}, secret=strong)  # has role, no exp
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        low = [f for f in jwt_attacks.run(eng) if f.severity == Severity.LOW]
        assert low and "Claims Exposed" in low[0].title
        assert "no expiry" in low[0].description

    def test_weak_secret_supersedes_low_notes(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"role": "admin"}, secret="secret")  # crackable → CRITICAL, not the LOW note
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        findings = jwt_attacks.run(eng)
        assert any(f.severity == Severity.CRITICAL for f in findings)
        assert not any("Claims Exposed" in f.title for f in findings)


class TestOpenRedirectMechanisms:
    def test_meta_refresh_redirect_detected(self, base_url):
        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("u", [""])[0]
                from urllib.parse import unquote

                val = unquote(val)
                if "hades-" in val:
                    return httpx.Response(
                        200, text=f'<html><head><meta http-equiv="refresh" content="0;url={val}"></head></html>'
                    )
                return httpx.Response(200, text="ok")

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?u=1")
        hits = [f for f in run(eng) if f.raw.get("mechanism") == "meta refresh"]
        assert hits

    def test_js_location_redirect_detected(self, base_url):
        from urllib.parse import unquote

        from scanner.vulns.open_redirect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = unquote(parse_qs(urlparse(str(req.url)).query).get("u", [""])[0])
                if "hades-" in val:
                    return httpx.Response(200, text=f'<script>location.href="{val}"</script>')
                return httpx.Response(200, text="ok")

        eng = _inj_engine(base_url, _T(), f"{base_url}/r?u=1")
        hits = [f for f in run(eng) if f.raw.get("mechanism") == "JavaScript location"]
        assert hits


class TestJwtAndInjectorCoverage:
    def test_alg_confusion_noop_without_key(self):
        from scanner.vulns import jwt_attacks

        header = {"alg": "RS256"}
        # No retrievable public key → the confusion check must return nothing (not a crash/FP).
        assert jwt_attacks._alg_confusion("a.b.c", header, {"role": "admin"}, None, None) == []

    def test_alg_confusion_noop_for_symmetric_alg(self):
        from scanner.vulns import jwt_attacks

        # Even with a key present, an HS256 token is not an algorithm-confusion candidate.
        assert (
            jwt_attacks._alg_confusion(
                "a.b.c", {"alg": "HS256"}, {}, None, ("/jwks.json", {"kty": "RSA", "n": "x", "e": "AQAB"})
            )
            == []
        )

    def test_alg_confusion_via_openid_discovery_jwks_uri(self):
        """The RS256→HS256 risk is found when the key is published via an OpenID discovery jwks_uri."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        jwks, token = _rsa_jwks_and_token()
        oidc = '{"issuer":"http://jwt.test","jwks_uri":"http://jwt.test/oauth/keys"}'
        responses = {
            "http://jwt.test/.well-known/openid-configuration": httpx.Response(
                200, text=oidc, headers={"content-type": "application/json"}
            ),
            "http://jwt.test/oauth/keys": httpx.Response(200, text=jwks, headers={"content-type": "application/json"}),
        }
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{token}"'}))
        eng._client = httpx.Client(
            transport=MockTransport(responses, default_status=404), follow_redirects=True, verify=False
        )
        ac = [f for f in jwt_attacks.run(eng) if "Algorithm-Confusion" in f.title]
        assert ac and ac[0].raw.get("jwks_source") == "/oauth/keys"

    def test_token_from_request_cookie_is_labelled(self):
        """A JWT supplied via --cookies is labelled as a live request cookie, not page source."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks

        tok = _make_jwt({"role": "admin"}, secret="secret")
        eng = ScanEngine("http://jwt.test", rate_delay=0, cookies=f"session={tok}")
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        crit = [f for f in jwt_attacks.run(eng) if f.severity == Severity.CRITICAL]
        assert crit and crit[0].raw.get("token_source") == "request cookie"
        # a live cookie token must NOT carry the "documentation/example" caveat
        assert "documentation/example" not in crit[0].description

    def test_iter_injectors_includes_form_fields(self, base_url):
        """iter_injectors surfaces POST form fields (a POST injector has no proof URL)."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns._common import iter_injectors

        form = Form(
            action=f"{base_url}/submit",
            method="post",
            fields={"comment": "x", "name": "y"},
            source_url=f"{base_url}/page",
        )
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        names = {i.param for i in iter_injectors(eng)}
        assert {"comment", "name"} <= names
        form_inj = [i for i in iter_injectors(eng) if i.param == "comment"][0]
        assert form_inj.proof is None

    def test_injector_orig_carries_baseline_value(self, base_url):
        """An injector exposes the point's benign/baseline value: a URL param's current query value
        and a form field's crawl-time default, falling back to '1' when empty."""
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns._common import iter_injectors

        form = Form(
            action=f"{base_url}/login",
            method="post",
            fields={"user": "alice", "blank": ""},
            source_url=f"{base_url}/login",
        )
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(parametrised_urls=[f"{base_url}/s?name=bob"], forms=[form])
        )
        by_name = {i.param: i for i in iter_injectors(eng)}
        assert by_name["name"].orig == "bob"      # URL param current value
        assert by_name["user"].orig == "alice"    # form field crawl-time default
        assert by_name["blank"].orig == "1"       # empty field falls back to '1'


class TestDomXssPureHelpers:
    """dom_xss's browser-independent logic (payload builders, candidate selection, finding mapping)."""

    def test_detection_and_poc_payloads_wire_the_hook(self):
        from scanner.vulns import dom_xss

        det = dom_xss._det_payload("<img src=x onerror={cb}>", "'", "TKN123")
        assert "window.__hadesxss" in det and "TKN123" in det
        poc = dom_xss._poc_payload("<img src=x onerror={cb}>")
        assert "{cb}" not in poc  # the template was filled

    def test_set_param_replaces_value(self):
        from scanner.vulns import dom_xss

        out = dom_xss._set_param("https://t/p?id=1&x=2", "id", "PAYLOAD")
        assert "id=PAYLOAD" in out and "x=2" in out

    def test_fired_token_reads_hit_log(self):
        from scanner.vulns import dom_xss

        class _P:
            def __init__(self, hits):
                self._h = hits

            def evaluate(self, _expr):
                return self._h

        assert dom_xss._fired_token(_P(["ALERT:TKN"]), "TKN") == "alert"
        assert dom_xss._fired_token(_P(["dom:TKN"]), "TKN") == "dom-hook"
        assert dom_xss._fired_token(_P([]), "TKN") == ""

    def test_to_finding_param_vector(self):
        from scanner.vulns.dom_xss import DomXssHit, to_finding

        f = to_finding(
            DomXssHit(
                url="https://t/s?q=1",
                field="URL parameter 'q'",
                payload="<img src=x onerror=...>",
                trigger="dom-hook",
                token="abc",
                vector="param",
                poc="https://t/s?q=PWN",
            )
        )
        assert f.module == "xss_detect" or f.module == "dom_xss" or f.module  # module is set
        assert "Reflected XSS" in f.title
        assert f.raw["vector"] == "param" and f.verified is True  # normalised to a bool by Finding
        assert f.severity == Severity.HIGH

    def test_to_finding_fragment_and_form_vectors(self):
        from scanner.vulns.dom_xss import DomXssHit, to_finding

        frag = to_finding(
            DomXssHit(
                url="https://t/p",
                field="URL fragment (#)",
                payload="x",
                trigger="alert",
                token="t1",
                vector="fragment",
                poc="https://t/p#x",
            )
        )
        assert "DOM-based XSS" in frag.title
        form = to_finding(
            DomXssHit(url="https://t/c", field="comment", payload="x", trigger="dom-hook", token="t2", vector="form")
        )
        assert "form field 'comment'" in form.title
        assert form.raw["exploitation"]


class TestJava4Shell:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def _home(self, base_url, *, headers=None, body="<html>ok</html>"):
        """Engine whose homepage carries *headers*/*body* and 404s elsewhere."""
        h, b = headers or {}, body

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/":
                    return httpx.Response(200, text=b, headers=h)
                return httpx.Response(404, text="not found")

        return self._eng(base_url, _T())

    # ── version parsing / assessment (pure logic) ──
    @pytest.mark.parametrize(
        "version,verdict",
        [
            ("17.0.6", "vulnerable"),
            ("17.0.10", "vulnerable"),
            ("17.0.21", "vulnerable"),
            ("17.0.21.1", "patched"),
            ("17.0.22", "patched"),
            ("17.0.5", "patched"),
            ("21.0.13", "vulnerable"),
            ("21.0.0", "vulnerable"),
            ("21.0.13.1", "patched"),
            ("25.0.5", "vulnerable"),
            ("25.0.6", "patched"),
            ("27.0.1", "vulnerable"),
            ("27.0.1.1", "patched"),
            ("27.0.2", "patched"),
            ("1.8.0_131", "not_affected"),
            ("11.0.20", "not_affected"),
            ("20.0.1", "unlisted"),
            ("19.0.2", "unlisted"),
        ],
    )
    def test_version_assessment(self, version, verdict):
        from scanner.vulns.java4shell_detect import _assess, _parse_java_version

        ver = _parse_java_version(version)
        assert ver is not None
        assert _assess(ver)[0] == verdict

    def test_unparseable_version_returns_none(self):
        from scanner.vulns.java4shell_detect import _parse_java_version

        assert _parse_java_version("not-a-version") is None
        assert _parse_java_version("") is None

    # ── HTTP detection ──
    def test_tomcat_xpoweredby_vulnerable_is_high(self, base_url):
        from scanner.vulns.java4shell_detect import run

        eng = self._home(base_url, headers={"x-powered-by": "Servlet/4.0 JSP/2.3 (Apache Tomcat/9.0.50 Java/17.0.10)"})
        hi = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["java_version"] == "17.0.10"
        assert hi[0].raw["cve"] == "CVE-2026-114938"
        assert hi[0].raw["fixed_version"] == "17.0.21.1"
        assert hi[0].cwe == "CWE-787"
        assert hi[0].verified is False  # version-based inference, not active proof

    def test_server_header_patched_version_is_info(self, base_url):
        from scanner.vulns.java4shell_detect import run

        eng = self._home(base_url, headers={"server": "nginx Java/21.0.13.1"})
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]
        info = [f for f in run(eng) if f.severity == Severity.INFO]
        assert info and "Not in Affected Range" in info[0].title

    def test_build_string_in_error_page_is_detected(self, base_url):
        from scanner.vulns.java4shell_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>ok</html>")
                # a non-existent path yields a stack-trace error page naming the JDK build
                return httpx.Response(
                    500,
                    text=(
                        "<pre>java.lang.NullPointerException\n\tat app.Main(Main.java:10)\n"
                        "OpenJDK Runtime Environment (build 25.0.5+9)</pre>"
                    ),
                )

        hi = [f for f in run(self._eng(base_url, _T())) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["java_version"] == "25.0.5"
        assert hi[0].raw["affected_line"] == 25

    def test_legacy_java8_not_affected_is_info(self, base_url):
        from scanner.vulns.java4shell_detect import run

        eng = self._home(base_url, headers={"x-powered-by": "Servlet/3.1 (Apache Tomcat/8.5.70 Java/1.8.0_131)"})
        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.HIGH]
        assert any(f.severity == Severity.INFO for f in findings)

    def test_no_java_version_exposed_is_info(self, base_url):
        from scanner.vulns.java4shell_detect import run

        eng = self._home(base_url, headers={"server": "nginx/1.25.0"})
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "No JVM Version Exposed" in findings[0].title

    def test_unlisted_major_line_is_info_not_high(self, base_url):
        from scanner.vulns.java4shell_detect import run

        eng = self._home(base_url, headers={"server": "Java/20.0.1"})
        findings = run(eng)
        assert not [f for f in findings if f.severity == Severity.HIGH]
        assert any("20.0.1" in str(f.raw.get("assessed")) for f in findings)

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.vulns.java4shell_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["java4shell_detect"]["cwe"] == "CWE-787"


class TestPhp2Shell:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    def _home(self, base_url, *, headers=None, body="<html>ok</html>"):
        h, b = headers or {}, body

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/":
                    return httpx.Response(200, text=b, headers=h)
                return httpx.Response(404, text="not found")

        return self._eng(base_url, _T())

    @pytest.mark.parametrize(
        "version,verdict",
        [
            ("8.2.34", "vulnerable"),
            ("8.2.35", "patched"),
            ("8.2.40", "patched"),
            ("8.3.2", "vulnerable"),
            ("8.3.35", "vulnerable"),
            ("8.3.36", "patched"),
            ("8.4.26", "vulnerable"),
            ("8.4.27", "patched"),
            ("8.5.11", "vulnerable"),
            ("8.5.12", "patched"),
            ("8.1.30", "affected_backport"),
            ("8.0.30", "affected_backport"),
            ("7.4.33", "affected_backport"),
            ("5.6.40", "eol"),
            ("8.6.0", "unlisted"),
            ("9.0.0", "unlisted"),
        ],
    )
    def test_version_assessment(self, version, verdict):
        from scanner.vulns.php2shell_detect import _assess, _parse_php_version

        ver = _parse_php_version(version)
        assert ver is not None and _assess(ver)[0] == verdict

    def test_xpoweredby_vulnerable_is_high(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"x-powered-by": "PHP/8.3.2"})
        hi = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["php_version"] == "8.3.2"
        assert hi[0].raw["cve"] == "CVE-2026-109618"
        assert hi[0].raw["sibling_cve"] == "CVE-2026-109619"
        assert hi[0].raw["fixed_version"] == "8.3.36"
        assert hi[0].cwe == "CWE-416"
        assert hi[0].verified is False

    def test_server_header_patched_is_info(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"server": "Apache/2.4.57 (Debian) PHP/8.3.36"})
        assert not [f for f in run(eng) if f.severity == Severity.HIGH]
        assert any(f.severity == Severity.INFO and "Not in Affected Range" in f.title for f in run(eng))

    def test_phpinfo_body_version_vulnerable(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, body="<html><title>phpinfo()</title>PHP Version 8.4.26</html>")
        hi = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["php_version"] == "8.4.26" and hi[0].raw["fixed_version"] == "8.4.27"

    def test_older_branch_is_affected_backport_high(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"x-powered-by": "PHP/8.1.30"})
        hi = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["verdict"] == "affected_backport"
        assert hi[0].raw["fixed_version"] is None  # no upstream fixed version for this branch

    def test_eol_php_is_low(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"x-powered-by": "PHP/5.6.40"})
        f = [x for x in run(eng) if x.raw.get("verdict") == "eol"]
        assert f and f[0].severity == Severity.LOW

    def test_phpsessid_without_version_is_info(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"set-cookie": "PHPSESSID=abc123; path=/"})
        findings = run(eng)
        assert findings and findings[0].severity == Severity.INFO
        assert "Present but Version Not Exposed" in findings[0].title
        assert findings[0].raw.get("php_detected") is True

    def test_no_php_at_all_is_info(self, base_url):
        from scanner.vulns.php2shell_detect import run

        eng = self._home(base_url, headers={"server": "nginx/1.25.0"})
        findings = run(eng)
        assert len(findings) == 1 and findings[0].severity == Severity.INFO
        assert "No PHP Version Exposed" in findings[0].title

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.vulns.php2shell_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["php2shell_detect"]["cwe"] == "CWE-416"


class TestProtoPollution:
    def _engine(self, transport, url="http://t.test/api?q=1"):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[url], forms=[]))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_registered_in_profile_and_taxonomy(self):
        import config

        assert "scanner.web.proto_pollution" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["proto_pollution"]["cwe"] == "CWE-1321"

    def test_detects_merged_prototype_key(self):
        """A back-end that parses __proto__[k]=v into a real object field is flagged (MEDIUM, verified)."""
        import re as _re

        from scanner.web.proto_pollution import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                q = parse_qs(urlparse(str(req.url)).query)
                for key, vals in q.items():
                    m = _re.match(r"(?:__proto__|constructor\[prototype\])\[([^\]]+)\]$", key)
                    if m:  # simulate the deep-merge reflecting the nested key as a bare field
                        return httpx.Response(200, text='{"ok":true,"%s":"%s"}' % (m.group(1), vals[0]))
                return httpx.Response(200, json={"ok": True})

        findings = run(self._engine(_T()))
        hits = [f for f in findings if f.severity is Severity.MEDIUM]
        assert hits, "a merged prototype key should be flagged"
        assert hits[0].raw["verified"] is True
        assert hits[0].cwe == "CWE-1321"

    def test_no_false_positive_on_raw_query_echo(self):
        """A server that echoes the raw query verbatim (mere reflection) must NOT be flagged."""
        from scanner.web.proto_pollution import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="you requested: " + str(req.url))

        findings = run(self._engine(_T()))
        assert all(f.severity is Severity.INFO for f in findings)

    def test_skipped_in_safe_mode(self):
        from scanner.web.proto_pollution import run

        eng = self._engine(httpx.MockTransport(lambda r: httpx.Response(200)))
        eng.is_safe_mode = lambda: True
        findings = run(eng)
        assert findings and "Safe Mode" in findings[0].title


class TestDomXss:
    def test_is_textish(self):
        from scanner.vulns import dom_xss

        assert dom_xss._is_textish("comment") and dom_xss._is_textish("userMessage")
        assert not dom_xss._is_textish("csrf_token")

    def test_set_param_sets_and_replaces(self):
        from scanner.vulns.dom_xss import _set_param

        assert "q=payload" in _set_param("http://x/s?q=old&p=1", "q", "payload")
        assert "p=1" in _set_param("http://x/s?q=old&p=1", "q", "payload")  # other params kept
        assert "id=9" in _set_param("http://x/s", "id", "9")  # added when absent

    def test_det_and_poc_payload(self):
        from scanner.vulns import dom_xss

        det = dom_xss._det_payload('"><img src=x onerror="{cb}">', "'", "abc123def456")
        assert "window.__hadesxss('abc123def456')" in det
        assert dom_xss._POC in dom_xss._poc_payload('<img src=x onerror="{cb}">')

    def test_fired_token_distinguishes_hook_and_alert(self):
        from scanner.vulns.dom_xss import _fired_token

        hook = _FakePage()
        hook._hits = ["deadbeef0001"]
        alert = _FakePage()
        alert._hits = ["ALERT:deadbeef0002"]
        assert _fired_token(hook, "deadbeef0001") == "dom-hook"
        assert _fired_token(alert, "deadbeef0002") == "alert"
        assert _fired_token(hook, "notpresent01") == ""

    def test_candidates_prioritises_textish_forms(self, engine_factory, base_url, monkeypatch):
        monkeypatch.undo()  # restore the real candidates() (autouse stub)
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns.dom_xss import candidates

        eng = engine_factory({base_url: httpx.Response(200)})
        eng.get_crawl = MagicMock(
            return_value=CrawlResult(
                forms=[
                    Form(
                        action="/login",
                        method="post",
                        fields={"pin": "1", "code": "x"},
                        source_url="http://testserver/login",
                    ),
                    Form(action="/post", method="post", fields={"comment": "hi"}, source_url="http://testserver/post"),
                ]
            )
        )
        got = candidates(eng)
        # The textish (comment) form page ranks ahead of the login form page.
        assert got[0] == "http://testserver/post"
        assert eng.url in got  # target always included

    def test_verify_fragment_detects_execution(self):
        from scanner.vulns.dom_xss import _verify_fragment

        ctx = _FakeContext(lambda: _FakePage(vulnerable=True))
        hit = _verify_fragment(ctx, "http://x/page")
        assert hit and hit.vector == "fragment" and hit.trigger == "dom-hook"
        assert hit.token in hit.payload and hit.poc.startswith("http://x/page#")

    def test_verify_fragment_safe_returns_none(self):
        from scanner.vulns.dom_xss import _verify_fragment

        ctx = _FakeContext(lambda: _FakePage(vulnerable=False))
        assert _verify_fragment(ctx, "http://x/page") is None

    def test_verify_param_detects_execution(self):
        from scanner.vulns.dom_xss import _verify_param

        ctx = _FakeContext(lambda: _FakePage(vulnerable=True))
        hit = _verify_param(ctx, "http://x/s?id=1", "id")
        assert hit and hit.vector == "param" and "id" in hit.field
        assert "id=" in hit.poc

    def test_verify_field_detects_stored(self):
        from scanner.vulns.dom_xss import _verify_field

        ctx = _FakeContext(lambda: _FakePage(vulnerable=True, num_fields=2))
        hit = _verify_field(ctx, "http://x/post", 0)
        assert hit and hit.vector == "form" and hit.field == "comment"

    def test_verify_field_index_out_of_range(self):
        from scanner.vulns.dom_xss import _verify_field

        ctx = _FakeContext(lambda: _FakePage(vulnerable=True, num_fields=1))
        assert _verify_field(ctx, "http://x/post", 5) is None

    def test_field_count(self):
        from scanner.vulns.dom_xss import _field_count

        ctx = _FakeContext(lambda: _FakePage(num_fields=3))
        assert _field_count(ctx, "http://x/post") == 3

    def test_verify_end_to_end_with_fake_playwright(self, engine_factory, base_url, monkeypatch):
        """verify() wires the fragment/param/field vectors together over a fake browser."""
        monkeypatch.undo()  # restore the real verify() (autouse stub)
        psa = pytest.importorskip("playwright.sync_api")  # optional extra; skip when absent
        from scanner.vulns import dom_xss

        class _FakeSP:
            def __enter__(self):
                return object()

            def __exit__(self, *a):
                return False

        class _FakeBrowser:
            def close(self):
                pass

        monkeypatch.setattr(psa, "sync_playwright", lambda: _FakeSP())
        monkeypatch.setattr(
            dom_xss.br,
            "launch_context",
            lambda p, engine: (_FakeBrowser(), _FakeContext(lambda: _FakePage(vulnerable=True))),
        )
        eng = engine_factory({base_url: httpx.Response(200)})
        hits = dom_xss.verify(eng, pages=["http://x/page"], params=[("http://x/s?id=1", "id")])
        assert hits  # at least the param + fragment vectors fire
        assert any(h.vector == "param" for h in hits)
        assert any(h.vector == "fragment" for h in hits)

    def _fake_browser_verify(self, monkeypatch, context, pages, params=None):
        """Run the real dom_xss.verify() over a fake browser *context* (no real Chromium)."""
        monkeypatch.undo()  # restore the real verify() (autouse stub)
        psa = pytest.importorskip("playwright.sync_api")
        from scanner.vulns import dom_xss

        class _FakeSP:
            def __enter__(self):
                return object()

            def __exit__(self, *a):
                return False

        class _FakeBrowser:
            def close(self):
                pass

        monkeypatch.setattr(psa, "sync_playwright", lambda: _FakeSP())
        monkeypatch.setattr(dom_xss.br, "launch_context", lambda p, engine: (_FakeBrowser(), context))
        return dom_xss.verify(object(), pages, params)

    def test_verify_form_field_vector_and_dedup(self, monkeypatch):
        """When the fragment vector is silent, verify() falls through to the form-field vector and
        dedupes fields that share a name."""

        class _FieldOnlyPage(_FakePage):
            # URL navigations are not a sink here (fragment/param stay silent); only field.fill() fires.
            def goto(self, url, timeout=None, wait_until=None):
                self.last_url = url

        ctx = _FakeContext(lambda: _FieldOnlyPage(vulnerable=True, num_fields=2))
        hits = self._fake_browser_verify(monkeypatch, ctx, pages=["http://x/post"])
        form_hits = [h for h in hits if h.vector == "form"]
        assert form_hits and len(form_hits) == 1  # two "comment" fields collapse to one

    def test_verify_field_stored_reload(self):
        """_verify_field finds a *stored* XSS: nothing fires on submit, but a reload re-renders the
        saved payload and then the token executes."""
        import re as _re

        from scanner.vulns.dom_xss import _verify_field

        class _StoredField:
            def __init__(self, page):
                self._page = page

            def get_attribute(self, attr):
                return "comment" if attr in ("name", "id") else None

            def fill(self, value):
                self._page._store.extend(_re.findall(r"[0-9a-f]{12}", value or ""))

            def evaluate(self, _s):
                return True

            def press(self, _k):
                pass

        class _StoredPage:
            def __init__(self, store):
                self._store = store
                self._hits: list[str] = []
                self.last_url = ""

            def goto(self, url, timeout=None, wait_until=None):
                self.last_url = url
                self._hits = list(self._store)  # reload surfaces previously-stored content

            def wait_for_timeout(self, _ms):
                pass

            def evaluate(self, expr):
                return list(self._hits) if "__hadesxss_hits" in expr else None

            def query_selector_all(self, _sel):
                return [_StoredField(self)]

            def close(self):
                pass

        class _StoredContext:
            def __init__(self):
                self._store: list[str] = []

            def new_page(self):
                return _StoredPage(self._store)

            def add_init_script(self, _s):
                pass

        hit = _verify_field(_StoredContext(), "http://x/post", 0)
        assert hit and hit.vector == "form" and hit.field == "comment"

    def test_verify_param_dedup_and_vector_errors(self, monkeypatch):
        """verify() skips a duplicate param and swallows an exception from any single vector helper."""
        monkeypatch.undo()  # restore the real verify(); do this BEFORE our own monkeypatches
        psa = pytest.importorskip("playwright.sync_api")
        from scanner.vulns import dom_xss

        class _FakeSP:
            def __enter__(self):
                return object()

            def __exit__(self, *a):
                return False

        class _FakeBrowser:
            def close(self):
                pass

        def _raise(*a, **k):
            raise RuntimeError("vector boom")

        monkeypatch.setattr(psa, "sync_playwright", lambda: _FakeSP())
        monkeypatch.setattr(dom_xss.br, "launch_context",
                            lambda p, engine: (_FakeBrowser(), _FakeContext(lambda: _FakePage(num_fields=1))))
        monkeypatch.setattr(dom_xss, "_verify_param", _raise)
        monkeypatch.setattr(dom_xss, "_verify_fragment", _raise)
        monkeypatch.setattr(dom_xss, "_verify_field", _raise)
        hits = dom_xss.verify(
            object(), pages=["http://x/p"],
            params=[("http://x/s?id=1", "id"), ("http://x/s2?id=2", "id")])
        assert hits == []  # dup param skipped; every raising vector was caught, nothing crashed

    def test_verify_field_stored_reload_error_is_swallowed(self):
        """If the stored-case reload itself fails, _verify_field swallows it and returns None."""
        from scanner.vulns.dom_xss import _verify_field

        class _Field:
            def __init__(self, page):
                self._page = page

            def get_attribute(self, attr):
                return "comment" if attr in ("name", "id") else None

            def fill(self, _value):
                pass  # no immediate trigger → forces the stored-reload branch

            def evaluate(self, _s):
                return True

            def press(self, _k):
                pass

        class _Page:
            def __init__(self):
                self._n = 0

            def goto(self, url, timeout=None, wait_until=None):
                self._n += 1
                if self._n > 1:
                    raise RuntimeError("reload crashed")  # the stored re-render fails

            def wait_for_timeout(self, _ms):
                pass

            def evaluate(self, _expr):
                return []  # nothing fired

            def query_selector_all(self, _sel):
                return [_Field(self)]

            def close(self):
                pass

        class _Ctx:
            def new_page(self):
                return _Page()

            def add_init_script(self, _s):
                pass

        assert _verify_field(_Ctx(), "http://x/post", 0) is None

    def test_verify_outer_browser_failure_is_swallowed(self, monkeypatch):
        """A failure launching the browser context must leave verify() returning [] — never raising."""
        monkeypatch.undo()
        psa = pytest.importorskip("playwright.sync_api")
        from scanner.vulns import dom_xss

        class _FakeSP:
            def __enter__(self):
                return object()

            def __exit__(self, *a):
                return False

        monkeypatch.setattr(psa, "sync_playwright", lambda: _FakeSP())

        def _boom(p, engine):
            raise RuntimeError("launch failed")

        monkeypatch.setattr(dom_xss.br, "launch_context", _boom)
        assert dom_xss.verify(object(), pages=["http://x/p"]) == []

    def test_candidates_get_crawl_failure_falls_back_to_target(self, monkeypatch):
        """When the crawl can't be read, candidates() still returns the target URL."""
        monkeypatch.undo()  # restore the real candidates() (autouse stub returns [])
        from scanner.vulns.dom_xss import candidates

        class _Eng:
            url = "http://x/"

            def get_crawl(self):
                raise RuntimeError("no crawl available")

        assert candidates(_Eng()) == ["http://x/"]

    def test_candidates_skips_empty_and_duplicate_form_pages(self, monkeypatch):
        """candidates() skips a form with no page and a duplicate page (the 148 continue)."""
        monkeypatch.undo()
        from types import SimpleNamespace

        from scanner.vulns.dom_xss import candidates

        crawl = SimpleNamespace(forms=[
            SimpleNamespace(source_url="http://x/a", action="", fields=["comment"]),
            SimpleNamespace(source_url="http://x/a", action="", fields=["comment"]),  # dup → skipped
            SimpleNamespace(source_url="", action="", fields=["q"]),                   # no page → skipped
        ])

        class _Eng:
            url = "http://x/"

            def get_crawl(self):
                return crawl

        got = candidates(_Eng())
        assert got.count("http://x/a") == 1 and "http://x/" in got

    def test_browser_helpers_swallow_every_page_error(self):
        """A browser hiccup on any step must leave the helpers returning None, never raising."""
        from scanner.vulns import dom_xss

        class _Boom:
            """A page whose every driver call raises — the worst a flaky browser can do."""
            last_url = ""

            def goto(self, *a, **k):
                raise RuntimeError("navigation crashed")

            def query_selector_all(self, _sel):
                raise RuntimeError("selector crashed")

            def evaluate(self, _expr):
                raise RuntimeError("evaluate crashed")

            def wait_for_timeout(self, _ms):
                pass

            def close(self):
                raise RuntimeError("close crashed")       # even teardown may fail

        ctx = _FakeContext(_Boom)
        assert dom_xss._fired_token(_Boom(), "tok") == ""   # evaluate() raising → no trigger
        assert dom_xss._verify_fragment(ctx, "http://x/p") is None
        assert dom_xss._verify_param(ctx, "http://x/s?id=1", "id") is None
        assert dom_xss._verify_field(ctx, "http://x/p", 0) is None
        assert dom_xss._field_count(ctx, "http://x/p") == 0

    def test_fired_token_flags_alert_prefix(self):
        from scanner.vulns import dom_xss

        class _P:
            def evaluate(self, _expr):
                return ["ALERT:abcdef012345"]

        assert dom_xss._fired_token(_P(), "abcdef012345") == "alert"

    def test_submit_falls_back_to_enter_when_no_form(self):
        """_submit presses Enter when the field has no submittable form (evaluate returns falsy)."""
        from scanner.vulns import dom_xss

        pressed: list[str] = []

        class _Field:
            def evaluate(self, _script):
                return False                               # no form / no submit button found

            def press(self, key):
                pressed.append(key)

        dom_xss._submit(object(), _Field())
        assert pressed == ["Enter"]

    def test_submit_swallows_a_field_that_raises(self):
        from scanner.vulns import dom_xss

        class _Field:
            def evaluate(self, _script):
                raise RuntimeError("detached node")

            def press(self, _key):
                raise RuntimeError("detached node")

        dom_xss._submit(object(), _Field())                # must not raise

    def test_candidates_survive_a_crawl_that_raises(self, monkeypatch):
        monkeypatch.undo()  # restore the real candidates() (autouse stub)
        from scanner.vulns import dom_xss

        class _Eng:
            url = "http://x/"

            def get_crawl(self):
                raise RuntimeError("no crawl yet")

        assert dom_xss.candidates(_Eng()) == ["http://x/"]  # falls back to the target alone

    def test_verify_returns_empty_without_playwright(self, engine_factory, base_url, monkeypatch):
        monkeypatch.undo()  # restore the real verify() (autouse stub)
        import builtins

        from scanner.vulns import dom_xss

        real_import = builtins.__import__

        def _no_playwright(name, *a, **k):
            if name.startswith("playwright"):
                raise ImportError("playwright not installed")
            return real_import(name, *a, **k)

        monkeypatch.setattr(builtins, "__import__", _no_playwright)
        eng = engine_factory({base_url: httpx.Response(200)})
        assert dom_xss.verify(eng, pages=["http://x/page"]) == []


class TestBruteforceEdgeCases:
    """Cover the guards and error paths of the bruteforce spray that the happy-path tests skip."""

    def test_form_success_none_and_server_error(self):
        from scanner.vulns.bruteforce import _form_success

        ok = httpx.Response(200, text="welcome dashboard")
        assert _form_success(None, ok) is False
        assert _form_success(ok, None) is False
        assert _form_success(ok, httpx.Response(500, text="boom")) is False

    def test_form_success_similar_body_is_failure(self):
        from scanner.vulns.bruteforce import _form_success

        base = httpx.Response(200, text="invalid credentials, welcome back visitor")
        attempt = httpx.Response(200, text="invalid credentials, welcome back visitor!")
        assert _form_success(base, attempt) is False

    def test_form_success_fail_keyword_disappears(self):
        from scanner.vulns.bruteforce import _form_success

        base = httpx.Response(200, text="login failed: invalid username or password here")
        attempt = httpx.Response(200, text="redirecting you to the members home area now")
        assert _form_success(base, attempt) is True

    def test_form_success_auth_keyword_appears(self):
        from scanner.vulns.bruteforce import _form_success

        base = httpx.Response(200, text="username and password required")
        attempt = httpx.Response(
            200,
            text="sign out link — you are now logged in as the admin user, "
            "here is your full account dashboard and settings page below",
        )
        assert _form_success(base, attempt) is True

    def test_form_success_plain_difference_without_signal(self):
        from scanner.vulns.bruteforce import _form_success

        base = httpx.Response(200, text="aaaaaaaaaa")
        attempt = httpx.Response(200, text="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        assert _form_success(base, attempt) is False

    def _engine(self, forms=None, transport=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine("http://bf.test", rate_delay=0, bruteforce=True)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=forms or []))
        eng._client = httpx.Client(
            transport=transport or httpx.MockTransport(lambda r: httpx.Response(404)),
            follow_redirects=False,
            verify=False,
        )
        return eng

    def test_spray_forms_returns_empty_when_crawl_raises(self):
        from scanner.vulns import bruteforce

        eng = self._engine()
        eng.get_crawl = MagicMock(side_effect=RuntimeError("no crawl"))
        assert bruteforce._spray_forms(eng) == []

    def test_spray_forms_skips_form_without_password_field(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        form = Form(
            action="http://bf.test/x",
            method="post",
            fields={"username": "x", "email": "y"},
            source_url="http://bf.test/x",
        )
        assert bruteforce._spray_forms(self._engine(forms=[form])) == []

    def test_spray_forms_skips_form_with_only_password_field(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        form = Form(action="http://bf.test/x", method="post", fields={"password": "y"}, source_url="http://bf.test/x")
        assert bruteforce._spray_forms(self._engine(forms=[form])) == []

    def test_spray_forms_skips_unstable_baseline(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        class _Jitter(httpx.BaseTransport):
            def __init__(self):
                self.n = 0

            def handle_request(self, req):
                self.n += 1
                return httpx.Response(200, text="token=" + "x" * self.n * 50)

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        assert bruteforce._spray_forms(self._engine(forms=[form], transport=_Jitter())) == []

    def test_spray_forms_swallows_baseline_http_error(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        eng = self._engine(forms=[form])
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert bruteforce._spray_forms(eng) == []

    def test_spray_forms_swallows_attempt_http_error(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        form = Form(
            action="http://bf.test/login",
            method="post",
            fields={"username": "x", "password": "y"},
            source_url="http://bf.test/login",
        )
        eng = self._engine(forms=[form])
        base = httpx.Response(200, text="invalid credentials")
        # First two calls (baseline) succeed and match; every credential attempt raises.
        eng.request = MagicMock(
            side_effect=[base, httpx.Response(200, text="invalid credentials")] + [httpx.ConnectError("x")] * 40
        )
        assert bruteforce._spray_forms(eng) == []

    def test_spray_basic_swallows_probe_error(self):
        from scanner.vulns import bruteforce

        eng = self._engine()
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert bruteforce._spray_basic(eng) == []

    def test_spray_basic_swallows_auth_attempt_error(self):
        from scanner.vulns import bruteforce

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.headers.get("authorization"):
                    raise httpx.ReadTimeout("slow")
                return httpx.Response(401, headers={"www-authenticate": 'Basic realm="x"'})

        assert bruteforce._spray_basic(self._engine(transport=_T())) == []

    def test_run_logs_and_continues_on_spray_exception(self, monkeypatch):
        from scanner.vulns import bruteforce

        eng = self._engine()
        monkeypatch.setattr(bruteforce, "_spray_forms", lambda e: (_ for _ in ()).throw(RuntimeError("x")))
        monkeypatch.setattr(bruteforce, "_spray_basic", lambda e: [])
        assert bruteforce.run(eng) == []


class TestVulnMiscBehaviour:
    def test_ssti_no_injectable_inputs_is_info(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.ssti_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        findings = run(eng)
        assert findings and findings[0].severity == Severity.INFO
        assert "No Injectable Inputs" in findings[0].title

    def test_lfi_no_injectable_inputs_is_info(self, base_url):
        from scanner.crawler import CrawlResult
        from scanner.vulns.lfi_detect import run

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult())
        findings = run(eng)
        assert findings and findings[0].severity == Severity.INFO

    def test_command_injection_form_exploitation_step_without_proof(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.command_injection import _exploitation_steps

        inj = Injector(label="form field 'cmd' (POST /run)", param="cmd", inject=lambda p: None, proof=None)
        steps = _exploitation_steps(inj, ";id")
        # With no proof URL the commix chain falls back to a placeholder target but is still produced.
        assert steps and steps[0]["step"] == 1
        assert all("commix" in s["command"] for s in steps)
        assert "<injectable request>" in steps[0]["command"]


class TestUserEnum:
    """user_enum — username/account-enumeration oracle on login/reset forms."""

    _LOGIN_HTML = (
        '<form action="/login" method="post">'
        '<input name="username" type="text">'
        '<input name="password" type="password">'
        '</form>'
    )
    _RESET_HTML = (
        '<form action="/forgot" method="post">'
        '<input name="email" type="email">'
        '</form>'
    )

    def _eng(self, base_url, pages, transport=None, rate_delay=0):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages))
        if transport is not None:
            eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def _submitted_user(self, req):
        """Pull the identity value out of a POST body / GET query."""
        if req.content:
            q = parse_qs(req.content.decode())
        else:
            q = parse_qs(urlparse(str(req.url)).query)
        for key in ("username", "email"):
            if key in q:
                return q[key][0]
        return ""

    def test_no_auth_forms_info(self, base_url):
        from scanner.vulns import user_enum

        eng = self._eng(base_url, {"https://example.com/": "<p>no forms</p>"}, rate_delay=5)
        findings = user_enum.run(eng)
        assert findings[0].severity == Severity.INFO
        assert "No Auth Forms" in findings[0].title

    def test_safe_mode_not_probed(self, base_url):
        from scanner.vulns import user_enum

        eng = self._eng(base_url, {"https://example.com/": self._LOGIN_HTML}, rate_delay=5)
        findings = user_enum.run(eng)
        assert findings[0].severity == Severity.INFO
        assert "Safe Mode" in findings[0].title

    def test_oracle_detected_by_status(self, base_url):
        """admin → 200, everyone else → 401: a stable status-code oracle → MEDIUM verified."""
        from scanner.vulns import user_enum

        outer = self

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                user = outer._submitted_user(req)
                if user == "admin":
                    return httpx.Response(200, text="wrong password for that account")
                return httpx.Response(401, text="no such user")

        eng = self._eng(base_url, {"https://example.com/": self._LOGIN_HTML}, transport=_T())
        findings = user_enum.run(eng)
        hits = [f for f in findings if "Oracle" in f.title]
        assert hits and hits[0].severity == Severity.MEDIUM
        assert hits[0].verified is True and hits[0].cwe == "CWE-204"
        assert hits[0].raw["candidate"] == "admin" and hits[0].raw["difference"] == "status code"

    def test_no_oracle_when_uniform(self, base_url):
        """Identical response for every identity → no oracle (INFO)."""
        from scanner.vulns import user_enum

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(401, text="invalid username or password")

        eng = self._eng(base_url, {"https://example.com/": self._LOGIN_HTML}, transport=_T())
        findings = user_enum.run(eng)
        assert not any(f.severity == Severity.MEDIUM for f in findings)
        assert any("No Oracle" in f.title for f in findings)

    def test_username_echo_not_flagged(self, base_url):
        """A page that merely echoes the submitted username back is not an oracle (identity stripped)."""
        from scanner.vulns import user_enum

        outer = self

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                user = outer._submitted_user(req)
                # Body differs ONLY by the echoed username — stripping it makes all responses equal.
                return httpx.Response(401, text=f"login failed for {user}")

        eng = self._eng(base_url, {"https://example.com/": self._LOGIN_HTML}, transport=_T())
        findings = user_enum.run(eng)
        assert not any(f.severity == Severity.MEDIUM for f in findings)

    def test_unstable_controls_skipped(self, base_url):
        """When the two non-existent controls already disagree, the form is too dynamic → skipped."""
        from scanner.vulns import user_enum

        sizes = iter(range(0, 10000, 500))

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="x" * next(sizes))

        eng = self._eng(base_url, {"https://example.com/": self._LOGIN_HTML}, transport=_T())
        findings = user_enum.run(eng)
        assert not any(f.severity == Severity.MEDIUM for f in findings)

    def test_reset_form_oracle_by_length(self, base_url):
        """Password-reset form: admin@host gets a longer body → length oracle, no password sent."""
        from scanner.vulns import user_enum

        outer = self
        saw_password = {"any": False}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                body = req.content.decode() if req.content else ""
                if "password" in body.lower():
                    saw_password["any"] = True
                user = outer._submitted_user(req)
                if user.startswith("admin@"):
                    return httpx.Response(200, text="we have sent reset instructions to your inbox now")
                return httpx.Response(200, text="ok")

        eng = self._eng(base_url, {"https://example.com/": self._RESET_HTML}, transport=_T())
        findings = user_enum.run(eng)
        hits = [f for f in findings if "Oracle" in f.title]
        assert hits and hits[0].raw["kind"] == "reset"
        assert hits[0].raw["difference"] == "response length"
        assert saw_password["any"] is False      # reset probe must never carry a password

    def test_get_method_login_oracle(self, base_url):
        """A GET-method login form is probed via query string; oracle still detected."""
        from scanner.vulns import user_enum

        outer = self
        methods = set()

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                methods.add(req.method)
                user = outer._submitted_user(req)
                return httpx.Response(200 if user == "admin" else 404, text="r")

        html = ('<form action="/login" method="get">'
                '<input name="username" type="text">'
                '<input name="password" type="password"></form>')
        eng = self._eng(base_url, {"https://example.com/": html}, transport=_T())
        findings = user_enum.run(eng)
        assert methods == {"GET"}
        assert any(f.severity == Severity.MEDIUM for f in findings)

    def test_offhost_form_action_skipped(self, base_url):
        """A form posting to a different host is not treated as the target's auth flow."""
        from scanner.vulns import user_enum

        html = ('<form action="https://evil.example.net/login" method="post">'
                '<input name="username" type="text">'
                '<input name="password" type="password"></form>')
        eng = self._eng(base_url, {"https://example.com/": html}, rate_delay=0,
                        transport=httpx.MockTransport(lambda r: httpx.Response(200)))
        findings = user_enum.run(eng)
        assert findings[0].title.endswith("No Auth Forms Found")


# ---------------------------------------------------------------------------
# smuggle_detect — HTTP request-smuggling (CL.TE/TE.CL) timing indicator
# ---------------------------------------------------------------------------

class _FakeSmuggleEngine:
    """Minimal engine stub — smuggle_detect only reads url / is_safe_mode / proxy / exploit."""

    def __init__(self, url="http://smug.example.com/", safe=False, proxy=None, exploit=False):
        self.url = url
        self.proxy = proxy
        self.exploit = exploit
        self._safe = safe

    def is_safe_mode(self):
        return self._safe


def _variant_of(payload: bytes) -> str:
    if b"Content-Length: 4" in payload:
        return "clte"
    if b"Content-Length: 6" in payload:
        return "tecl"
    return "baseline"


def _fake_sender(timings):
    """Build a fake _send_raw. `timings` maps a variant to a fixed float, None, or a list of values
    consumed in order (the last value repeats once the list is exhausted)."""
    seqs = {k: (list(v) if isinstance(v, list) else None) for k, v in timings.items()}

    def send(target, payload, read_timeout):
        v = _variant_of(payload)
        val = timings[v]
        if isinstance(val, list):
            lst = seqs[v]
            return lst.pop(0) if len(lst) > 1 else lst[0]
        return val

    return send


class TestSmuggleDetect:
    def test_target_parsing(self):
        from scanner.vulns import smuggle_detect

        t = smuggle_detect._target(_FakeSmuggleEngine(url="https://host.tld/app"))
        assert t.host == "host.tld" and t.port == 443 and t.tls is True and t.path == "/app"

        t2 = smuggle_detect._target(_FakeSmuggleEngine(url="http://host.tld:8080"))
        assert t2.port == 8080 and t2.tls is False and t2.path == "/"

        # Non-http scheme → not a raw-socket target.
        assert smuggle_detect._target(_FakeSmuggleEngine(url="redis://host.tld:6379")) is None

    def test_build_request_bytes(self):
        from scanner.vulns import smuggle_detect

        tgt = smuggle_detect._Target("h.tld", 443, True, "/")
        clte = smuggle_detect._build_request(tgt, "clte")
        tecl = smuggle_detect._build_request(tgt, "tecl")
        base = smuggle_detect._build_request(tgt, "baseline")

        # Both desync variants carry BOTH length headers (the ambiguity); baseline carries only TE.
        assert b"Content-Length: 4" in clte and b"Transfer-Encoding: chunked" in clte
        assert b"Content-Length: 6" in tecl and b"Transfer-Encoding: chunked" in tecl
        assert b"Content-Length" not in base and b"0\r\n\r\n" in base
        # Isolated socket — never reused.
        for p in (clte, tecl, base):
            assert b"Connection: close" in p
        with pytest.raises(ValueError):
            smuggle_detect._build_request(tgt, "bogus")

    def test_is_hang_guards(self):
        from scanner.vulns import smuggle_detect

        # A real hang: close to the read timeout and far slower than baseline.
        assert smuggle_detect._is_hang(10.0, baseline=0.2, read_timeout=10.0) is True
        # Fast response is never a hang.
        assert smuggle_detect._is_hang(0.3, baseline=0.2, read_timeout=10.0) is False
        # Uniformly slow target (baseline already high) must not trip the relative guard.
        assert smuggle_detect._is_hang(10.0, baseline=7.0, read_timeout=10.0) is False
        # None (connection error) is never a hang.
        assert smuggle_detect._is_hang(None, baseline=0.2, read_timeout=10.0) is False

    def test_evaluate_requires_all_reps(self):
        from scanner.vulns import smuggle_detect

        assert smuggle_detect._evaluate(0.2, [10.0, 10.0], 10.0) is True
        assert smuggle_detect._evaluate(0.2, [10.0, 0.3], 10.0) is False   # one fluke → no signal
        assert smuggle_detect._evaluate(0.2, [], 10.0) is False

    def test_non_http_returns_nothing(self):
        from scanner.vulns import smuggle_detect

        assert smuggle_detect.run(_FakeSmuggleEngine(url="ftp://host.tld")) == []

    def test_safe_mode_skips(self):
        from scanner.engine import Severity
        from scanner.vulns import smuggle_detect

        out = smuggle_detect.run(_FakeSmuggleEngine(safe=True))
        assert len(out) == 1 and out[0].severity == Severity.INFO
        assert out[0].raw["skipped"] == "safe_mode"

    def test_proxy_skips(self):
        from scanner.vulns import smuggle_detect

        out = smuggle_detect.run(_FakeSmuggleEngine(proxy="http://127.0.0.1:8080"))
        assert out[0].raw["skipped"] == "proxy"

    def test_no_baseline_response(self, monkeypatch):
        from scanner.vulns import smuggle_detect

        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": None, "clte": None, "tecl": None}))
        out = smuggle_detect.run(_FakeSmuggleEngine())
        assert out[0].raw["skipped"] == "no_baseline"

    def test_slow_baseline_skips(self, monkeypatch):
        from scanner.vulns import smuggle_detect

        # Even a valid request is near the timeout → can't distinguish a desync from latency.
        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 7.5, "clte": 10.0, "tecl": 10.0}))
        out = smuggle_detect.run(_FakeSmuggleEngine())
        assert out[0].raw["skipped"] == "slow_baseline"

    def test_clean_server_no_signal(self, monkeypatch):
        from scanner.engine import Severity
        from scanner.vulns import smuggle_detect

        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 0.1, "clte": 0.3, "tecl": 0.3}))
        out = smuggle_detect.run(_FakeSmuggleEngine())
        assert len(out) == 1 and out[0].severity == Severity.INFO
        assert "No Desync Signal" in out[0].title

    def test_clte_desync_detected(self, monkeypatch):
        from scanner.engine import Severity
        from scanner.vulns import smuggle_detect

        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 0.1, "clte": 10.0, "tecl": 0.3}))
        out = smuggle_detect.run(_FakeSmuggleEngine(exploit=False))
        hi = [f for f in out if f.severity == Severity.HIGH]
        assert len(hi) == 1
        f = hi[0]
        assert "CL.TE" in f.title
        assert f.cwe == "CWE-444"
        assert f.verified is False            # detection-first: a timing indicator, not proof
        assert "nuclei" in f.redteam_tools
        assert any("hung" in line for line in f.raw["evidence"])

    def test_both_variants_detected(self, monkeypatch):
        from scanner.engine import Severity
        from scanner.vulns import smuggle_detect

        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 0.1, "clte": 10.0, "tecl": 10.0}))
        out = smuggle_detect.run(_FakeSmuggleEngine())
        hi = [f for f in out if f.severity == Severity.HIGH]
        assert len(hi) == 2
        assert {"HTTP Request Smuggling Indicator (CL.TE)",
                "HTTP Request Smuggling Indicator (TE.CL)"} == {f.title for f in hi}

    def test_flaky_hang_not_reported(self, monkeypatch):
        from scanner.vulns import smuggle_detect

        # Hangs once then answers fast — not reproducible, so no signal (default 2 reps).
        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 0.1, "clte": [10.0, 0.3], "tecl": 0.3}))
        out = smuggle_detect.run(_FakeSmuggleEngine())
        assert all("Indicator" not in f.title for f in out)

    def test_exploit_marks_verified(self, monkeypatch):
        from scanner.engine import Severity
        from scanner.vulns import smuggle_detect

        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": 0.1, "clte": 10.0, "tecl": 0.3}))
        out = smuggle_detect.run(_FakeSmuggleEngine(exploit=True))
        f = [f for f in out if f.severity == Severity.HIGH][0]
        assert f.verified is True
        assert f.raw["confidence"] == "high"
        assert "no request splitting" in f.verification

    def test_exploit_control_hang_suppresses(self, monkeypatch):
        from scanner.vulns import smuggle_detect

        # Baseline is fast for the two measurement calls, then the in-loop control also hangs → the
        # target started stalling on everything, so the clte hang is treated as unreliable.
        monkeypatch.setattr(smuggle_detect, "_send_raw",
                            _fake_sender({"baseline": [0.1, 0.1, 8.0, 8.0],
                                          "clte": 10.0, "tecl": 0.3}))
        out = smuggle_detect.run(_FakeSmuggleEngine(exploit=True))
        assert all("Indicator" not in f.title for f in out)


class TestSmuggleDetectSocket:
    """Exercise the real `_send_raw` I/O seam against a loopback TCP server (no mocking) so the actual
    timing/hang measurement is proven, not just the decision logic above."""

    @staticmethod
    def _server(behavior: str):
        """One-shot loopback server. 'fast' replies immediately; 'hang' accepts but never responds."""
        import socket as _socket
        import threading
        import time as _time

        srv = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            try:
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    if behavior == "fast":
                        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    else:
                        _time.sleep(2.0)   # hold the socket open without answering
                finally:
                    conn.close()
            except OSError:
                pass

        threading.Thread(target=serve, daemon=True).start()
        return srv, port

    def test_send_raw_fast_response(self):
        from scanner.vulns import smuggle_detect

        srv, port = self._server("fast")
        try:
            tgt = smuggle_detect._Target("127.0.0.1", port, False, "/")
            elapsed = smuggle_detect._send_raw(tgt, smuggle_detect._build_request(tgt, "baseline"), 2.0)
            assert elapsed is not None and elapsed < 1.0
        finally:
            srv.close()

    def test_send_raw_hang_hits_timeout(self):
        from scanner.vulns import smuggle_detect

        srv, port = self._server("hang")
        try:
            tgt = smuggle_detect._Target("127.0.0.1", port, False, "/")
            elapsed = smuggle_detect._send_raw(tgt, smuggle_detect._build_request(tgt, "clte"), 0.5)
            # No response before the read timeout → capped at the timeout (a "hang").
            assert elapsed == 0.5
        finally:
            srv.close()

    def test_send_raw_connection_refused_is_none(self):
        import socket as _socket

        from scanner.vulns import smuggle_detect

        # Grab a free port then close it, so nothing is listening → connection refused → no signal.
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        tgt = smuggle_detect._Target("127.0.0.1", port, False, "/")
        assert smuggle_detect._send_raw(tgt, b"GET / HTTP/1.1\r\n\r\n", 1.0) is None
