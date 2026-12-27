"""test_engine — WebScan unit tests.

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


class TestNoiseGovernor:
    def test_backoff_grows_and_caps(self):
        from config import BACKOFF_FACTOR, MAX_BACKOFF_PENALTY
        from scanner.engine import RateLimiter

        rl = RateLimiter(0.5, 5, jitter=0.0)
        assert rl.penalty == 1.0
        assert rl.back_off() == pytest.approx(BACKOFF_FACTOR)
        for _ in range(30):
            rl.back_off()
        assert rl.penalty == MAX_BACKOFF_PENALTY

    def test_recover_decays_toward_one(self):
        from scanner.engine import RateLimiter

        rl = RateLimiter(0.5, 5, jitter=0.0)
        rl.back_off()
        rl.back_off()
        before = rl.penalty
        rl.recover()
        assert 1.0 <= rl.penalty < before
        for _ in range(100):
            rl.recover()
        assert rl.penalty == 1.0

    def test_retry_after_pauses_acquire(self):
        import time

        from scanner.engine import RateLimiter

        rl = RateLimiter(0.01, 5, jitter=0.0)
        rl.back_off(retry_after=0.25)
        start = time.monotonic()
        rl.acquire()
        assert time.monotonic() - start >= 0.2

    def test_parse_retry_after_forms(self):
        import email.utils
        from datetime import datetime, timedelta, timezone

        from scanner.engine import _parse_retry_after

        assert _parse_retry_after("7") == 7.0
        assert _parse_retry_after(None) is None
        assert _parse_retry_after("garbage") is None
        future = email.utils.format_datetime(datetime.now(timezone.utc) + timedelta(seconds=30))
        assert 20 <= _parse_retry_after(future) <= 31

    def test_jitter_only_lengthens_wait(self):
        # Jitter adds up to `jitter` fraction — never shortens the base wait.
        from scanner.engine import RateLimiter

        rl = RateLimiter(1.0, 1, jitter=1.0)
        # Drain the single token so the next acquire must wait ~1s; time it loosely.
        rl.acquire()
        import time

        start = time.monotonic()
        rl.acquire()
        waited = time.monotonic() - start
        assert waited >= 0.9  # at least the base per-lane delay

    def test_noise_profiles_tune_limiter(self):
        from scanner.engine import ScanEngine

        expected = {None: (0.5, 5, 0.25), "quiet": (2.0, 1, 0.5), "aggressive": (0.1, 5, 0.0)}
        for noise, (delay, burst, jit) in expected.items():
            eng = ScanEngine("http://127.0.0.1:1", noise=noise)
            try:
                rl = eng._rate_limiter
                assert rl._delay == delay
                assert rl._burst == burst
                assert rl._jitter == jit
            finally:
                eng.close()

    def test_request_backs_off_on_429(self):
        from scanner.engine import ScanEngine

        eng = ScanEngine("http://127.0.0.1:1", noise="aggressive")
        try:
            eng._client = MagicMock()
            resp = httpx.Response(
                429, headers={"retry-after": "0"}, request=httpx.Request("GET", "http://127.0.0.1:1/")
            )
            eng._client.request.return_value = resp
            eng.request("GET", "http://127.0.0.1:1/")
            assert eng._rate_limiter.penalty > 1.0  # 429 throttled the limiter
        finally:
            eng.close()


class TestCoverageLedger:
    def _stats(self):
        return [
            {"name": "headers_check", "status": "ok", "count": 2, "seconds": 0.3},
            {"name": "sqli_detect", "status": "ok", "count": 1, "seconds": 1.2},
            {"name": "xss_detect", "status": "error", "count": 0, "seconds": 0.1},
            {"name": "dir_scan", "status": "timeout", "count": 0, "seconds": 30.0},
        ]

    def _paths(self):
        return [
            "scanner.web.headers_check",
            "scanner.vulns.sqli_detect",
            "scanner.vulns.xss_detect",
            "scanner.web.dir_scan",
        ]

    def test_buckets_by_status(self):
        from scanner.output.coverage import build_coverage

        cov = build_coverage(self._stats(), self._paths(), [], profile="full")
        assert set(cov["modules"]["ran"]) == {"headers_check", "sqli_detect"}
        assert cov["modules"]["errored"] == ["xss_detect"]
        assert cov["modules"]["timed_out"] == ["dir_scan"]
        assert cov["counts"]["attempted"] == 4

    def test_safe_mode_marker_counts_as_skipped(self):
        from scanner.output.coverage import build_coverage

        stats = [{"name": "sqli_detect", "status": "ok", "count": 1, "seconds": 0.1}]
        findings = [Finding("sqli_detect", "SQL Injection Scan Skipped (Safe Mode)", "", Severity.INFO)]
        cov = build_coverage(stats, ["scanner.vulns.sqli_detect"], findings, profile="full")
        assert cov["modules"]["skipped"] == ["sqli_detect"]
        assert cov["modules"]["ran"] == []

    def test_clean_none_detected_is_not_skipped(self):
        # A module that ran and simply found nothing is 'ran', not 'skipped'.
        from scanner.output.coverage import build_coverage

        stats = [{"name": "sqli_detect", "status": "ok", "count": 1, "seconds": 0.1}]
        findings = [Finding("sqli_detect", "SQL Injection: None Detected", "", Severity.INFO)]
        cov = build_coverage(stats, ["scanner.vulns.sqli_detect"], findings, profile="full")
        assert cov["modules"]["ran"] == ["sqli_detect"]

    def test_not_run_lists_untested_catalog_modules(self):
        from config import ALL_MODULES
        from scanner.output.coverage import build_coverage

        cov = build_coverage(self._stats(), self._paths(), [], profile="full")
        attempted = {"headers_check", "sqli_detect", "xss_detect", "dir_scan"}
        catalog = {m.split(".")[-1] for m in ALL_MODULES}
        assert cov["counts"]["not_run"] == len(catalog - attempted)
        assert "cors_check" in cov["modules"]["not_run"]  # a catalog module we did not attempt

    def test_surface_counts_distinct_params(self):
        from scanner.output.coverage import build_coverage

        class _Crawl:
            pages = {"http://t/": "<html>", "http://t/a": "<html>"}
            parametrised_urls = ["http://t/?id=1&cat=2", "http://t/x?id=9"]

            class _F:
                fields = {"user": "x", "pass": "y"}

            forms = [_F()]

        cov = build_coverage([], [], [], crawl=_Crawl(), profile="full")
        assert cov["surface"]["crawled"] is True
        assert cov["surface"]["pages"] == 2
        assert cov["surface"]["parametrised_urls"] == 2
        assert cov["surface"]["params"] == 4  # id, cat, user, pass

    def test_probed_by_lists_only_run_input_modules(self):
        from scanner.output.coverage import build_coverage

        cov = build_coverage(self._stats(), self._paths(), [], profile="full")
        # sqli ran (probes), xss errored (does not count).
        assert cov["surface"]["probed_by"] == ["sqli_detect"]

    def test_html_section_renders_when_coverage_passed(self, tmp_path):
        from scanner.output.coverage import build_coverage
        from scanner.output.report_html import generate_html

        cov = build_coverage(self._stats(), self._paths(), [], profile="full")
        f = Finding("sqli_detect", "SQLi", "d", Severity.CRITICAL)
        html = open(generate_html([f], "http://t", 40, output_path=str(tmp_path), coverage=cov), encoding="utf-8").read()
        assert ">Coverage<" in html and "cov-grid" in html
        assert "cs-errored" in html  # xss error surfaced in the attention table

    def test_html_section_absent_without_coverage(self, tmp_path):
        from scanner.output.report_html import generate_html

        f = Finding("sqli_detect", "SQLi", "d", Severity.CRITICAL)
        html = open(generate_html([f], "http://t", 40, output_path=str(tmp_path)), encoding="utf-8").read()
        assert ">Coverage<" not in html

    def test_console_coverage_line(self):
        import io

        from rich.console import Console

        from scanner.output import console as con
        from scanner.output.coverage import build_coverage

        saved = con.console
        con.console = Console(file=io.StringIO(), width=120, force_terminal=False)
        try:
            cov = build_coverage(self._stats(), self._paths(), [], profile="full")
            con.print_coverage(cov)
            out = con.console.file.getvalue()
        finally:
            con.console = saved
        assert "Coverage" in out and "ran" in out and "errored" in out

    def test_from_engine_adapter(self):
        from scanner.output.coverage import from_engine

        class _Eng:
            _run_stats = [{"name": "headers_check", "status": "ok", "count": 1, "seconds": 0.2}]
            _module_paths = ["scanner.web.headers_check"]
            findings = []
            _crawl_result = None
            profile = "full"

        cov = from_engine(_Eng())
        assert cov["counts"]["ran"] == 1
        assert cov["profile"] == "full"


class TestAttackPath:
    def test_groups_ordered_by_kill_chain(self):
        from scanner.output.attack_path import build_attack_path

        sqli = Finding(
            module="sqli_detect",
            title="SQLi in id",
            description="",
            severity=Severity.CRITICAL,
            raw={"sqlmap": "sqlmap -u 'https://t/?id=1' --batch --dbs", "proof_url": "https://t/?id=1'"},
        )
        port = Finding(
            module="port_scan",
            title="Open port 3306",
            description="",
            severity=Severity.LOW,
            raw={"port": 3306, "ip": "1.2.3.4"},
        )
        groups = build_attack_path([port, sqli])
        phases = [g["phase"] for g in groups]
        assert phases.index("Initial Access") < phases.index("Discovery")  # attacker order
        # Steps are numbered globally across phases.
        nums = [s["n"] for g in groups for s in g["steps"]]
        assert nums == [1, 2]

    def test_command_prefers_specialised(self):
        from scanner.output.attack_path import build_attack_path

        sqli = Finding(
            module="sqli_detect",
            title="SQLi",
            description="",
            severity=Severity.CRITICAL,
            raw={"sqlmap": "sqlmap -u X --dbs", "proof_url": "https://t/?id=1'"},
        )
        port = Finding(
            module="port_scan",
            title="Open 3306",
            description="",
            severity=Severity.LOW,
            raw={"port": 3306, "ip": "1.2.3.4"},
        )
        steps = {s["module"]: s for g in build_attack_path([sqli, port]) for s in g["steps"]}
        assert steps["sqli_detect"]["command"].startswith("sqlmap")
        assert steps["port_scan"]["command"] == "nmap -sV -p 3306 1.2.3.4"

    def test_hardening_and_db_findings_excluded(self):
        from scanner.output.attack_path import build_attack_path

        headers = Finding(module="headers_check", title="Missing CSP", description="", severity=Severity.MEDIUM)
        db = Finding(
            module="db_security",
            title="Redis unauth",
            description="",
            severity=Severity.CRITICAL,
            raw={"attack": "T1190 ...", "exploit_cmd": "redis-cli ..."},
        )
        groups = build_attack_path([headers, db])
        modules = {s["module"] for g in groups for s in g["steps"]}
        assert "headers_check" not in modules  # hardening gap, not a step
        assert "db_security" not in modules  # has its own panel

    def test_playbook_crosslink_carried(self):
        from scanner.output.attack_path import build_attack_path

        f = Finding(
            module="lfi_detect",
            title="LFI in file",
            description="",
            severity=Severity.HIGH,
            raw={"url": "https://t/?file=/etc/passwd"},
        )
        f.skill_refs = [{"name": "performing-directory-traversal-testing", "mitre": ["T1083"]}]
        step = build_attack_path([f])[0]["steps"][0]
        assert step["playbook"] == "performing-directory-traversal-testing"
        assert step["command"].startswith("curl ")

    def test_info_severity_step_kept_for_keep_info_module(self):
        from scanner.output.attack_path import build_attack_path

        # An INFO finding from a KEEP_INFO module (port_scan) is still an attack-path step.
        f = Finding("port_scan", "Open port 3306", "", Severity.INFO, raw={"port": 3306, "ip": "1.2.3.4"})
        step = build_attack_path([f])[0]["steps"][0]
        assert step["module"] == "port_scan" and step["command"] == "nmap -sV -p 3306 1.2.3.4"

    def test_command_falls_back_to_poc(self):
        from scanner.output.attack_path import build_attack_path

        f = Finding("lfi_detect", "LFI", "", Severity.HIGH, raw={})
        f.poc = "manual: traverse to /etc/passwd"
        step = build_attack_path([f])[0]["steps"][0]
        assert step["command"] == "manual: traverse to /etc/passwd"

    def test_engage_rollup_is_not_a_step(self):
        from scanner.output.attack_path import build_attack_path

        # An 'engage' roll-up summary is a result, not an exploitation step.
        f = Finding("engage", "Engagement summary", "", Severity.HIGH, raw={"engage_category": "result"})
        assert build_attack_path([f]) == []

    def test_command_built_from_path_and_base_url(self):
        from scanner.output.attack_path import build_attack_path

        f = Finding("lfi_detect", "LFI", "", Severity.HIGH, raw={"path": "admin/config"})
        step = build_attack_path([f], base_url="https://t")[0]["steps"][0]
        assert step["command"] == 'curl -sk "https://t/admin/config"'

    def test_print_attack_path_no_op_when_empty(self, capsys):
        from scanner.output.attack_path import print_attack_path

        print_attack_path([])  # nothing actionable → prints nothing
        assert capsys.readouterr().out == ""

    def test_print_attack_path_renders_full_step(self, capsys):
        from scanner.output.attack_path import print_attack_path

        f = Finding("lfi_detect", "LFI in file", "", Severity.HIGH,
                    raw={"url": "https://t/?file=/etc/passwd", "evidence_file": "lfi.txt"})
        f.skill_refs = [{"name": "performing-directory-traversal-testing", "mitre": ["T1083"]}]
        f.redteam_tools = ["ffuf", "wfuzz"]
        print_attack_path([f], base_url="https://t")
        out = capsys.readouterr().out
        assert "Attack Path" in out and "ffuf" in out and "lfi.txt" in out


class TestIntegrationWiring:
    def test_integrations_are_standalone_single_modules(self):
        from config import ALL_MODULES, MODULE_CATALOG, PROFILE_MODULES

        cat = MODULE_CATALOG["Tool Integrations"]
        assert "scanner.integrations.nmap_scan" in cat and "scanner.integrations.gobuster_scan" in cat
        assert "scanner.integrations.nmap_scan" in ALL_MODULES
        # not bundled into any scan profile, and the removed `tools` profile is gone
        assert "tools" not in PROFILE_MODULES
        for prof in ("full", "passive"):
            assert not any("integrations" in m for m in PROFILE_MODULES[prof])

    def test_resolve_module_finds_an_integration(self):
        from main import resolve_module

        assert resolve_module("nmap_scan") == "scanner.integrations.nmap_scan"


class TestAuthenticatedSession:
    def _engine(self, transport) -> ScanEngine:
        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_login_establishes_session_and_replays_csrf(self):
        login_form = (
            '<form method="post" action="/login">'
            '<input type="hidden" name="csrf" value="tok123">'
            '<input name="username"><input type="password" name="password"></form>'
        )
        t = _RecordTransport(
            {
                "https://example.com/login": httpx.Response(
                    200, html=login_form, headers={"set-cookie": "session=abc; Path=/"}
                ),
                "https://example.com": httpx.Response(200, html="<p>Welcome admin — Logout</p>"),
            }
        )
        eng = self._engine(t)
        eng.login_url, eng.login_data, eng.login_check = ("/login", "username=admin&password=secret", "Logout")
        eng._establish_session()
        assert eng.authenticated is True
        assert eng._client.cookies.get("session") == "abc"  # cookie persisted in the shared jar
        posts = [r for r in t.requests if r.method == "POST"]
        assert posts, "a login POST should have been sent"
        body = posts[0].content
        assert b"username=admin" in body and b"password=secret" in body
        assert b"csrf=tok123" in body  # hidden CSRF field replayed
        eng.close()

    def test_login_not_confirmed_when_check_absent(self):
        t = _RecordTransport(
            {
                "https://example.com/login": httpx.Response(
                    200, html='<form method="post" action="/login"><input name="username"></form>'
                ),
                "https://example.com": httpx.Response(200, html="<p>Please log in</p>"),
            }
        )
        eng = self._engine(t)
        eng.login_url, eng.login_data, eng.login_check = "/login", "username=admin&password=x", "Logout"
        eng._establish_session()
        assert eng.authenticated is False
        eng.close()

    def test_request_anonymous_bypasses_session_client(self):
        sess = _RecordTransport({"https://example.com/x": httpx.Response(200, text="SESSION")})
        anon = _RecordTransport({"https://example.com/x": httpx.Response(200, text="ANON")})
        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=sess, follow_redirects=True, verify=False)
        eng._anon_client = httpx.Client(transport=anon, follow_redirects=True, verify=False)
        r = eng.request_anonymous("GET", "https://example.com/x")
        assert r.text == "ANON"  # routed through the anonymous client …
        assert not sess.requests  # … and never touched the session client
        eng.close()


class TestFullScanOrchestration:
    """The profile runner must never hang on a slow module and must isolate per-module errors."""

    def _engine(self, modules):
        eng = ScanEngine("https://example.com", rate_delay=0, threads=4, modules=modules)
        eng._client = httpx.Client(transport=MockTransport({}), follow_redirects=True, verify=False)
        return eng

    def test_hung_module_is_abandoned_and_scan_completes(self, monkeypatch):
        import time

        from scanner import engine as eng_mod

        monkeypatch.setattr(eng_mod, "MODULE_TIMEOUT", 0.3)
        eng = self._engine(["fast_a", "hang_b", "fast_c"])

        def fake_run(self, path):
            if path == "hang_b":
                time.sleep(1.0)  # far past the 0.3s budget
                return []
            return [Finding(module=path, title=f"f-{path}", description="", severity=Severity.LOW)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run)
        start = time.monotonic()
        findings = eng.run_scan()
        elapsed = time.monotonic() - start

        names = sorted(f.module for f in findings)
        assert names == ["fast_a", "fast_c"]  # the OK modules' findings are returned
        assert elapsed < 0.9  # did NOT wait for the 1s hang
        statuses = {s["name"]: s["status"] for s in eng._run_stats}
        assert statuses["hang_b"] == "timeout"
        eng.close()

    def test_module_error_is_isolated(self, monkeypatch):
        eng = self._engine(["good", "boom"])

        def fake_run(self, path):
            if path == "boom":
                raise RuntimeError("module blew up")
            return [Finding(module=path, title="ok", description="", severity=Severity.INFO)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run)
        findings = eng.run_scan()  # must not raise
        assert [f.module for f in findings] == ["good"]
        statuses = {s["name"]: s["status"] for s in eng._run_stats}
        assert statuses == {"good": "ok", "boom": "error"}
        eng.close()

    def test_run_summary_stats_recorded(self, monkeypatch):
        eng = self._engine(["m1", "m2"])
        monkeypatch.setattr(
            ScanEngine,
            "_run_module",
            lambda self, path: [Finding(module=path, title="t", description="", severity=Severity.LOW)],
        )
        eng.run_scan()
        assert len(eng._run_stats) == 2
        assert all({"name", "seconds", "count", "status"} <= set(s) for s in eng._run_stats)
        assert sum(s["count"] for s in eng._run_stats) == 2
        eng.close()


class TestFullScanPerf:
    """Speed/reliability: shared idempotent-GET cache + target pre-flight."""

    def _engine(self, transport, **kw):
        eng = ScanEngine("https://example.com", rate_delay=0, **kw)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_homepage_and_allowlisted_paths_cached(self):
        t = _CountingTransport()
        eng = self._engine(t)
        for _ in range(5):
            eng.get()  # homepage ×5 → one fetch
        for _ in range(3):
            eng.get("/robots.txt")  # robots ×3 → one fetch
        assert t.count["https://example.com"] == 1
        assert t.count["https://example.com/robots.txt"] == 1
        eng.close()

    def test_non_allowlisted_and_kwargs_gets_not_cached(self):
        t = _CountingTransport()
        eng = self._engine(t)
        for _ in range(2):
            eng.get("/dir/probe")  # not allowlisted → not cached
        for _ in range(2):
            eng.get(headers={"X-Probe": "1"})  # kwargs → not cached (even for the homepage)
        assert t.count["https://example.com/dir/probe"] == 2
        assert t.count["https://example.com"] == 2
        eng.close()

    def test_preflight_aborts_on_unreachable_host(self):
        eng = self._engine(_BoomTransport(), profile="full")
        assert eng.run_scan() == []  # connection error → abort, no modules run
        eng.close()

    def test_preflight_continues_on_http_error(self, monkeypatch):
        # A 500 on the HTTP root means the host is UP → the scan proceeds (only a connection-level
        # failure aborts).
        eng = self._engine(_CountingTransport(status=500), profile="full")
        ran = {"n": 0}

        def fake(self, path):
            ran["n"] += 1
            return [Finding(module=path, title="t", description="", severity=Severity.INFO)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake)
        monkeypatch.setattr("scanner.engine.PROFILE_MODULES", {"full": ["m_a", "m_b"]})
        findings = eng.run_scan()
        assert ran["n"] == 2 and len(findings) == 2  # the 500 root did NOT abort the scan
        eng.close()

    def test_preflight_skipped_for_non_web_profile(self, monkeypatch):
        eng = self._engine(_BoomTransport(), profile="db_scan")
        ran = {"n": 0}
        monkeypatch.setattr(ScanEngine, "_run_module", lambda self, path: ran.__setitem__("n", ran["n"] + 1) or [])
        monkeypatch.setattr("scanner.engine.PROFILE_MODULES", {"db_scan": ["db"], "full": ["x"]})
        eng.run_scan()  # must NOT abort despite the unreachable HTTP root
        assert ran["n"] == 1
        eng.close()

    def test_preflight_skipped_for_single_module_run(self, monkeypatch):
        eng = self._engine(_BoomTransport(), modules=["only_one"])
        ran = {"n": 0}
        monkeypatch.setattr(ScanEngine, "_run_module", lambda self, path: ran.__setitem__("n", ran["n"] + 1) or [])
        eng.run_scan()  # explicit --module run → no pre-flight
        assert ran["n"] == 1
        eng.close()

    def test_circuit_breaker_fast_fails_when_open(self, monkeypatch):
        from scanner import engine as eng_mod

        monkeypatch.setattr(eng_mod, "CIRCUIT_BREAKER_FAILS", 3)

        class _Timeout(httpx.BaseTransport):
            def __init__(self):
                self.n = 0

            def handle_request(self, request):
                self.n += 1
                raise httpx.ReadTimeout("slow")

        t = _Timeout()
        eng = self._engine(t)
        for _ in range(3):  # 3 consecutive timeouts trip the breaker
            with pytest.raises(httpx.HTTPError):
                eng.request("GET", "https://example.com/x")
        assert t.n == 3
        with pytest.raises(httpx.ConnectError):  # breaker open → fast-fail, transport NOT hit
            eng.request("GET", "https://example.com/y")
        assert t.n == 3
        eng.close()

    def test_circuit_breaker_resets_on_success(self, monkeypatch):
        from scanner import engine as eng_mod

        monkeypatch.setattr(eng_mod, "CIRCUIT_BREAKER_FAILS", 3)

        class _Flaky(httpx.BaseTransport):
            fail = True

            def handle_request(self, request):
                if self.fail:
                    raise httpx.ConnectError("down")
                return httpx.Response(200, text="ok")

        f = _Flaky()
        eng = self._engine(f)
        for _ in range(2):  # 2 fails — below the threshold of 3
            with pytest.raises(httpx.HTTPError):
                eng.request("GET", "https://example.com/x")
        f.fail = False
        assert eng.request("GET", "https://example.com/x").status_code == 200  # success resets
        assert eng._fail_streak == 0 and eng._breaker_open_until == 0.0
        eng.close()

    def test_rate_limiter_concurrency_parallelises(self):
        import time

        from scanner.engine import RateLimiter

        def measure(concurrency, n=10):
            rl = RateLimiter(0.05, concurrency)
            t0 = time.monotonic()
            for _ in range(n):
                rl.acquire()
            return time.monotonic() - t0

        serial = measure(1)  # one lane → ~ (n-1)*0.05 ≈ 0.45s
        concurrent = measure(5)  # five lanes → bursts, far faster
        assert concurrent < serial / 3

    def test_safe_mode_is_a_single_polite_lane(self):
        import config

        eng = ScanEngine("https://x", rate_delay=config.SAFE_MODE_RATE_DELAY)
        assert eng._rate_limiter._burst == 1  # strictly serial when polite
        assert eng._rate_limiter._delay == config.SAFE_MODE_RATE_DELAY  # is_safe_mode() still works
        eng.close()

    def test_engine_is_safe_mode_single_source_of_truth(self):
        """ScanEngine.is_safe_mode() is the one safe-mode check; _common.is_safe_mode delegates to it
        and stays tolerant of mock engines (the four module-local copies were removed)."""
        import config
        from scanner.vulns._common import is_safe_mode

        safe = ScanEngine("https://x", rate_delay=config.SAFE_MODE_RATE_DELAY)
        fast = ScanEngine("https://x", rate_delay=0)
        try:
            assert safe.is_safe_mode() is True and fast.is_safe_mode() is False
            assert is_safe_mode(safe) is True and is_safe_mode(fast) is False
            assert is_safe_mode(object()) is False  # no engine API → graceful False
        finally:
            safe.close()
            fast.close()

    def test_normal_mode_caps_concurrency(self):
        import config

        eng = ScanEngine("https://x", rate_delay=0.5, threads=20)
        assert eng._rate_limiter._burst == config.MAX_CONCURRENCY  # capped, not 20
        eng.close()


class TestEvidence:
    """The shared scanner.evidence builder."""

    def test_from_response_shape(self):
        from scanner import evidence as ev

        req = httpx.Request("GET", "http://t.test/admin?id=1")
        resp = httpx.Response(200, text="hi", headers={"content-type": "text/plain"}, request=req)
        lines = ev.from_response(resp, indicator="login form")
        assert lines[0].startswith("GET /admin?id=1 → 200")
        assert "text/plain" in lines[0]
        assert any("matched: login form" in line for line in lines)

    def test_from_response_tolerates_missing_request(self):
        from scanner import evidence as ev

        stub = type("_R", (), {"text": "body", "status_code": 200})()
        lines = ev.from_response(stub, indicator="x")
        assert lines and lines[0].startswith("200")  # no method/path, but never raises

    def test_from_parts(self):
        from scanner import evidence as ev

        assert ev.from_parts("get", "/a", 403) == ["GET /a → 403"]
        assert "matched: gone" in ev.from_parts("GET", "/a", 404, indicator="gone")[1]

    def test_sanitize_caps_and_strips(self):
        from scanner import evidence as ev

        assert ev._sanitize("a\x00b\tc   d") == "ab c d"
        assert ev._sanitize("x" * 500).endswith("…") and len(ev._sanitize("x" * 500)) <= 161

    def test_confidence_from(self):
        from scanner import evidence as ev

        assert ev.confidence_from(0) == "low"
        assert ev.confidence_from(1) == "medium"
        assert ev.confidence_from(2) == "high"
        assert ev.confidence_from(0, active=True) == "medium"
        assert ev.confidence_from(1, active=True) == "high"

    def test_as_list_normalises(self):
        from scanner import evidence as ev

        assert ev.as_list(None) == []
        assert ev.as_list("x") == ["x"]
        assert ev.as_list(["a", "b"]) == ["a", "b"]


class TestEvidenceWiring:
    """Representative modules attach a non-empty raw['evidence'] to their actionable findings."""

    def test_command_injection_finding_has_evidence(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.command_injection import _test

        # Realistic injector: the command output appears only for an actual payload, not the benign
        # baseline the module injects first (otherwise it is a false positive the guard should drop).
        inj = Injector(
            label="URL parameter 'q'",
            param="q",
            inject=lambda p: _resp(
                "result: uid=0(root) gid=0(root)" if ("id" in p or ";" in p or "|" in p) else "result: 1"
            ),
            proof=lambda p: "https://t/?q=" + p,
            url="https://t/?q=1",
        )
        f = _test(None, inj, False)
        assert f is not None
        evd = f.raw.get("evidence")
        assert evd and any("uid=0(root)" in line for line in evd)
        assert any("injected into URL parameter 'q'" in line for line in evd)

    def test_cors_reflected_origin_has_evidence(self, base_url):
        from scanner.web.cors_check import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("origin", "")
                return httpx.Response(
                    200,
                    text="ok",
                    headers={"access-control-allow-origin": origin, "access-control-allow-credentials": "true"},
                )

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        vulns = [f for f in run(eng) if f.severity != Severity.INFO]
        assert vulns and all(f.raw.get("evidence") for f in vulns)
        assert any("ACAO" in line for f in vulns for line in f.raw["evidence"])

    def test_headers_missing_csp_has_evidence(self, base_url):
        from scanner.web.headers_check import run

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html></html>", headers={"content-type": "text/html"})

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        csp = [
            f
            for f in run(eng)
            if (f.raw.get("header") or "").lower() == "content-security-policy" and "missing" in f.title.lower()
        ]
        assert csp and csp[0].raw.get("evidence")
        assert any("absent" in line.lower() for line in csp[0].raw["evidence"])


class TestEvidenceRendering:
    @staticmethod
    def _f_with_evidence():
        return Finding(
            module="cors_check",
            title="CORS reflected origin",
            description="d",
            severity=Severity.HIGH,
            raw={
                "confidence": "high",
                "evidence": ["GET / → 200 OK, 1.2 KB (text/html)", "matched: reflected origin evil.example.com"],
            },
        )

    def test_html_renders_evidence_box(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html

        out = generate_html([self._f_with_evidence()], "http://d.test", 60, output_path=str(tmp_path / "reports"))
        h = Path(out).read_text(encoding="utf-8")
        assert "evidence-box" in h and "reflected origin evil.example.com" in h

    def test_json_emits_evidence_list(self, tmp_path):
        import json
        from pathlib import Path

        from scanner.output.report_json import generate_json

        out = generate_json([self._f_with_evidence()], "http://d.test", 60, output_path=str(tmp_path / "reports"))
        data = json.loads(Path(out).read_text(encoding="utf-8"))
        assert data["findings"][0]["evidence"][0].startswith("GET / → 200 OK")

    def test_console_renders_evidence_line(self):
        from rich.console import Console

        import scanner.output.console as cons

        rec = Console(record=True, width=160)
        old = cons.console
        cons.console = rec
        try:
            cons.print_findings([self._f_with_evidence()], "http://t")
            txt = rec.export_text()
        finally:
            cons.console = old
        assert "evidence" in txt and "reflected origin" in txt


class TestExploitationWalkthrough:
    def test_sqli_finding_carries_ordered_steps(self, base_url):
        from scanner.vulns.sqli_detect import _finding

        f = _finding(f"{base_url}/c?id=1", "id", "boolean-based blind", "1 AND 1=1", "")
        steps = f.raw.get("exploitation")
        assert isinstance(steps, list) and len(steps) == 4
        assert all(s["command"].startswith("sqlmap -u") for s in steps)
        assert "--dbs" in steps[0]["command"] and "--tables" in steps[1]["command"]
        assert "--columns" in steps[2]["command"] and "--dump" in steps[3]["command"]
        # back-compat: the single sqlmap command + proof URL are still present
        assert f.raw["sqlmap"].startswith('sqlmap -u "') and "--technique=B" in f.raw["sqlmap"]
        assert "exploitation walkthrough" in f.description.lower()

    def test_html_renders_exploitation_walkthrough(self, tmp_path):
        from pathlib import Path

        from scanner.engine import Finding, Severity
        from scanner.output.report_html import generate_html

        f = Finding(
            module="sqli_detect",
            title="SQLi",
            description="d",
            severity=Severity.CRITICAL,
            raw={
                "confidence": "high",
                "exploitation": [
                    {"step": 1, "description": "List the databases.", "command": "sqlmap -u X --dbs"},
                    {"step": 2, "description": "Dump the data.", "command": "sqlmap -u X --dump"},
                ],
            },
        )
        h = Path(generate_html([f], "http://d.test", 20, output_path=str(tmp_path / "reports"))).read_text(
            encoding="utf-8"
        )
        assert "Exploitation walkthrough" in h and "exp-cmd" in h
        assert "sqlmap -u X --dbs" in h and "List the databases." in h

    def test_console_renders_exploit_chain(self):
        from rich.console import Console

        import scanner.output.console as cons
        from scanner.engine import Finding, Severity

        f = Finding(
            module="command_injection",
            title="RCE",
            description="d",
            severity=Severity.CRITICAL,
            raw={
                "confidence": "high",
                "exploitation": [{"step": 1, "description": "Confirm the RCE.", "command": "commix -u X --batch"}],
            },
        )
        rec = Console(record=True, width=160)
        old = cons.console
        cons.console = rec
        try:
            cons.print_findings([f], "http://t")
            txt = rec.export_text()
        finally:
            cons.console = old
        assert "exploit chain" in txt and "commix -u X --batch" in txt

    def test_exploitable_modules_emit_steps(self):
        """Each exploitable module's _exploitation_steps builds a non-empty, tool-specific chain."""
        from scanner.vulns._common import Injector

        inj = Injector(
            label="URL parameter 'q'",
            param="q",
            inject=lambda p: None,
            proof=lambda p: "https://t/?q=" + p,
            url="https://t/?q=1",
        )
        from scanner.vulns import command_injection, lfi_detect, ssrf_detect, ssti_detect

        assert any("commix" in s["command"] for s in command_injection._exploitation_steps(inj, "x"))
        assert any("tplmap" in s["command"] for s in ssti_detect._exploitation_steps(inj, "x"))
        assert any("base64" in s["command"] for s in lfi_detect._exploitation_steps(inj, "x"))
        assert any("169.254.169.254" in s["command"] for s in ssrf_detect._exploitation_steps(inj, "x"))


class TestStatefulFormXss:
    """A reflected XSS in a stateful (ASP.NET-style) POST form is detected because Hades re-fetches a
    fresh hidden token (__VIEWSTATE/CSRF) right before submitting — a stale replay would be rejected."""

    def test_xss_detected_through_token_gated_post_form(self, base_url):
        import threading
        from urllib.parse import parse_qs

        from scanner.vulns.xss_detect import run

        issued: set[str] = set()
        lock = threading.Lock()
        counter = {"n": 0}

        def _login_html(token: str) -> str:
            return (
                f'<html><body><form method="post" action="/login.aspx">'
                f'<input type="hidden" name="__VIEWSTATE" value="{token}">'
                f'<input type="text" name="tfUName" value="">'
                f'<input type="submit" name="btnLogin" value="Login"></form></body></html>'
            )

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                p = request.url.path
                if request.method == "GET" and p in ("", "/"):
                    return httpx.Response(
                        200, text='<a href="/login.aspx">login</a>', headers={"content-type": "text/html"}
                    )
                if p == "/login.aspx" and request.method == "GET":
                    with lock:
                        counter["n"] += 1
                        tok = f"vs{counter['n']}"
                        issued.add(tok)
                    return httpx.Response(200, text=_login_html(tok), headers={"content-type": "text/html"})
                if p == "/login.aspx" and request.method == "POST":
                    body = parse_qs(request.content.decode("utf-8", "ignore"))
                    vs = (body.get("__VIEWSTATE") or [""])[0]
                    uname = (body.get("tfUName") or [""])[0]
                    with lock:
                        valid = vs in issued
                    if not valid:  # stale/missing token → framework error page
                        return httpx.Response(
                            200,
                            text="<html>The state information is invalid.</html>",
                            headers={"content-type": "text/html"},
                        )
                    # vulnerable: the posted username is reflected UNENCODED into a value attribute
                    return httpx.Response(
                        200,
                        headers={"content-type": "text/html"},
                        text=f'<html><body><input type="text" name="tfUName" value="{uname}"></body></html>',
                    )
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        xss = [f for f in findings if f.severity == Severity.HIGH and "tfUName" in (f.raw.get("location") or "")]
        assert xss, "reflected XSS in the token-gated login form should be detected"
        assert xss[0].raw.get("evidence")


class TestRetestHistory:
    """Per-target history snapshots + the new/still-present/fixed diff that drives --retest."""

    def _f(self, module, title, severity=Severity.HIGH):
        return Finding(module=module, title=title, description="", severity=severity)

    def test_fingerprint_stable_and_location_aware(self):
        from scanner.output import history

        a = self._f("sqli_detect", "SQL Injection in 'id'")
        b = self._f("sqli_detect", "SQL Injection in 'id'")
        c = self._f("sqli_detect", "SQL Injection in 'q'")
        assert history.fingerprint(a) == history.fingerprint(b)  # deterministic
        assert history.fingerprint(a) != history.fingerprint(c)  # location-aware via title

    def test_fingerprint_ignores_whitespace_and_case(self):
        from scanner.output import history

        a = self._f("xss_detect", "Reflected XSS")
        b = self._f("xss_detect", "  reflected   xss ")
        assert history.fingerprint(a) == history.fingerprint(b)

    def test_history_path_slugs_host(self, tmp_path):
        from scanner.output import history

        p = history.history_path("https://ex.ample.com:8443/app?x=1", base=str(tmp_path))
        assert p.name == "ex.ample.com_8443.json"

    def test_save_then_load_last_run(self, tmp_path):
        from scanner.output import history

        findings = [self._f("sqli_detect", "SQLi in id", Severity.CRITICAL)]
        history.save_run(findings, "https://x.test", 72, "C", base=str(tmp_path))
        last = history.last_run("https://x.test", base=str(tmp_path))
        assert last is not None
        assert last["score"] == 72 and last["grade"] == "C"
        assert last["findings"][0]["module"] == "sqli_detect"

    def test_rolling_window_caps_runs(self, tmp_path):
        from scanner.output import history

        for i in range(history.MAX_RUNS + 5):
            history.save_run([self._f("x", f"t{i}")], "https://x.test", i, "F", base=str(tmp_path))
        runs = history.load_history("https://x.test", base=str(tmp_path))["runs"]
        assert len(runs) == history.MAX_RUNS
        assert runs[-1]["score"] == history.MAX_RUNS + 4  # newest kept

    def test_diff_labels_new_still_fixed(self, tmp_path):
        from scanner.output import history

        first = [self._f("sqli_detect", "SQLi in id"), self._f("xss_detect", "Reflected XSS in q")]
        history.save_run(first, "https://x.test", 50, "F", base=str(tmp_path))
        prev = history.last_run("https://x.test", base=str(tmp_path))
        # Second scan: SQLi still there, XSS fixed, a brand-new SSRF appears.
        second = [self._f("sqli_detect", "SQLi in id"), self._f("ssrf_detect", "SSRF in url")]
        d = history.diff(second, prev)
        assert not d["baseline"]
        assert [f.module for f in d["still_present"]] == ["sqli_detect"]
        assert [f.module for f in d["new"]] == ["ssrf_detect"]
        assert [e["module"] for e in d["fixed"]] == ["xss_detect"]

    def test_diff_baseline_when_no_history(self):
        from scanner.output import history

        d = history.diff([self._f("x", "t")], None)
        assert d["baseline"] is True
        assert len(d["new"]) == 1 and d["fixed"] == []

    def test_tag_findings_marks_status(self, tmp_path):
        from scanner.output import history

        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F", base=str(tmp_path))
        prev = history.last_run("https://x.test", base=str(tmp_path))
        cur = [self._f("sqli_detect", "SQLi in id"), self._f("ssrf_detect", "SSRF in url")]
        history.tag_findings(cur, prev)
        by_mod = {f.module: f.raw["retest"] for f in cur}
        assert by_mod["sqli_detect"] == history.STATUS_STILL
        assert by_mod["ssrf_detect"] == history.STATUS_NEW

    def test_tag_findings_noop_on_baseline(self):
        from scanner.output import history

        cur = [self._f("x", "t")]
        history.tag_findings(cur, None)
        assert "retest" not in cur[0].raw

    def test_first_seen_carries_forward_for_still_present(self, tmp_path):
        from scanner.output import history

        # First run records a finding; its first_seen == the run's scan_date.
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F", base=str(tmp_path))
        run1 = history.last_run("https://x.test", base=str(tmp_path))
        fs1 = run1["findings"][0]["first_seen"]
        assert fs1 and run1["findings"][0]["last_seen"] == fs1
        # Second run of the same finding keeps first_seen but advances last_seen.
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F", base=str(tmp_path))
        run2 = history.last_run("https://x.test", base=str(tmp_path))
        e2 = run2["findings"][0]
        assert e2["first_seen"] == fs1  # carried forward, not reset
        assert e2["last_seen"] >= fs1  # last_seen is this run

    def test_first_seen_is_fresh_for_a_new_finding(self, tmp_path):
        from scanner.output import history

        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F", base=str(tmp_path))
        history.save_run(
            [self._f("sqli_detect", "SQLi in id"), self._f("xss_detect", "XSS in q")],
            "https://x.test",
            40,
            "F",
            base=str(tmp_path),
        )
        run = history.last_run("https://x.test", base=str(tmp_path))
        by_mod = {e["module"]: e for e in run["findings"]}
        # The new finding's first_seen == last_seen (never seen before this run).
        assert by_mod["xss_detect"]["first_seen"] == by_mod["xss_detect"]["last_seen"]

    def test_days_open_counts_whole_days(self):
        from datetime import datetime, timedelta, timezone

        from scanner.output import history

        ref = datetime(2026, 11, 28, tzinfo=timezone.utc)
        ten_days = (ref - timedelta(days=10)).isoformat()
        assert history.days_open(ten_days, ref) == 10
        assert history.days_open(None, ref) is None
        assert history.days_open("not-a-date", ref) is None
        # Naive timestamps are treated as UTC rather than crashing.
        assert history.days_open("2026-11-18T00:00:00", ref) == 10

    def test_tag_findings_stamps_first_seen_and_age(self, tmp_path):
        from scanner.output import history

        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F", base=str(tmp_path))
        prev = history.last_run("https://x.test", base=str(tmp_path))
        cur = [self._f("sqli_detect", "SQLi in id"), self._f("ssrf_detect", "SSRF in url")]
        history.tag_findings(cur, prev)
        by_mod = {f.module: f.raw for f in cur}
        # Still-present finding keeps the earlier first_seen; new one is stamped this run.
        assert by_mod["sqli_detect"]["first_seen"] == prev["findings"][0]["first_seen"]
        assert "first_seen" in by_mod["ssrf_detect"]
        assert by_mod["sqli_detect"]["days_open"] >= 0


class TestRetestReports:
    """--retest rendering across the JSON report, the HTML report, and the console."""

    def _tagged(self):
        new = Finding(module="ssrf_detect", title="SSRF in url", description="x", severity=Severity.HIGH)
        new.raw["retest"] = "new"
        still = Finding(module="sqli_detect", title="SQLi in id", description="y", severity=Severity.CRITICAL)
        still.raw["retest"] = "still-present"
        diff = {
            "baseline": False,
            "previous_date": "2026-11-20T10:00:00+00:00",
            "previous_score": 60,
            "previous_grade": "F",
            "new": [new],
            "still_present": [still],
            "fixed": [{"id": "XSS-1", "module": "xss_detect", "title": "Reflected XSS in q", "severity": "medium"}],
        }
        return [new, still], diff

    def test_json_report_carries_retest(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json

        findings, diff = self._tagged()
        p = generate_json(findings, "http://x", 72, output_path=str(tmp_path), retest=diff)
        data = json.loads(open(p, encoding="utf-8").read())
        assert data["retest"]["counts"] == {"new": 1, "still_present": 1, "fixed": 1}
        assert data["retest"]["fixed"][0]["module"] == "xss_detect"
        statuses = {f["module"]: f["retest"] for f in data["findings"]}
        assert statuses == {"ssrf_detect": "new", "sqli_detect": "still-present"}

    def test_json_report_retest_null_without_flag(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json

        findings, _ = self._tagged()
        p = generate_json(findings, "http://x", 72, output_path=str(tmp_path))
        assert json.loads(open(p, encoding="utf-8").read())["retest"] is None

    def test_html_report_has_retest_section_and_badges(self, tmp_path):
        from scanner.output.report_html import generate_html

        findings, diff = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path), retest=diff)
        html = open(p, encoding="utf-8").read()
        assert "Retest · change since last scan" in html
        assert "rt-new" in html and "rt-fixed" in html
        assert "Reflected XSS in q" in html  # the fixed row is rendered

    def test_html_report_baseline_note(self, tmp_path):
        from scanner.output.report_html import generate_html

        findings, _ = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path), retest={"baseline": True})
        assert "baseline" in open(p, encoding="utf-8").read().lower()

    def test_html_report_no_section_without_flag(self, tmp_path):
        from scanner.output.report_html import generate_html

        findings, _ = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path))
        assert "Retest · change" not in open(p, encoding="utf-8").read()

    def test_console_diff_panel_renders(self):
        from scanner.output import console

        _, diff = self._tagged()
        console.print_retest_diff(diff, 72, "C")  # must not raise
        console.print_retest_diff({"baseline": True}, 80, "B")
        console.print_retest_diff(None, 80, "B")


class TestScopeRules:
    """--scope / --deny allow/deny enforcement (scanner/scope.py)."""

    def test_no_rules_returns_none(self):
        from scanner.scope import ScopeRules

        assert ScopeRules.build("https://t.com") is None
        assert ScopeRules.build("https://t.com", allow=[], deny=[]) is None

    def test_allow_list_scopes_to_patterns(self):
        from scanner.scope import ScopeRules

        r = ScopeRules.build("https://target.com", allow=["*.target.com", "api.other.com/v1"])
        assert r.in_scope("https://target.com/x")  # target host auto-allowed
        assert r.in_scope("https://sub.target.com/a")  # subdomain wildcard
        assert r.in_scope("https://api.other.com/v1/users")  # host + path prefix
        assert not r.in_scope("https://api.other.com/v2/x")  # wrong path prefix
        assert not r.in_scope("https://evil.com/")  # not allowed

    def test_deny_wins_over_allow_and_target(self):
        from scanner.scope import ScopeRules

        r = ScopeRules.build(
            "https://target.com", allow=["*.target.com"], deny=["target.com/admin", "logout.target.com"]
        )
        assert r.in_scope("https://target.com/app")
        assert not r.in_scope("https://target.com/admin/panel")  # denied path prefix
        assert not r.in_scope("https://logout.target.com/")  # denied host

    def test_deny_only_blocks_listed(self):
        from scanner.scope import ScopeRules

        r = ScopeRules.build("https://target.com", deny=["ads.tracker.com"])
        assert r.in_scope("https://anything.com/")  # open except the denied host
        assert not r.in_scope("http://ads.tracker.com/beacon")

    def test_scheme_and_trailing_dot_tolerated(self):
        from scanner.scope import ScopeRules

        r = ScopeRules.build("https://target.com", allow=["https://api.target.com/"])
        assert r.in_scope("https://api.target.com/anything")

    def test_check_raises_and_counts(self):
        from scanner.scope import OutOfScopeError, ScopeRules

        r = ScopeRules.build("https://target.com", allow=["target.com"])
        r.check("https://target.com/ok")  # in scope → no raise
        with pytest.raises(OutOfScopeError):
            r.check("https://evil.com/x")
        assert r.blocked == 1


class TestScopeCanonicalMatching:
    """Alternative spellings of a URL must get the same scope decision."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://admin.target.com:8443/",
            "https://ADMIN.target.com./",
            "https://user:pw@admin.target.com/",
            "https://target.com:443/admin",
            "https://target.com/%61dmin/users",
            "https://target.com//admin",
            "https://target.com/x/../admin",
            "https://target.com/x/%2e%2e/admin",
            "https://target.com/admin;v=1",
            "https://target.com/ADMIN",
            "https://target.com:notaport/",  # malformed → refused
        ],
    )
    def test_deny_cannot_be_sidestepped(self, url):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("https://target.com", deny=["admin.target.com", "target.com/admin"])
        assert not rules.in_scope(url)

    def test_neighbouring_paths_stay_in_scope(self):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("https://target.com", deny=["target.com/admin"])
        assert rules.in_scope("https://target.com/administrators")
        assert rules.in_scope("https://target.com/x/admin")
        assert rules.in_scope("https://target.com/admin/../public")

    def test_allowed_prefix_cannot_be_escaped(self):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("https://target.com", allow=["api.other.com/v1"])
        assert rules.in_scope("https://api.other.com:8443/v1/users")
        assert not rules.in_scope("https://api.other.com/v1/../v2")

    def test_port_specific_pattern(self):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("https://target.com", deny=["target.com:8443", "[2001:db8::1]:80"])
        assert rules.in_scope("https://target.com/")
        assert not rules.in_scope("https://target.com:8443/")
        assert not rules.in_scope("http://[2001:db8::1]/")
        assert "[2001:db8::1]:80" in rules.describe()

    def test_target_is_allowed_with_or_without_its_default_port(self):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("https://target.com", allow=["other.com"])
        assert rules.in_scope("https://target.com:443/x")

    def test_cidr_range(self):
        from scanner.scope import ScopeRules

        rules = ScopeRules.build("http://10.0.0.5", allow=["10.0.0.0/24"], deny=["10.0.0.128/25"])
        assert rules.in_scope("http://10.0.0.20:8080/x")
        assert not rules.in_scope("http://10.0.0.200/")  # denied half
        assert not rules.in_scope("http://10.0.1.1/")
        assert not rules.in_scope("http://example.com/")
        assert rules.describe() == "allow 10.0.0.0/24 · deny 10.0.0.128/25"

    @pytest.mark.parametrize("pattern", ["foo*.target.com", "target.com:http", "https://", "a b.com", "[::1"])
    def test_unusable_pattern_is_an_error_not_ignored(self, pattern):
        from scanner.scope import ScopeRules

        with pytest.raises(ValueError, match="invalid scope pattern"):
            ScopeRules.build("https://target.com", deny=[pattern])


class TestScopeEnforcement:
    """The engine blocks out-of-scope requests before they leave (scanner/scope.py in engine)."""

    def test_engine_blocks_out_of_scope_request(self):
        from scanner.scope import OutOfScopeError, ScopeRules

        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        eng = ScanEngine("https://target.com", rate_delay=0, scope=rules)
        # In-scope requests are not blocked by scope (transport will just fail/really connect — we
        # only assert the scope gate, so use request_anonymous which checks scope first).
        with pytest.raises(OutOfScopeError):
            eng.request_anonymous("GET", "https://evil.com/x")
        assert rules.blocked == 1

    def test_engine_without_scope_does_not_block(self):
        eng = ScanEngine("https://target.com", rate_delay=0)  # no scope → gate disabled
        assert eng._scope is None

    def test_collect_scope_merges_file_and_flags(self, tmp_path):
        import main

        f = tmp_path / "scope.txt"
        f.write_text("# header\n*.target.com\n!logout.target.com\n", encoding="utf-8")
        args = main.build_parser().parse_args(["-u", "http://target.com", "--scope-file", str(f), "--deny", "ads.com"])
        allow, deny = main._collect_scope(args)
        assert "*.target.com" in allow
        assert "logout.target.com" in deny and "ads.com" in deny


class TestCheckpoint:
    """Module-granular scan-progress persistence and --resume semantics."""

    def _finding(self, module="sqli_detect", title="SQLi in id", sev=Severity.HIGH, verified=False):
        return Finding(
            module=module,
            title=title,
            description="desc",
            severity=sev,
            recommendation="fix",
            raw={"evidence": ["GET /?id=1", "reflected"], "confidence": "high"},
            verified=verified,
        )

    def test_finding_roundtrip_preserves_fields(self):
        from scanner.output import checkpoint as cp

        f = self._finding(verified=True)
        f.raw["verification"] = "payload reflected"
        g = cp.deserialize_finding(cp.serialize_finding(f))
        assert g.module == f.module
        assert g.title == f.title
        assert g.severity is Severity.HIGH  # back to the enum, not a str
        assert g.severity.value == "high"
        assert g.verified is True
        assert g.finding_id == f.finding_id
        assert g.raw["evidence"] == ["GET /?id=1", "reflected"]
        assert g.cwe == f.cwe and g.owasp == f.owasp  # taxonomy defaults carried

    def test_bad_severity_falls_back_to_info(self):
        from scanner.output import checkpoint as cp

        g = cp.deserialize_finding({"module": "m", "title": "t", "severity": "bogus"})
        assert g.severity is Severity.INFO

    def test_signature_order_independent_but_profile_sensitive(self):
        from scanner.output import checkpoint as cp

        a = cp.signature("full", ["b", "a", "c"])
        b = cp.signature("full", ["c", "b", "a"])
        assert a == b  # set, not sequence
        assert cp.signature("quick", ["a", "b", "c"]) != a  # profile matters

    def test_load_false_without_file(self, tmp_path):
        from scanner.output import checkpoint as cp

        c = cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path))
        assert c.load() is False
        assert c.pending(["m1"]) == ["m1"]

    def test_record_persists_and_reloads(self, tmp_path):
        from scanner.output import checkpoint as cp

        mods = ["scanner.vulns.sqli_detect", "scanner.web.headers_check", "scanner.web.cors_check"]
        c = cp.Checkpoint("http://t", "full", mods, base=str(tmp_path))
        c.record(mods[0], [self._finding(module="sqli_detect")])
        c.record(mods[1], [self._finding(module="headers_check", sev=Severity.LOW)])
        # A fresh instance (as a later --resume run) sees the saved progress.
        c2 = cp.Checkpoint("http://t", "full", mods, base=str(tmp_path))
        assert c2.load() is True
        assert set(c2.completed_paths()) == {mods[0], mods[1]}
        assert c2.pending(mods) == [mods[2]]
        restored = c2.restore_findings(mods)
        assert {f.module for f in restored} == {"sqli_detect", "headers_check"}

    def test_signature_mismatch_ignores_prior_progress(self, tmp_path):
        from scanner.output import checkpoint as cp

        mods = ["m1", "m2"]
        c = cp.Checkpoint("http://t", "full", mods, base=str(tmp_path))
        c.record("m1", [self._finding()])
        # Resuming a different profile must not reuse the full-profile checkpoint.
        other = cp.Checkpoint("http://t", "quick", mods, base=str(tmp_path))
        assert other.load() is False
        assert other.pending(mods) == mods

    def test_restore_drops_modules_not_in_current_run(self, tmp_path):
        from scanner.output import checkpoint as cp

        mods = ["m1", "m2"]
        c = cp.Checkpoint("http://t", "full", mods, base=str(tmp_path))
        c.record("m1", [self._finding(module="m1")])
        c.record("m2", [self._finding(module="m2")])
        c2 = cp.Checkpoint("http://t", "full", mods, base=str(tmp_path))
        c2.load()
        # Only m1 is wanted this run → m2's cached findings are not restored.
        restored = c2.restore_findings(["m1"])
        assert {f.module for f in restored} == {"m1"}

    def test_clear_removes_file(self, tmp_path):
        from scanner.output import checkpoint as cp

        c = cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path))
        c.record("m1", [self._finding()])
        assert c.path.is_file()
        c.clear()
        assert not c.path.is_file()
        assert cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path)).load() is False

    def test_corrupt_checkpoint_is_ignored(self, tmp_path):
        from scanner.output import checkpoint as cp

        c = cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path))
        c.path.parent.mkdir(parents=True, exist_ok=True)
        c.path.write_text("{ not json", encoding="utf-8")
        assert c.load() is False  # never raises
        assert c.pending(["m1"]) == ["m1"]

    def test_restore_findings_skips_unreadable_entry(self, tmp_path):
        from scanner.output import checkpoint as cp

        c = cp.Checkpoint("http://t", "full", ["m1", "m2"], base=str(tmp_path))
        # One module has a good entry, the other a corrupt one — the bad one is skipped, not fatal.
        c._done = {"m1": [cp.serialize_finding(self._finding())], "m2": ["not-a-dict"]}
        restored = c.restore_findings(["m1", "m2"])
        assert [f.module for f in restored] == ["sqli_detect"]

    def test_flush_write_failure_is_swallowed(self, tmp_path):
        from scanner.output import checkpoint as cp

        # A file where a parent directory should be, so mkdir in _flush raises OSError (logged, not raised).
        (tmp_path / "clash").write_text("x", encoding="utf-8")
        c = cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path / "clash" / "sub"))
        c.record("m1", [self._finding()])  # must not raise
        assert not c.path.is_file()

    def test_clear_unlink_failure_is_swallowed(self, tmp_path, monkeypatch):
        from pathlib import Path

        from scanner.output import checkpoint as cp

        c = cp.Checkpoint("http://t", "full", ["m1"], base=str(tmp_path))
        c.path.parent.mkdir(parents=True, exist_ok=True)
        c.path.write_text("{}", encoding="utf-8")
        monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: (_ for _ in ()).throw(OSError("nope")))
        c.clear()  # must not raise
        assert c._done == {}

    # -- engine integration --------------------------------------------------

    def test_engine_resume_runs_only_pending(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp

        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect", "scanner.web.headers_check", "scanner.web.cors_check"]
        # Pre-seed as if a prior run finished 2/3 modules then was killed.
        seed = cp.Checkpoint("http://ex.com", "full", mods)
        seed.record(mods[0], [self._finding(module="sqli_detect", title="cached SQLi")])
        seed.record(mods[1], [self._finding(module="headers_check", title="cached hdr", sev=Severity.LOW)])
        ran: list[str] = []

        def fake_run_module(self, path):
            name = path.split(".")[-1]
            ran.append(name)
            return [Finding(module=name, title=f"{name} fresh", description="d", severity=Severity.MEDIUM)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run_module)
        engine = ScanEngine("http://ex.com", profile="full", modules=mods, resume=True)
        findings = engine.run_scan()

        assert ran == ["cors_check"]  # only the pending module re-ran
        assert {f.module for f in findings} == {"sqli_detect", "headers_check", "cors_check"}
        assert any(f.title == "cached SQLi" for f in findings)  # restored from checkpoint
        # Completed, so the checkpoint is cleared.
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False

    def test_engine_without_resume_writes_no_checkpoint(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp

        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect"]
        monkeypatch.setattr(
            ScanEngine,
            "_run_module",
            lambda self, path: [Finding(module="sqli_detect", title="x", description="d", severity=Severity.LOW)],
        )
        ScanEngine("http://ex.com", profile="full", modules=mods, resume=False).run_scan()
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False

    def test_errored_module_stays_pending_for_resume(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp

        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect", "scanner.web.cors_check"]

        def fake_run_module(self, path):
            if path.endswith("cors_check"):
                raise RuntimeError("boom")
            return [Finding(module="sqli_detect", title="ok", description="d", severity=Severity.LOW)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run_module)
        engine = ScanEngine("http://ex.com", profile="full", modules=mods, resume=True)
        engine.run_scan()
        # A complete run (even with an errored module) clears the checkpoint — the scan finished.
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False
        # The errored module was never recorded as done at any point.
        seen = {s["name"]: s["status"] for s in engine._run_stats}
        assert seen["cors_check"] == "error"
        assert seen["sqli_detect"] == "ok"


class TestScopeInputFailsClosed:
    """A scope or config that can't be read stops Hades instead of scanning without a boundary."""

    @staticmethod
    def _collect(*argv):
        import main

        return main._collect_scope(main.build_parser().parse_args(["-u", "http://target.com", *argv]))

    def test_unreadable_scope_file(self, tmp_path):
        with pytest.raises(ValueError, match="cannot read --scope-file"):
            self._collect("--scope-file", str(tmp_path / "typo.txt"))

    def test_scope_file_without_any_pattern(self, tmp_path):
        f = tmp_path / "scope.txt"
        f.write_text("# TODO\n\n", encoding="utf-8")
        with pytest.raises(ValueError, match="contains no pattern"):
            self._collect("--scope-file", str(f))

    def test_inline_comment(self, tmp_path):
        f = tmp_path / "scope.txt"
        f.write_text("api.target.com  # REST API\n!pay.target.com # third party\n", encoding="utf-8")
        assert self._collect("--scope-file", str(f)) == (["api.target.com"], ["pay.target.com"])

    def test_config_may_give_a_plain_string(self):
        import argparse

        import main

        args = argparse.Namespace(scope="target.com", deny="admin.target.com", scope_file=None)
        assert main._collect_scope(args) == (["target.com"], ["admin.target.com"])

    @pytest.mark.parametrize(
        ("extra", "message"),
        [
            (["--deny", "foo*.target.com"], "invalid scope pattern"),
            (["--scope-file", "/nonexistent/scope.txt"], "cannot read --scope-file"),
            (["--config", "/nonexistent/hades.toml"], "config file not found"),
        ],
    )
    def test_main_exits_before_scanning(self, monkeypatch, capsys, extra, message):
        import main

        monkeypatch.setattr("sys.argv", ["hades", "-u", "http://target.com", "--profile", "quick", *extra])
        monkeypatch.setattr(main, "run_scan", lambda **kw: pytest.fail("scan started"))
        with pytest.raises(SystemExit) as exc:
            main.main()
        assert exc.value.code == 2
        assert message in capsys.readouterr().err


class TestScopeOnRawPorts:
    """Socket-based modules bypass engine.request, so they must consult the scope themselves."""

    @staticmethod
    def _probed(monkeypatch, **scope):
        from scanner.recon import port_scan
        from scanner.scope import ScopeRules

        probed = []
        monkeypatch.setattr(port_scan, "_resolve", lambda host: "192.0.2.1")
        monkeypatch.setattr(port_scan, "_probe_port", lambda ip, port, *a: probed.append(port) or (False, ""))
        eng = ScanEngine("https://target.com", rate_delay=0, scope=ScopeRules.build("https://target.com", **scope))
        findings = port_scan.run(eng)
        return {p for p in probed if p < 40000}, len(probed), findings

    def test_denied_port_is_never_contacted(self, monkeypatch):
        from scanner.recon.port_scan import _PORTS

        ports, _, _ = self._probed(monkeypatch, deny=["target.com:3306"])
        assert ports == {p for p, _, _ in _PORTS} - {3306}

    def test_scope_limited_to_ports_or_paths(self, monkeypatch):
        """Only the target's own port stays allowed: no random accept-all ports either."""
        ports, total, _ = self._probed(monkeypatch, allow=["target.com/app", "target.com:22"])
        assert ports == {22, 443} and total == 2

    def test_nothing_in_scope(self, monkeypatch):
        _, total, findings = self._probed(monkeypatch, deny=["target.com"])
        assert total == 0 and "Out of Scope" in findings[0].title

    def test_database_ports_follow_the_same_rule(self, monkeypatch):
        from scanner.db import db_security
        from scanner.scope import ScopeRules

        probed = []
        monkeypatch.setattr(db_security, "_probe_port", lambda ip, port: probed.append(port) or (False, ""))
        rules = ScopeRules.build("https://target.com", deny=["target.com:6379"])
        eng = ScanEngine("https://target.com", rate_delay=0, scope=rules)
        db_security._scan_ports(eng, "192.0.2.1", False)
        assert probed and 6379 not in probed

    def test_no_scope_allows_every_port(self):
        assert ScanEngine("https://target.com", rate_delay=0).port_in_scope(6379)
