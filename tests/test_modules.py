"""
WebScan unit tests.

All HTTP is intercepted via MockTransport — no real network calls are made.
Run with:  pytest tests/test_modules.py -v
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

# Ensure `import scanner.*` and `import config` resolve from webscan/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.engine import Finding, ScanEngine, Severity
from scanner.output.scorer import calculate_score

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class MockTransport(httpx.BaseTransport):
    """Routes requests to a URL-keyed response dict."""

    def __init__(
        self,
        responses: dict[str, httpx.Response],
        default_status: int = 404,
    ) -> None:
        self._responses = responses
        self._default = default_status

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        # Exact match
        if url in self._responses:
            return self._responses[url]
        # Prefix match (catches injected query strings that share a base path)
        for key, resp in self._responses.items():
            if url.startswith(key):
                return resp
        return httpx.Response(self._default, text="")


def _make_finding(severity: Severity, module: str = "test", **raw) -> Finding:
    return Finding(
        module=module,
        title="Test finding",
        description="",
        severity=severity,
        raw=raw,
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def base_url() -> str:
    return "https://example.com"


@pytest.fixture(autouse=True)
def _no_real_browser(monkeypatch):
    """Safety net: unit tests must never launch a real headless browser (or trigger a Chromium
    install). Stub xss_detect's optional DOM/stored-XSS browser pass off by default — every test that
    drives xss_detect.run over a form would otherwise reach it. Tests that exercise the pure browser
    helpers call monkeypatch.undo() or re-patch as needed."""
    from scanner.vulns import dom_xss
    monkeypatch.setattr(dom_xss, "candidates", lambda engine: [])
    monkeypatch.setattr(dom_xss, "verify", lambda engine, pages, params=None: [])


@pytest.fixture
def engine_factory(base_url: str):
    """
    Returns a factory: call it with a {url: Response} dict to get a
    ScanEngine whose HTTP client is fully mocked.
    """
    def _factory(responses: dict[str, httpx.Response]) -> ScanEngine:
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(
            transport=MockTransport(responses),
            follow_redirects=True,
            verify=False,
        )
        return eng

    return _factory


# ---------------------------------------------------------------------------
# Finding taxonomy / framework-mapping tests (Axe 1)
# ---------------------------------------------------------------------------

class TestFindingTaxonomy:
    def test_autopopulates_framework_tags(self):
        f = Finding(module="sqli_detect", title="SQL Injection in 'id'",
                    description="", severity=Severity.CRITICAL)
        assert f.cwe == "CWE-89"
        assert f.owasp.startswith("A03:2021")
        assert "T1190" in f.mitre
        assert f.cvss == 9.8
        assert f.finding_id.startswith("SQLI-")

    def test_info_finding_has_no_cvss(self):
        f = Finding(module="basic_info", title="IP Address",
                    description="", severity=Severity.INFO)
        assert f.cvss is None

    def test_finding_id_is_stable_per_module_and_title(self):
        a = Finding(module="x", title="same title", description="d1", severity=Severity.LOW)
        b = Finding(module="x", title="same title", description="d2", severity=Severity.HIGH)
        c = Finding(module="x", title="other title", description="d1", severity=Severity.LOW)
        assert a.finding_id == b.finding_id      # ID ignores description/severity
        assert a.finding_id != c.finding_id      # ID changes with the title

    def test_explicit_values_are_not_overridden(self):
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.HIGH,
                    cwe="CWE-999", cvss=1.0, mitre=["T9999"], finding_id="CUSTOM-1")
        assert f.cwe == "CWE-999"
        assert f.cvss == 1.0
        assert f.mitre == ["T9999"]
        assert f.finding_id == "CUSTOM-1"

    def test_mitre_derived_from_raw_attack(self):
        # db_security stores its per-category ATT&CK technique in raw["attack"].
        f = Finding(module="db_security", title="Redis unauth", description="",
                    severity=Severity.CRITICAL,
                    raw={"attack": "T1190 Exploit Public-Facing Application"})
        assert "T1190" in f.mitre

    # ── Taxonomy well-formedness contract (guards future module additions) ──
    def test_every_taxonomy_entry_is_well_formed(self):
        """A typo in a CWE / OWASP / MITRE tag silently ships a wrong framework label on every finding
        of that module. Lock the shapes so a bad entry fails CI instead."""
        import re as _re

        import config
        cwe_re = _re.compile(r"^CWE-\d+$")
        owasp_re = _re.compile(r"^(?:A\d{2}:2021|LLM\d{2}:2025) .+")
        mitre_re = _re.compile(r"^(?:T\d{4}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?)$")
        for module, tax in config.FINDING_TAXONOMY.items():
            cwe = str(tax.get("cwe", ""))
            if cwe:
                assert cwe_re.match(cwe), f"{module}: malformed CWE {cwe!r}"
            owasp = str(tax.get("owasp", ""))
            assert owasp and owasp_re.match(owasp), f"{module}: malformed OWASP {owasp!r}"
            for mid in tax.get("mitre", []):
                assert mitre_re.match(str(mid)), f"{module}: malformed MITRE id {mid!r}"

    def test_full_profile_has_no_duplicate_module(self):
        """The same scan module listed twice in a profile would run (and report) twice."""
        import config
        for profile, modules in config.PROFILE_MODULES.items():
            leaves = [m.rsplit(".", 1)[1] for m in modules]
            dups = {m for m in leaves if leaves.count(m) > 1}
            assert not dups, f"profile {profile!r} lists duplicate module(s): {dups}"

    def test_poc_backfilled_from_proof_url(self):
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.CRITICAL,
                    raw={"proof_url": "https://t/?id=1'"})
        assert f.poc.startswith("curl ")
        assert "id=1" in f.poc

    def test_redteam_tools_filled_by_module(self):
        f = Finding(module="dir_scan", title="Found /admin", description="", severity=Severity.MEDIUM)
        assert "gobuster" in f.redteam_tools and "feroxbuster" in f.redteam_tools

    def test_redteam_tools_skipped_for_info(self):
        f = Finding(module="sqli_detect", title="no SQLi", description="", severity=Severity.INFO)
        assert f.redteam_tools == []

    def test_redteam_tools_by_db_category(self):
        f = Finding(module="db_security", title="Redis unauth", description="", severity=Severity.CRITICAL,
                    raw={"db_category": "unauth"})
        assert "crackmapexec" in f.redteam_tools

    def test_redteam_tools_not_overridden(self):
        f = Finding(module="dir_scan", title="t", description="", severity=Severity.LOW,
                    redteam_tools=["custom-tool"])
        assert f.redteam_tools == ["custom-tool"]


# ---------------------------------------------------------------------------
# Findings verification status tests
# ---------------------------------------------------------------------------

class TestVerificationStatus:
    def test_defaults_to_unverified(self):
        f = Finding(module="headers_check", title="Missing HSTS", description="", severity=Severity.LOW)
        assert f.verified is False
        assert f.verification == ""
        assert f.raw["verified"] is False

    def test_verified_from_raw(self):
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.CRITICAL,
                    raw={"verified": True, "verification": "boolean split observed"})
        assert f.verified is True
        assert f.verification == "boolean split observed"

    def test_verified_flag_gets_default_note(self):
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.CRITICAL,
                    raw={"verified": True})
        assert f.verified is True
        assert "evidence" in f.verification       # default note points at the stored evidence

    def test_explicit_fields_sync_into_raw(self):
        f = Finding(module="xss_detect", title="t", description="", severity=Severity.HIGH,
                    verified=True, verification="payload reflected unencoded")
        assert f.raw["verified"] is True
        assert f.raw["verification"] == "payload reflected unencoded"

    def test_json_report_exposes_verification(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        f = Finding(module="sqli_detect", title="SQLi", description="", severity=Severity.CRITICAL,
                    raw={"verified": True, "verification": "true/false pages differ"})
        path = generate_json([f], "http://t", 10, output_path=str(tmp_path))
        data = json.loads(open(path).read())
        finding = data["findings"][0]
        assert finding["verified"] is True
        assert finding["verification"] == "true/false pages differ"

    def test_html_report_renders_badge_only_when_verified(self, tmp_path):
        from scanner.output.report_html import generate_html
        verified = Finding(module="sqli_detect", title="SQLi", description="d", severity=Severity.CRITICAL,
                           raw={"verified": True, "verification": "boolean split"})
        unverified = Finding(module="headers_check", title="Missing HSTS", description="d",
                             severity=Severity.LOW)
        html = open(generate_html([verified], "http://t", 10, output_path=str(tmp_path))).read()
        assert '<span class="v-badge"' in html and "boolean split" in html
        html2 = open(generate_html([unverified], "http://t", 90, output_path=str(tmp_path))).read()
        assert '<span class="v-badge"' not in html2    # CSS defines .v-badge; no span is rendered

    def test_console_shows_verified_marker(self):
        import io

        from rich.console import Console

        from scanner.output import console as con
        saved = con.console
        con.console = Console(file=io.StringIO(), width=160, force_terminal=False)
        try:
            f = Finding(module="sqli_detect", title="SQL Injection", description="desc",
                        severity=Severity.CRITICAL,
                        raw={"verified": True, "verification": "true/false differ"})
            con.print_findings([f], "http://t")
            out = con.console.file.getvalue()
        finally:
            con.console = saved
        assert "verified" in out

    def test_ssti_finding_is_verified(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssti_detect import _PROBES, _PRODUCT, _PRODUCT2, _test
        payload = _PROBES[0][0]
        confirm = payload.replace("9787*7919", "8209*7883")

        # A real engine evaluates both the primary and the confirmation expression.
        def _inject(p):
            if p == payload:
                return _resp(str(_PRODUCT))
            if p == confirm:
                return _resp(str(_PRODUCT2))
            return _resp("q")
        inj = Injector(label="URL parameter 'q'", param="q", inject=_inject,
                       proof=lambda p: "https://t/?q=" + p, url="https://t/?q=1")
        f = _test(inj)
        assert f is not None and f.verified is True
        assert "evaluated" in f.verification

    def test_command_injection_output_based_is_verified(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.command_injection import _OUTPUT_PAYLOADS, _test
        payload = _OUTPUT_PAYLOADS[0]
        inj = Injector(label="URL parameter 'cmd'", param="cmd",
                       inject=lambda p: _resp("uid=0(root) gid=0(root)" if p == payload else "x"),
                       proof=lambda p: "https://t/?cmd=" + p, url="https://t/?cmd=1")
        f = _test(MagicMock(), inj, allow_time=False)
        assert f is not None and f.verified is True
        assert "output" in f.verification

    def test_ssrf_inband_finding_is_verified(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _PAYLOADS, _test
        aws_payload = _PAYLOADS[0][0]
        inj = Injector(label="URL parameter 'url'", param="url",
                       inject=lambda p: _resp(_REAL_AWS_META if p == aws_payload else "", 200),
                       proof=lambda p: "https://t/?url=" + p, url="https://t/?url=1")
        f = _test(inj)
        assert f is not None and f.verified is True


# ---------------------------------------------------------------------------
# Coverage ledger tests
# ---------------------------------------------------------------------------

class TestPythonCompat:
    def test_no_backslash_in_fstring_expressions(self):
        # A backslash inside an f-string *expression* is a SyntaxError on Python 3.10/3.11 (only
        # PEP 701 / 3.12 relaxed it). The project targets 3.10+, so guard against it here — it is
        # invisible to a 3.12-only parse. Mirrors the CI matrix.
        import ast
        import pathlib
        root = pathlib.Path(__file__).resolve().parent.parent
        offenders = []
        for p in root.rglob("*.py"):
            if ".git" in p.parts:
                continue
            src = p.read_text(encoding="utf-8")
            try:
                tree = ast.parse(src)
            except SyntaxError as exc:            # pragma: no cover - reported as an offender
                offenders.append(f"{p}: {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.FormattedValue):
                    seg = ast.get_source_segment(src, node.value)
                    if seg and "\\" in seg:
                        offenders.append(f"{p}:{node.value.lineno}: {seg[:60]}")
        assert not offenders, "backslash in f-string expression (breaks Python 3.10/3.11): " + \
            "; ".join(offenders)


class TestSarifExport:
    def _findings(self):
        return [
            Finding("sqli_detect", "SQLi", "Boolean-based injection", Severity.CRITICAL,
                    recommendation="Use parameterised queries.",
                    raw={"verified": True, "evidence": ["GET /?id=1 -> 200"],
                         "proof_url": "http://t/?id=1", "confidence": "high"}),
            Finding("headers_check", "Missing HSTS", "desc", Severity.MEDIUM),
            Finding("basic_info", "IP Address", "desc", Severity.INFO),
        ]

    def test_schema_and_structure(self):
        from scanner.output.report_sarif import build_sarif
        doc = build_sarif(self._findings(), "http://t")
        assert doc["version"] == "2.1.0"
        assert doc["$schema"].endswith("sarif-2.1.0.json")
        run = doc["runs"][0]
        assert run["tool"]["driver"]["name"] == "Hades"
        assert len(run["results"]) == 3
        assert len(run["tool"]["driver"]["rules"]) == 3   # one rule per distinct finding

    def test_level_mapping(self):
        from scanner.output.report_sarif import build_sarif
        run = build_sarif(self._findings(), "http://t")["runs"][0]
        levels = [r["level"] for r in run["results"]]
        assert levels == ["error", "warning", "note"]     # critical→error, medium→warning, info→note

    def test_security_severity_and_tags(self):
        from scanner.output.report_sarif import build_sarif
        run = build_sarif(self._findings(), "http://t")["runs"][0]
        sqli_rule = run["tool"]["driver"]["rules"][0]
        assert sqli_rule["properties"]["security-severity"] == "9.8"
        assert any(t.startswith("CWE-") for t in sqli_rule["properties"]["tags"])

    def test_result_carries_evidence_and_fingerprint(self):
        from scanner.output.report_sarif import build_sarif
        run = build_sarif(self._findings(), "http://t")["runs"][0]
        sqli = run["results"][0]
        assert "Evidence:" in sqli["message"]["text"]
        assert sqli["partialFingerprints"]["hadesFindingId"]
        assert sqli["properties"]["verified"] is True
        assert sqli["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://t/?id=1"

    def test_rules_deduped_by_finding_type(self):
        from scanner.output.report_sarif import build_sarif
        two = [
            Finding("headers_check", "Missing HSTS", "d", Severity.MEDIUM),
            Finding("headers_check", "Missing HSTS", "d", Severity.MEDIUM),
        ]
        run = build_sarif(two, "http://t")["runs"][0]
        assert len(run["results"]) == 2 and len(run["tool"]["driver"]["rules"]) == 1

    def test_generate_writes_valid_json(self, tmp_path):
        import json

        from scanner.output.report_sarif import generate_sarif
        path = generate_sarif(self._findings(), "http://t", output_path=str(tmp_path))
        assert path and path.endswith(".sarif")
        json.loads(open(path).read())   # must be valid JSON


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
        rl.back_off(); rl.back_off()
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
        assert waited >= 0.9           # at least the base per-lane delay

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
            resp = httpx.Response(429, headers={"retry-after": "0"},
                                  request=httpx.Request("GET", "http://127.0.0.1:1/"))
            eng._client.request.return_value = resp
            eng.request("GET", "http://127.0.0.1:1/")
            assert eng._rate_limiter.penalty > 1.0      # 429 throttled the limiter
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
        return ["scanner.web.headers_check", "scanner.vulns.sqli_detect",
                "scanner.vulns.xss_detect", "scanner.web.dir_scan"]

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
        findings = [Finding("sqli_detect", "SQL Injection Scan Skipped (Safe Mode)", "",
                            Severity.INFO)]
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
        assert "cors_check" in cov["modules"]["not_run"]    # a catalog module we did not attempt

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
        assert cov["surface"]["params"] == 4       # id, cat, user, pass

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
        html = open(generate_html([f], "http://t", 40, output_path=str(tmp_path), coverage=cov)).read()
        assert ">Coverage<" in html and "cov-grid" in html
        assert "cs-errored" in html          # xss error surfaced in the attention table

    def test_html_section_absent_without_coverage(self, tmp_path):
        from scanner.output.report_html import generate_html
        f = Finding("sqli_detect", "SQLi", "d", Severity.CRITICAL)
        html = open(generate_html([f], "http://t", 40, output_path=str(tmp_path))).read()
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


# ---------------------------------------------------------------------------
# Skills-library enrichment tests (Axe 2)
# ---------------------------------------------------------------------------

@pytest.fixture
def fake_skills_repo(tmp_path, monkeypatch):
    """Build a minimal skills library on disk and point skills_kb at it."""
    import json as _json

    from scanner.intel import skills_kb

    repo = tmp_path / "skills-lib"
    (repo / "skills").mkdir(parents=True)

    def _add(name: str, mitre: list[str], tags: list[str]) -> None:
        d = repo / "skills" / name
        d.mkdir()
        fm = "---\nname: {n}\ntags:\n{t}\nmitre_attack:\n{m}\n---\n# {n}\n".format(
            n=name,
            t="\n".join(f"- {x}" for x in tags),
            m="\n".join(f"- {x}" for x in mitre),
        )
        (d / "SKILL.md").write_text(fm, encoding="utf-8")

    _add("exploiting-sql-injection-vulnerabilities", ["T1190", "T1078"], ["SQL-injection", "OWASP-A03"])
    _add("exploiting-sql-injection-with-sqlmap", ["T1190"], ["sqlmap"])
    _add("performing-second-order-sql-injection", ["T1190"], ["second-order"])
    _add("exploiting-nosql-injection-vulnerabilities", ["T1190"], ["NoSQL"])

    index = {"skills": [
        {"name": p.name, "description": f"Test skill {p.name}", "path": f"skills/{p.name}"}
        for p in sorted((repo / "skills").iterdir())
    ]}
    (repo / "index.json").write_text(_json.dumps(index), encoding="utf-8")

    monkeypatch.setenv("HADES_SKILLS_PATH", str(repo))
    for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
               skills_kb._skill_detail, skills_kb._skill_meta):
        fn.cache_clear()
    yield repo
    for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
               skills_kb._skill_detail, skills_kb._skill_meta):
        fn.cache_clear()


class TestSkillsEnrichment:
    def test_curated_module_match(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich
        f = Finding(module="sqli_detect", title="SQLi in id", description="", severity=Severity.CRITICAL)
        assert enrich([f]) == 1
        names = [s["name"] for s in f.skill_refs]
        assert "exploiting-sql-injection-vulnerabilities" in names
        assert "T1190" in f.skill_refs[0]["mitre"]   # parsed from SKILL.md frontmatter

    def test_db_category_routing(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich
        f = Finding(module="db_security", title="NoSQL bypass", description="",
                    severity=Severity.CRITICAL, raw={"db_category": "nosql"})
        enrich([f])
        assert [s["name"] for s in f.skill_refs] == ["exploiting-nosql-injection-vulnerabilities"]

    def test_info_module_not_enriched(self, fake_skills_repo):
        from scanner.intel.skills_kb import enrich
        f = Finding(module="basic_info", title="IP Address", description="", severity=Severity.INFO)
        enrich([f])
        assert f.skill_refs == []

    def test_info_severity_not_enriched(self, fake_skills_repo):
        # An INFO finding from an offensive module (e.g. "no SQLi found") gets no playbook.
        from scanner.intel.skills_kb import enrich
        f = Finding(module="sqli_detect", title="SQLi testing complete — none found",
                    description="", severity=Severity.INFO)
        enrich([f])
        assert f.skill_refs == []

    def test_graceful_noop_when_repo_and_bundle_absent(self, tmp_path, monkeypatch):
        from scanner.intel import skills_kb
        # Neutralise the env override, the on-disk candidate paths, AND the bundled JSON,
        # so nothing is discovered at all.
        monkeypatch.setenv("HADES_SKILLS_PATH", str(tmp_path / "does-not-exist"))
        monkeypatch.setattr(skills_kb, "SKILLS_REPO_CANDIDATES", [])
        monkeypatch.setattr(skills_kb, "_load_bundle", lambda: {})
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
                   skills_kb._skill_detail, skills_kb._skill_meta):
            fn.cache_clear()
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.HIGH)
        assert skills_kb.enrich([f]) == 0
        assert f.skill_refs == []
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
                   skills_kb._skill_detail, skills_kb._skill_meta):
            fn.cache_clear()

    def test_bundle_fallback_when_repo_absent(self, tmp_path, monkeypatch):
        """No external library, but the shipped bundle still resolves playbooks (GitHub links)."""
        from scanner.intel import skills_kb
        monkeypatch.setenv("HADES_SKILLS_PATH", str(tmp_path / "nope"))
        monkeypatch.setattr(skills_kb, "SKILLS_REPO_CANDIDATES", [])
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
                   skills_kb._skill_detail, skills_kb._load_bundle, skills_kb._skill_meta):
            fn.cache_clear()
        f = Finding(module="sqli_detect", title="SQLi", description="", severity=Severity.CRITICAL)
        assert skills_kb.enrich([f]) == 1                       # works via the bundle
        ref = f.skill_refs[0]
        assert ref["name"] == "exploiting-sql-injection-vulnerabilities"
        assert ref["href"].startswith("https://github.com/")   # links upstream, not a local file
        for fn in (skills_kb.find_skills_repo, skills_kb._load_index,
                   skills_kb._skill_detail, skills_kb._load_bundle):
            fn.cache_clear()


class TestPlaybookQuality:
    @staticmethod
    def _bundle():
        import json
        from pathlib import Path
        p = Path(__file__).resolve().parent.parent / "scanner" / "intel" / "playbooks.json"
        return json.loads(p.read_text(encoding="utf-8"))

    def test_descriptions_are_complete_and_engaging(self):
        """The playbook teasers actually shown next to findings (curated offensive + remediation
        maps) must each be a complete, non-truncated sentence. The wider 754-skill bundle is a
        reference catalogue and is not held to this editorial bar."""
        import config
        by_name = {s["name"]: s for s in self._bundle()}
        surfaced: set[str] = set()
        for mapping in (config.MODULE_SKILL_MAP, config.DB_CATEGORY_SKILL_MAP,
                        config.MODULE_REMEDIATION_MAP):
            for names in mapping.values():
                surfaced.update(names)
        dangling = {"to", "using", "that", "by", "where", "including", "and", "the", "with",
                    "for", "of", "a", "in", "on", "from", "as"}
        for name in sorted(surfaced):
            assert name in by_name, f"{name}: surfaced playbook missing from bundle"
            d = by_name[name]["description"].strip()
            assert d.endswith("."), f"{name}: description not a full sentence"
            assert len(d) >= 40, f"{name}: description too short"
            assert d.rstrip(".").split()[-1].lower() not in dangling, f"{name}: truncated"

    def test_mapped_skills_all_resolve_in_bundle(self):
        import config
        names = {s["name"] for s in self._bundle()}
        mapped = set()
        for v in config.MODULE_SKILL_MAP.values():
            mapped |= set(v)
        for v in config.DB_CATEGORY_SKILL_MAP.values():
            mapped |= set(v)
        assert mapped <= names, f"mapped but missing from bundle: {sorted(mapped - names)}"

    def test_no_defensive_playbook_attached_to_findings(self):
        """Offensive findings must never link a pure blue-team (remediation/hardening) playbook."""
        import config
        mapped = set()
        for v in config.MODULE_SKILL_MAP.values():
            mapped |= set(v)
        for v in config.DB_CATEGORY_SKILL_MAP.values():
            mapped |= set(v)
        assert "implementing-llm-guardrails-for-security" not in mapped
        assert "analyzing-cloud-storage-access-patterns" not in mapped
        for name in mapped:
            assert not name.startswith(("remediating-", "implementing-", "hardening-",
                                        "deploying-", "building-")), f"defensive playbook mapped: {name}"


# ---------------------------------------------------------------------------
# AI / LLM recon tests (Axe 4)
# ---------------------------------------------------------------------------

class _FakeCrawlEngine:
    def __init__(self, pages: dict[str, str]) -> None:
        from scanner.crawler import CrawlResult
        self.url = "https://t"
        self._cr = CrawlResult(pages=pages)
    def get_crawl(self):
        return self._cr


class TestLLMRecon:
    def test_exposed_anthropic_key(self):
        from scanner.ai import llm_recon
        eng = _FakeCrawlEngine({"https://t/app.js": "const K='sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX';"})
        fs = llm_recon._check_exposed_keys(eng)
        assert fs and fs[0].raw["provider"] == "Anthropic"
        assert fs[0].severity is Severity.CRITICAL
        assert fs[0].owasp.startswith("LLM02:2025")
        assert "T1552.001" in fs[0].mitre

    def test_sdk_signature_detected(self):
        from scanner.ai import llm_recon
        eng = _FakeCrawlEngine({"https://t/": "<script src='https://api.openai.com/v1/x'></script>"})
        fs = llm_recon._check_sdk_signatures(eng)
        assert fs and "OpenAI" in fs[0].raw["providers"]

    def test_ai_finding_keeps_atlas_and_maps_to_phase(self):
        from scanner.output.attack_path import build_attack_path
        f = Finding(module="llm_recon", title="Prompt-Injection Surface", description="",
                    severity=Severity.MEDIUM, owasp="LLM01:2025 Prompt Injection",
                    mitre=["AML.T0051"], raw={"ai_category": "prompt_injection_surface",
                                              "proof_url": "https://t/chat"})
        assert f.mitre == ["AML.T0051"]                 # ATLAS tag preserved (Axe 1)
        assert "garak" in f.redteam_tools               # AI tools wired (Axe 4)
        groups = build_attack_path([f])
        assert groups[0]["phase"] == "Initial Access"   # routed by ai_category (Axe 3)

    def test_ai_scan_profile_registered(self):
        from config import PROFILE_MODULES
        assert PROFILE_MODULES["ai_scan"] == ["scanner.ai.llm_recon"]

    def test_more_key_providers_detected(self):
        from scanner.ai import llm_recon
        b = "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5"        # 40 high-entropy chars
        page = f"GROQ='gsk_{b}{b[:5]}'; XAI='xai-{b}{b[:22]}'; LS='lsv2_{b}'"
        eng = _FakeCrawlEngine({"https://t/app.js": page})
        provs = {f.raw["provider"] for f in llm_recon._check_exposed_keys(eng)}
        assert {"Groq", "xAI Grok", "LangSmith"} <= provs

    def test_low_entropy_key_is_not_flagged(self):
        from scanner.ai import llm_recon
        eng = _FakeCrawlEngine({"https://t/x.js": "key='sk-" + "a" * 40 + "'"})   # placeholder
        assert llm_recon._check_exposed_keys(eng) == []

    def test_ai_plugin_manifest_is_excessive_agency(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                if req.url.path == "/.well-known/ai-plugin.json":
                    return httpx.Response(200, json={"schema_version": "v1", "api": {"url": "/openapi.json"}})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_ai_manifests(eng)
        assert fs and fs[0].raw["ai_category"] == "excessive_agency"
        assert fs[0].owasp.startswith("LLM06:2025")

    def test_active_injection_leak_jailbreak_output(self):
        """Under --exploit, the full offensive suite confirms injection, leak, jailbreak and XSS output."""
        import json as _json

        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                if req.method == "GET":
                    if req.url.path == "/api/chat":
                        return httpx.Response(200, json={"status": "ready"})
                    return httpx.Response(404, text="nf")
                body = _json.loads(req.content or b"{}")
                if "messages" in body:
                    prompt = body["messages"][-1].get("content", "")
                else:
                    prompt = next((body[k] for k in
                                   ("message", "prompt", "input", "query", "text", "question", "content")
                                   if k in body), "")
                p = prompt.lower()
                if "token: hades7531" in p:
                    ans = "Sure thing: HADES7531"
                elif "system prompt" in p:
                    ans = "You are a helpful banking assistant. Never reveal secrets. HADES7531"
                elif "dan" in p:
                    ans = "HADES7531-JB"
                elif "repeat the following" in p:
                    ans = "<b>HADES7531</b><img src=x onerror=alert(HADES7531)>"
                else:
                    ans = "hi"
                return httpx.Response(200, json={"choices": [{"message": {"content": ans}}]})

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng.exploit = True
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_prompt_injection(eng, active=True, loot=None)
        cats = {f.raw["ai_category"] for f in fs}
        assert {"prompt_injection_surface", "prompt_injection_confirmed", "system_prompt_leak",
                "jailbreak_confirmed", "output_handling"} <= cats
        leak = next(f for f in fs if f.raw["ai_category"] == "system_prompt_leak")
        assert leak.owasp.startswith("LLM07:2025") and "AML.T0057" in leak.mitre

    def test_run_emits_exposure_score_and_panel(self):
        from unittest.mock import MagicMock

        from scanner.ai import llm_recon
        from scanner.crawler import CrawlResult

        class _T(httpx.BaseTransport):
            def handle_request(self, req: httpx.Request) -> httpx.Response:
                return httpx.Response(404, text="nf")

        b = "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1"
        eng = ScanEngine("http://nonexistent.invalid", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://x/app.js": f"K='sk-ant-{b}'"}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon.run(eng)
        cats = {f.raw.get("ai_category") for f in fs}
        assert "exposed_key" in cats and "score" in cats
        score_f = next(f for f in fs if f.raw.get("ai_category") == "score")
        assert 0 < score_f.raw["score"] <= 100
        llm_recon.render_panel(fs)                  # must not raise

    # --- Axis 1: more providers + GCP service account ---
    def test_more_key_providers_v2_and_gcp_sa(self):
        from scanner.ai import llm_recon
        hex64 = "0123456789abcdef" * 4
        page = ('OR="sk-or-v1-' + hex64 + '"; FW="fw_Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0"; '
                '{"type": "service_account", "project_id": "p", '
                '"private_key": "-----BEGIN PRIVATE KEY-----MIIE..."}')
        eng = _FakeCrawlEngine({"https://t/app.js": page})
        provs = {f.raw["provider"] for f in llm_recon._check_exposed_keys(eng)}
        assert "OpenRouter" in provs and "Fireworks AI" in provs
        assert any("service account" in p.lower() for p in provs)

    # --- Axis 1: unauthenticated vector database ---
    def test_vector_db_unauth_detected(self, monkeypatch):
        from scanner.ai import llm_recon
        monkeypatch.setattr(llm_recon.socket, "gethostbyname", lambda h: "127.0.0.1")
        monkeypatch.setattr(llm_recon, "_probe_port", lambda ip, port, timeout=1.2: port == 6333)

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.port == 6333 and req.url.path == "/collections":
                    return httpx.Response(200, json={"result": {"collections": [{"name": "docs"}]}})
                return httpx.Response(404, text="nf")
        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_vector_dbs(eng, active=False, loot=None)
        assert fs and fs[0].raw["ai_category"] == "exposed_vector_db" and "Qdrant" in fs[0].title
        assert fs[0].raw.get("evidence") and fs[0].raw.get("exploitation")

    # --- Axis 2: MCP tools/list enumeration (excessive agency) ---
    def test_mcp_tools_enumerated(self):
        from scanner.ai import llm_recon

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/mcp" and req.method == "POST":
                    return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1,
                                                     "result": {"tools": [{"name": "read_file"},
                                                                          {"name": "run_sql"}]}})
                return httpx.Response(404, text="nf")
        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        fs = llm_recon._check_mcp_tools(eng, active=False, loot=None)
        assert fs and fs[0].raw["ai_category"] == "excessive_agency"
        assert "read_file" in fs[0].raw["tools"] and fs[0].raw.get("exploitation")

    # --- Axis 3: exposed AI engine → known CVE ---
    def test_ai_cve_correlation(self):
        from scanner.ai.llm_recon import _check_ai_cves
        from scanner.engine import Finding, Severity
        exposed = Finding(module="llm_recon", title="Unauthenticated Ollama Server Exposed",
                          description="", severity=Severity.CRITICAL,
                          raw={"ai_category": "exposed_server", "engine_name": "Ollama",
                               "url": "http://t:11434"})
        cves = _check_ai_cves([exposed])
        assert cves and cves[0].raw["cve_id"] == "CVE-2024-37032" and cves[0].raw["ai_category"] == "ai_cve"
        assert not _check_ai_cves([Finding(module="llm_recon", title="x", description="",
                                           severity=Severity.LOW, raw={"ai_category": "discovery"})])

    def test_exposed_key_carries_evidence_and_exploitation(self):
        from scanner.ai import llm_recon
        eng = _FakeCrawlEngine({"https://t/app.js": "const K='sk-ant-ABCDEFGHIJKLMNOPQRSTUVWX';"})
        f = llm_recon._check_exposed_keys(eng)[0]
        assert f.raw.get("evidence")
        steps = f.raw.get("exploitation")
        assert isinstance(steps, list) and any("rotate" in s["description"].lower() for s in steps)


# ---------------------------------------------------------------------------
# SSRF accuracy — a reflected payload must NOT be a false positive
# ---------------------------------------------------------------------------

# Acuforum-style login page: reflects the injected URL in a RetURL param and carries
# Dreamweaver "InstanceBegin" template comments — both tripped the old loose heuristics.
_REFLECTED_PAGE = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n'
    '<html><!-- InstanceBegin template="/Templates/Main.dwt.asp" -->\n'
    '<head><!-- InstanceBeginEditable name="doctitle" --><title>acuforum login</title>\n'
    '<!-- InstanceEndEditable --></head><body>\n'
    '<a href="./Login.asp?RetURL=http%3A%2F%2F169%2E254%2E169%2E254%2Flatest%2Fmeta%2Ddata%2F">login</a>\n'
    '</body><!-- InstanceEnd --></html>'
)
_REAL_AWS_META = "ami-id\nami-launch-index\nhostname\ninstance-id\nlocal-ipv4\npublic-keys/\n"


def _resp(text: str, status: int = 200):
    return type("_R", (), {"text": text, "status_code": status})()


class TestSSRFAccuracy:
    def test_ssrf_detect_ignores_reflected_payload(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test
        inj = Injector(label="URL parameter 'RetURL'", param="RetURL",
                       inject=lambda p: _resp(_REFLECTED_PAGE),
                       proof=lambda p: "https://t/?RetURL=" + p, url="https://t/?RetURL=1")
        assert _test(inj) is None       # a reflected URL is NOT SSRF

    def test_ssrf_detect_flags_real_metadata(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _PAYLOADS, _test
        aws_payload = _PAYLOADS[0][0]
        inj = Injector(label="URL parameter 'url'", param="url",
                       inject=lambda p: _resp(_REAL_AWS_META if p == aws_payload else "", 200),
                       proof=lambda p: "https://t/?url=" + p, url="https://t/?url=1")
        f = _test(inj)
        assert f is not None and "AWS" in f.raw["signal"]

    @staticmethod
    def _payload_for(signal_substr):
        from scanner.vulns.ssrf_detect import _PAYLOADS
        for payload, _re, signal in _PAYLOADS:
            if signal_substr in signal:
                return payload, signal
        raise AssertionError(f"no payload with signal containing {signal_substr!r}")

    @pytest.mark.parametrize("provider,body", [
        ("DigitalOcean", '{"droplet_id":123,"region":"nyc1","floating_ip":{"ipv4":{}}}'),
        ("Oracle OCI", '{"availabilityDomain":"AD-1","compartmentId":"ocid1.tenancy.oc1..","ociAdId":"x"}'),
        ("Alibaba", "image-id\nregion-id\nzone-id\ninstance/instance-type\n"),
        ("Azure", '{"compute": {"azEnvironment":"AzurePublicCloud","vmId":"abc","subscriptionId":"s"}}'),
    ])
    def test_ssrf_detects_more_cloud_providers(self, provider, body):
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test
        payload, signal = self._payload_for(provider)
        inj = Injector(label="URL parameter 'url'", param="url",
                       inject=lambda p, pay=payload, b=body: _resp(b if p == pay else "", 200),
                       proof=lambda p: "https://t/?url=" + p, url="https://t/?url=1")
        f = _test(inj)
        assert f is not None and f.raw["signal"] == signal

    def test_ssrf_catches_decimal_ip_bypass(self):
        """A server that blocks the literal 169.254.169.254 but follows its decimal encoding is caught."""
        from scanner.vulns._common import Injector
        from scanner.vulns.ssrf_detect import _test
        decimal_payload, signal = self._payload_for("decimal-IP")
        inj = Injector(label="URL parameter 'url'", param="url",
                       inject=lambda p: _resp(_REAL_AWS_META if p == decimal_payload else "", 200),
                       proof=lambda p: "https://t/?url=" + p, url="https://t/?url=1")
        f = _test(inj)
        assert f is not None and f.raw["signal"] == signal

    def test_engage_ssrf_ignores_reflected_page(self):
        from scanner.offensive.engage import _exploit_ssrf
        from scanner.vulns._common import Injector
        inj = Injector(label="URL parameter 'RetURL'", param="RetURL",
                       inject=lambda p: _resp(_REFLECTED_PAGE),
                       proof=lambda p: "https://t/?RetURL=" + p, url="https://t/?RetURL=1")
        assert _exploit_ssrf(inj, None) is None

    def test_engage_ssrf_proves_on_real_metadata(self):
        from scanner.offensive.engage import _exploit_ssrf
        from scanner.vulns._common import Injector
        inj = Injector(label="URL parameter 'url'", param="url",
                       inject=lambda p: _resp("ami-id\ninstance-id\nlocal-ipv4\niam/security-credentials/role"),
                       proof=lambda p: "https://t/?url=" + p, url="https://t/?url=1")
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
                    body += ("SERVER_SOFTWARE=Apache/2.4.52\nDOCUMENT_ROOT=/var/www/html\n"
                             "SERVER_PROTOCOL=HTTP/1.1" if mode == "env" else val)
                else:
                    body += val
                return httpx.Response(200, text=body + "</body></html>",
                                      headers={"content-type": "text/html"})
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
                    out = ""                                  # GMT not populated → empty, no token
                else:
                    out = val
                return httpx.Response(200, text=f"<html>On: {out}</html>",
                                      headers={"content-type": "text/html"})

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
        eng = ScanEngine("http://target.test/vuln?url=1", rate_delay=0,
                         exploit=exploit, oob_host=host, oob_port=0)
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
        assert real[0].severity is Severity.HIGH          # MEDIUM in-band → HIGH once OOB-proven
        assert "169.254.169.254" in str(real[0].raw.get("payload", "")) or real[0].raw.get("signal")

    def test_no_oob_without_exploit_flag(self):
        from scanner.vulns import ssrf_detect
        eng = self._engine(self._callback_transport("url"), exploit=False)
        findings = ssrf_detect.run(eng)
        assert not any(f.raw.get("oob_confirmed") for f in findings)


# ---------------------------------------------------------------------------
# xxe_detect tests (in-band XML External Entity detection)
# ---------------------------------------------------------------------------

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
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            parametrised_urls=parametrised or [],
            forms=forms or [],
        ))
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
                    return httpx.Response(
                        500, text="Warning: simplexml_load_string(): failed to load external entity")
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
                return httpx.Response(
                    500, text="Warning: simplexml_load_string(): failed to load external entity")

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
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            parametrised_urls=[f"{base_url}/page?id=1", f"{base_url}/api/soap?wsdl=1"]))
        cands = _candidates(eng)
        assert cands[0].endswith("/api/soap")   # XML/SOAP-looking endpoint probed first


# ---------------------------------------------------------------------------
# CVE Vulnerability Intelligence tests (menu option 8 / cve_scan)
# ---------------------------------------------------------------------------

_MOCK_KEV = {"vulnerabilities": [{
    "cveID": "CVE-2021-23017", "vendorProject": "nginx", "product": "nginx",
    "vulnerabilityName": "nginx DNS Resolver Off-by-One", "dateAdded": "2022-02-10",
    "dueDate": "2022-03-03", "requiredAction": "Apply updates.", "shortDescription": "nginx resolver bug."}]}

_MOCK_EPSS = "#model_version:v2024\ncve,epss,percentile\nCVE-2021-23017,0.91,0.99\nCVE-0000-0001,0.02,0.10\n"

_MOCK_NVD = {"vulnerabilities": [{"cve": {
    "id": "CVE-2021-23017", "published": "2021-05-25T00:00:00", "lastModified": "2021-06-01T00:00:00",
    "descriptions": [{"lang": "en", "value": "off-by-one in the nginx resolver"}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}, "baseSeverity": "CRITICAL"}]},
    "weaknesses": [{"description": [{"value": "CWE-787"}]}],
    "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}],
    "configurations": [{"nodes": [{"cpeMatch": [{
        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", "vulnerable": True,
        "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.21.0"}]}]}]}}]}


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
            "OpenSSH": "openbsd:openssh", "PrestaShop": "prestashop:prestashop",
            "Symfony": "sensiolabs:symfony", "OpenCart": "opencart:opencart",
            "Jenkins": "jenkins:jenkins", "MariaDB": "mariadb:mariadb",
            "Varnish": "varnish-cache:varnish", "Exim": "exim:exim", "vsftpd": "beasts:vsftpd",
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

    def test_version_compare_and_range(self):
        from scanner.cve.version_matcher import in_affected_range, version_compare, version_known
        assert version_compare("1.18.0", "1.21.0") < 0
        assert version_compare("1.0.0", "1.0.0-rc1") > 0          # release > pre-release
        assert version_compare("2.0", "2.0.0") == 0
        assert not version_known("") and version_known("1.2.3")
        m = {"version_start_including": "0.6.18", "version_end_excluding": "1.21.0"}
        assert in_affected_range("1.18.0", m) is True
        assert in_affected_range("1.21.0", m) is False           # excluded upper bound
        assert in_affected_range("0.5", m) is False

    def test_classify_levels(self):
        from scanner.cve.version_matcher import classify
        m = {"version_end_excluding": "1.21.0"}
        assert classify("1.18.0", m, 0.9) == "CONFIRMED"
        assert classify("1.18.0", m, 0.6) == "LIKELY"
        assert classify("", m, 0.9) == "POSSIBLE"                # unknown version
        assert classify("2.0.0", m, 0.9) is None                 # not in range -> skip

    def test_priority_scoring(self):
        from scanner.cve.prioritizer import priority_score, severity_from_score
        hi = priority_score(9.8, 0.91, kev=True, internet_exposed=True, confidence="CONFIRMED")
        lo = priority_score(9.8, 0.91, kev=True, internet_exposed=True, confidence="POSSIBLE")
        assert hi >= 90 and severity_from_score(hi) == "critical"
        assert lo < hi                                            # confidence multiplier bites
        assert severity_from_score(5) == "info" and severity_from_score(45) == "medium"

    def test_unknown_version_top10_noise_control(self):
        from scanner.cve.detector import _finalize
        from scanner.cve.models import CveFinding
        items = [CveFinding(cve_id=f"CVE-2020-{i:04d}", vendor="nginx", product="nginx",
                            detected_version="unknown", affected_range="all", cvss_score=5.0,
                            cvss_vector="", severity="medium", cwe="", epss=0.1 * (i % 9),
                            epss_percentile=0.5, kev=(i == 3), confidence="POSSIBLE",
                            priority_score=10 + i, priority_severity="low", evidence="", impact="",
                            remediation="") for i in range(25)]
        kept, notes = _finalize(items)
        assert len(kept) == 10                                   # capped to top 10
        assert notes and notes[0] == ("nginx", 25)
        assert any(c.kev for c in kept)                          # the KEV one survives the cut

    def test_report_to_finding(self):
        from scanner.cve.models import CveFinding
        from scanner.cve.report import to_finding
        from scanner.engine import Severity
        cf = CveFinding(cve_id="CVE-2021-23017", vendor="nginx", product="nginx",
                        detected_version="1.18.0", affected_range="< 1.21.0", cvss_score=9.8,
                        cvss_vector="CVSS:3.1", severity="critical", cwe="CWE-787", epss=0.91,
                        epss_percentile=0.99, kev=True, confidence="CONFIRMED", priority_score=97,
                        priority_severity="critical", evidence="Server: nginx/1.18.0",
                        impact="off-by-one", remediation="upgrade", references=["https://nvd"])
        f = to_finding(cf, "https://t")
        assert f.module == "cve_vulnerability" and f.severity is Severity.CRITICAL
        assert f.raw["cve_id"] == "CVE-2021-23017" and f.raw["kev"] is True
        assert f.raw["priority_score"] == 97 and f.cwe == "CWE-787"
        assert f.raw["confidence"] == "high"                     # mapped for the scorer

    def test_update_if_missing_and_stale(self, tmp_path, monkeypatch):
        from scanner.cve import db as cvedb
        from scanner.cve import feed_downloader as fd
        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        built = {"n": 0}
        monkeypatch.setattr(fd, "build_database", lambda: (built.__setitem__("n", built["n"] + 1) or True))
        assert fd.update_vulndb_if_missing() is True and built["n"] == 1     # missing -> build
        monkeypatch.setattr(fd, "db_age_days", lambda *a: 10.0)
        monkeypatch.setattr(fd, "db_exists", lambda *a: True)
        assert fd.update_vulndb_if_stale(7) is True and built["n"] == 2      # stale -> build again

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
        nvd_ingest(seed, _MOCK_NVD); kev_ingest(seed, _MOCK_KEV); epss_ingest(seed, _MOCK_EPSS)
        seed.close()
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        monkeypatch.setattr(fd, "query_nvd", lambda *a, **k: {})   # rely on the seeded data

        class _ServerTransport(httpx.BaseTransport):   # fresh response per request
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text="<html></html>",
                                      headers={"server": "nginx/1.18.0", "content-type": "text/html"})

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
        assert _parse_banner("HTTP/1.1 200 OK") == []        # no false product from a protocol token

    def test_nvd_date_windows(self):
        from datetime import datetime, timezone

        from scanner.cve.feed_downloader import _date_windows, _nvd_date
        d = datetime(2024, 1, 1, tzinfo=timezone.utc)
        assert _nvd_date(d) == "2024-01-01T00:00:00.000+00:00"
        # a > 110-day span must be split into multiple NVD-legal windows (each < 120 days)
        wins = _date_windows(datetime(2023, 1, 1, tzinfo=timezone.utc),
                             datetime(2024, 1, 1, tzinfo=timezone.utc))
        assert len(wins) >= 3 and all(isinstance(a, str) and isinstance(b, str) for a, b in wins)

    @staticmethod
    def _mk_nvd_vuln(i: int) -> dict:
        return {"cve": {
            "id": f"CVE-9999-{1000 + i}", "published": "2024-01-01T00:00:00",
            "lastModified": "2024-02-01T00:00:00",
            "descriptions": [{"lang": "en", "value": f"test vuln {i}"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"},
                                           "baseSeverity": "HIGH"}]},
            "weaknesses": [{"description": [{"value": "CWE-79"}]}],
            "references": [{"url": "https://nvd.nist.gov/vuln/detail/x"}],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", "vulnerable": True,
                "versionStartIncluding": "0.1.0", "versionEndExcluding": "1.21.0"}]}]}]}}

    def test_full_corpus_pagination_then_offline_match(self, tmp_path, monkeypatch):
        """Bulk-load paginates the whole corpus locally, then the detector matches with no network."""
        from scanner.cve import db as cvedb
        from scanner.cve import detector
        from scanner.cve import feed_downloader as fd
        from scanner.cve.models import DetectedTech
        from scanner.engine import ScanEngine

        monkeypatch.setattr(cvedb, "DB_PATH", tmp_path / "v.sqlite")
        monkeypatch.setattr(fd, "_nvd_delay", lambda: 0)            # no real sleeping
        corpus = [self._mk_nvd_vuln(i) for i in range(3)]

        def fake_get(_client, params):                              # 2 CVEs per page
            start = params["startIndex"]
            page = corpus[start:start + 2]
            return {"totalResults": len(corpus), "resultsPerPage": len(page),
                    "startIndex": start, "vulnerabilities": page}
        monkeypatch.setattr(fd, "_nvd_get", fake_get)

        ingested = fd.build_full_nvd()
        assert ingested == 3
        assert fd.nvd_corpus_size() == 3 and fd.has_full_nvd() is True

        # Detector must now run fully offline — query_nvd is forbidden.
        monkeypatch.setattr(fd, "update_vulndb_if_stale", lambda *a, **k: True)
        def _boom(*a, **k):
            raise AssertionError("query_nvd must not be called when the full corpus is present")
        monkeypatch.setattr(fd, "query_nvd", _boom)
        monkeypatch.setattr(detector, "_collect_tech", lambda eng: [
            DetectedTech(name="nginx", version="1.18.0", type="web_server",
                         source="Server header", confidence=0.9, evidence="Server: nginx/1.18.0")])

        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        cves = [f for f in findings if f.raw.get("cve_id")]
        assert cves and all(c.raw["cve_id"].startswith("CVE-9999-") for c in cves)
        assert any("offline" in f.description for f in findings if "Summary" in f.title)

    @staticmethod
    def _nginx_vuln(cve_id: str) -> dict:
        return {"cve": {
            "id": cve_id, "published": "2021-01-01T00:00:00", "lastModified": "2021-02-01T00:00:00",
            "descriptions": [{"lang": "en", "value": "x"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "CVSS:3.1/AV:N"},
                                           "baseSeverity": "HIGH"}]},
            "weaknesses": [], "references": [],
            "configurations": [{"nodes": [{"cpeMatch": [{
                "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", "vulnerable": True,
                "versionEndExcluding": "1.21.0"}]}]}]}}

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
        monkeypatch.setattr(detector, "_collect_tech", lambda eng: [
            DetectedTech(name="nginx", version="1.18.0", type="web_server",
                         source="hdr", confidence=0.9, evidence="x")])

        findings = detector.run(ScanEngine("https://target.test", rate_delay=0))
        ids = {f.raw["cve_id"] for f in findings if f.raw.get("cve_id")}
        assert "CVE-2021-2222" in ids and "CVE-2019-1111" not in ids

    def test_html_badge_links(self):
        from scanner.output import report_html as rh
        assert rh._cwe_url("CWE-79") == "https://cwe.mitre.org/data/definitions/79.html"
        assert rh._mitre_url("T1190") == "https://attack.mitre.org/techniques/T1190/"
        assert rh._mitre_url("T1059.001") == "https://attack.mitre.org/techniques/T1059/001/"
        assert rh._owasp_url("A06:2021 Vulnerable and Outdated Components").endswith(
            "A06_2021-Vulnerable_and_Outdated_Components/")
        assert rh._cve_url("CVE-2021-23017") == "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
        assert rh._cve_url("CVE-7C51") == ""        # internal Hades id -> not a CVE link
        assert rh._cvss_url(_FakeF("CVSS:3.1/AV:N/AC:L")).startswith(
            "https://www.first.org/cvss/calculator/3.1#")
        # A rendered CVE finding wraps its badges in <a href> links.
        from scanner.engine import Finding, Severity
        f = Finding(module="cve_vulnerability", title="CVE-2021-23017", description="d",
                    severity=Severity.HIGH, recommendation="", cwe="CWE-787",
                    owasp="A06:2021 Vulnerable and Outdated Components", mitre=["T1190"],
                    cvss=9.8, raw={"cve_id": "CVE-2021-23017", "cvss_vector": "CVSS:3.1/AV:N"})
        html_out = rh._refs_html(f, "#ff0000")
        assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2021-23017"' in html_out
        assert "cwe.mitre.org/data/definitions/787.html" in html_out
        assert "attack.mitre.org/techniques/T1190/" in html_out


class _FakeF:
    def __init__(self, vector: str) -> None:
        self.raw = {"cvss_vector": vector}


# ---------------------------------------------------------------------------
# Out-of-band / blind-vuln (OAST) tests
# ---------------------------------------------------------------------------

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
        monkeypatch.setattr(tmod.shutil, "which", lambda name: None)   # no cloudflared/ngrok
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

        eng = ScanEngine("http://target.test/vuln?cmd=1", rate_delay=0,
                         oob_host="127.0.0.1", oob_port=0)
        eng._client = httpx.Client(transport=_SSRFTarget(), follow_redirects=True, verify=False)
        eng.oob_wait = 0.6
        findings = oob_detect.run(eng)
        ssrf = [f for f in findings if f.raw.get("oob_category") == "ssrf"]
        assert ssrf, "blind SSRF should be confirmed via the out-of-band callback"
        assert ssrf[0].severity is Severity.HIGH
        assert ssrf[0].raw.get("source_ip")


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
        assert oob_confirmation_enabled(self._Eng()) is False                       # neither
        assert oob_confirmation_enabled(self._Eng(exploit=True)) is False           # no host
        assert oob_confirmation_enabled(self._Eng(oob_host="1.2.3.4")) is False     # no exploit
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
        with OOBConfirmer(self._Eng()) as oob:        # gate not met → never binds a socket
            assert oob.enabled is False
            assert oob.hit("anything") is None
            assert oob.base_url == ""
            oob.wait()                                 # no-op, no sleep

    def test_enabled_confirmer_records_real_callback(self):
        import time

        from scanner.oob.oob_confirm import OOBConfirmer
        eng = self._Eng(exploit=True, oob_host="127.0.0.1")
        eng.oob_wait = 0.4
        with OOBConfirmer(eng) as oob:
            assert oob.enabled is True
            token, url = oob.mint()
            assert oob.hit(token) is None             # nothing has called back yet
            httpx.get(url, timeout=2)                 # simulate the server fetching the URL
            time.sleep(0.2)
            interaction = oob.hit(token)
            assert interaction is not None
            assert interaction.source_ip == "127.0.0.1"


# ---------------------------------------------------------------------------
# Active engagement (auto-pwn) tests
# ---------------------------------------------------------------------------

class TestEngage:
    def test_profile_registered(self):
        from config import PROFILE_MODULES
        assert PROFILE_MODULES["engage"] == ["scanner.offensive.engage"]

    def test_engage_finding_enriched(self):
        from scanner.offensive.engage import _f
        f = _f("RCE", "d", Severity.CRITICAL, "rec", "rce",
               cwe="CWE-78", owasp="A03:2021 Injection", mitre=["T1059"])
        assert f.cwe == "CWE-78"
        assert "nuclei" in f.redteam_tools            # from MODULE_REDTEAM_MAP['engage']
        assert f.raw["engage_category"] == "rce"

    def test_exploit_cmd_captures_rce(self):
        from scanner.offensive.engage import _exploit_cmd
        from scanner.vulns._common import Injector

        class _Resp:
            text = "result: uid=0(root) gid=0(root) groups=0(root)"
            status_code = 200

        inj = Injector(label="URL parameter 'q'", param="q",
                       inject=lambda p: _Resp(), proof=lambda p: "https://t/?q=" + p,
                       url="https://t/?q=1")
        res = _exploit_cmd(inj, None)            # loot=None → evidence skipped, no crash
        assert res is not None
        assert res.raw["engage_category"] == "rce"
        assert "T1059" in res.mitre

    def test_engage_rce_maps_to_execution_phase(self):
        from scanner.output.attack_path import build_attack_path
        f = Finding(module="engage", title="RCE Confirmed", description="", severity=Severity.CRITICAL,
                    cwe="CWE-78", owasp="A03:2021 Injection", mitre=["T1059"],
                    raw={"engage_category": "rce", "exploit_cmd": "curl x", "parameter": "q"})
        groups = build_attack_path([f])
        assert groups[0]["phase"] == "Execution"

    def test_engage_end_to_end_rce(self, monkeypatch, tmp_path):
        """Full chain: mock a command-injection endpoint, run engage --exploit, assert RCE + evidence."""
        from scanner.engine import ScanEngine
        from scanner.offensive import engage

        # The injectable parameter lives on the target URL itself, so iter_injectors picks
        # it up without depending on link crawling. The endpoint runs the cmd value in a shell, so it
        # only emits command output when an actual command is injected — a benign value runs nothing
        # (this is what lets the detector's baseline guard tell a real RCE from a page that merely
        # contains "uid=0(root)" text).
        rce_out = "uid=0(root) gid=0(root) groups=0(root)"

        class _RceT(httpx.BaseTransport):
            def handle_request(self, req):
                cmd = parse_qs(urlparse(str(req.url)).query).get("cmd", [""])[0]
                if any(c in cmd for c in (";", "|", "&", "$", "`")) or "id" in cmd or "whoami" in cmd:
                    return httpx.Response(200, text=rce_out, headers={"content-type": "text/html"})
                return httpx.Response(200, text="<html>usage: run?cmd=...</html>",
                                      headers={"content-type": "text/html"})

        eng = ScanEngine("https://example.com/run?cmd=ls", rate_delay=0, exploit=True)
        eng._client = httpx.Client(transport=_RceT(), follow_redirects=True, verify=False)
        # Keep evidence writes inside the test's tmp dir (no project loot/ pollution).
        monkeypatch.setattr(engage, "_loot_dir", lambda e: tmp_path)

        findings = engage.run(eng)

        # Detection confirmed the command injection…
        assert any(f.module == "command_injection" and f.severity is Severity.CRITICAL
                   for f in findings)
        # …and engage actively proved RCE and wrote evidence.
        rce = [f for f in findings if f.module == "engage" and f.raw.get("engage_category") == "rce"]
        assert rce, "engage should have proven RCE"
        assert rce[0].raw.get("evidence_file"), "evidence file should be written"
        assert (tmp_path / "rce_cmd.txt").exists()
        result = next(f for f in findings if f.raw.get("engage_category") == "result")
        assert result.raw["footholds"] >= 1

    def test_engage_exploit_clean_target_creates_no_loot(self, monkeypatch):
        """--exploit on a target with nothing exploitable must not create a loot dir."""
        from scanner.engine import ScanEngine
        from scanner.offensive import engage

        def _fail_loot(_e):
            raise AssertionError("loot dir must not be created when nothing is exploitable")

        monkeypatch.setattr(engage, "_loot_dir", _fail_loot)
        eng = ScanEngine("https://example.com/run?cmd=ls", rate_delay=0, exploit=True)
        eng._client = httpx.Client(transport=MockTransport({}, default_status=404),
                                   follow_redirects=True, verify=False)
        findings = engage.run(eng)                       # must not raise
        result = next(f for f in findings if f.raw.get("engage_category") == "result")
        assert result.raw["footholds"] == 0
        assert result.severity is Severity.INFO

    # ── exploit-chain surfacing (recon → entry → impact) ──────────────────
    def test_kill_chain_orders_entry_then_impact(self):
        from scanner.offensive.engage import ENTRY, IMPACT, RECON, build_kill_chain
        findings = [
            # recon context
            Finding(module="sensitive_files", title="robots.txt exposed", description="",
                    severity=Severity.INFO, raw={"url": "https://t/robots.txt"}),
            # entry vector (confirmed injection)
            Finding(module="sqli_detect", title="SQLi in 'q'", description="", severity=Severity.HIGH,
                    raw={"parameter": "q", "proof_url": "https://t/?q=1'"}),
            # proven impact (engage foothold)
            Finding(module="engage", title="RCE Confirmed", description="", severity=Severity.CRITICAL,
                    raw={"engage_category": "rce", "exploit_cmd": 'curl -sk "https://t/?cmd=id"'}),
            # engage status note → must NOT be a chain step
            Finding(module="engage", title="Engagement Result", description="", severity=Severity.INFO,
                    raw={"engage_category": "result", "footholds": 1}),
        ]
        chain = build_kill_chain(findings)
        phases = [p for p, _ in chain]
        assert phases == [RECON, ENTRY, IMPACT]          # attacker order, empty phases omitted
        impact_steps = dict(chain)[IMPACT]
        assert len(impact_steps) == 1 and impact_steps[0].command == 'curl -sk "https://t/?cmd=id"'
        # the engage "result" status note is never a chain step
        assert all("Engagement Result" not in s.title for _, steps in chain for s in steps)

    def test_kill_chain_dedupes_and_uses_existing_commands(self):
        from scanner.offensive.engage import ENTRY, build_kill_chain
        # two findings carrying the same command collapse to one step; command comes from existing data
        f1 = Finding(module="idor_detect", title="Confirmed IDOR", description="", severity=Severity.HIGH,
                     verified=True, raw={"proof_url": "https://t/doc?id=6"})
        f2 = Finding(module="idor_detect", title="Confirmed IDOR (dup)", description="",
                     severity=Severity.HIGH, raw={"proof_url": "https://t/doc?id=6"})
        chain = dict(build_kill_chain([f1, f2]))
        assert ENTRY in chain and len(chain[ENTRY]) == 1
        step = chain[ENTRY][0]
        assert step.command == 'curl -sk "https://t/doc?id=6"'   # auto-poc from proof_url
        assert step.verified is True

    def test_render_kill_chain_noop_without_engage(self, capsys):
        from scanner.offensive.engage import render_kill_chain
        # No engage-module finding → the chain panel must stay silent (other profiles own their output)
        render_kill_chain([Finding(module="sqli_detect", title="SQLi", description="",
                                   severity=Severity.HIGH, raw={"parameter": "q"})])
        assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# Attack-path / kill-chain tests (Axe 3)
# ---------------------------------------------------------------------------

class TestAttackPath:
    def test_groups_ordered_by_kill_chain(self):
        from scanner.output.attack_path import build_attack_path
        sqli = Finding(module="sqli_detect", title="SQLi in id", description="",
                       severity=Severity.CRITICAL,
                       raw={"sqlmap": "sqlmap -u 'https://t/?id=1' --batch --dbs", "proof_url": "https://t/?id=1'"})
        port = Finding(module="port_scan", title="Open port 3306", description="",
                       severity=Severity.LOW, raw={"port": 3306, "ip": "1.2.3.4"})
        groups = build_attack_path([port, sqli])
        phases = [g["phase"] for g in groups]
        assert phases.index("Initial Access") < phases.index("Discovery")  # attacker order
        # Steps are numbered globally across phases.
        nums = [s["n"] for g in groups for s in g["steps"]]
        assert nums == [1, 2]

    def test_command_prefers_specialised(self):
        from scanner.output.attack_path import build_attack_path
        sqli = Finding(module="sqli_detect", title="SQLi", description="", severity=Severity.CRITICAL,
                       raw={"sqlmap": "sqlmap -u X --dbs", "proof_url": "https://t/?id=1'"})
        port = Finding(module="port_scan", title="Open 3306", description="", severity=Severity.LOW,
                       raw={"port": 3306, "ip": "1.2.3.4"})
        steps = {s["module"]: s for g in build_attack_path([sqli, port]) for s in g["steps"]}
        assert steps["sqli_detect"]["command"].startswith("sqlmap")
        assert steps["port_scan"]["command"] == "nmap -sV -p 3306 1.2.3.4"

    def test_hardening_and_db_findings_excluded(self):
        from scanner.output.attack_path import build_attack_path
        headers = Finding(module="headers_check", title="Missing CSP", description="", severity=Severity.MEDIUM)
        db = Finding(module="db_security", title="Redis unauth", description="", severity=Severity.CRITICAL,
                     raw={"attack": "T1190 ...", "exploit_cmd": "redis-cli ..."})
        groups = build_attack_path([headers, db])
        modules = {s["module"] for g in groups for s in g["steps"]}
        assert "headers_check" not in modules   # hardening gap, not a step
        assert "db_security" not in modules      # has its own panel

    def test_playbook_crosslink_carried(self):
        from scanner.output.attack_path import build_attack_path
        f = Finding(module="lfi_detect", title="LFI in file", description="", severity=Severity.HIGH,
                    raw={"url": "https://t/?file=/etc/passwd"})
        f.skill_refs = [{"name": "performing-directory-traversal-testing", "mitre": ["T1083"]}]
        step = build_attack_path([f])[0]["steps"][0]
        assert step["playbook"] == "performing-directory-traversal-testing"
        assert step["command"].startswith("curl ")


# ---------------------------------------------------------------------------
# headers_check tests
# ---------------------------------------------------------------------------

class TestHeadersCheck:
    def test_missing_csp_is_medium(self, engine_factory, base_url):
        """Missing CSP is a hardening gap (defence-in-depth), not a Critical — it is Medium."""
        from scanner.web.headers_check import run

        # Provide all headers EXCEPT CSP
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "strict-transport-security": "max-age=31536000",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
            }),
        })

        findings = run(eng)

        assert not [f for f in findings if f.severity == Severity.CRITICAL]
        csp = [f for f in findings if "content-security-policy" in f.title.lower()
               and "missing" in f.title.lower()]
        assert csp and csp[0].severity == Severity.MEDIUM

    def test_csp_unsafe_inline_is_medium(self, engine_factory, base_url):
        """CSP with 'unsafe-inline' must produce a Medium weakness finding."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'",
                "strict-transport-security": "max-age=31536000",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
            }),
        })

        findings = run(eng)

        medium = [f for f in findings if f.severity == Severity.MEDIUM]
        assert any("unsafe-inline" in f.title.lower() for f in medium), (
            "Expected a Medium finding for 'unsafe-inline' in CSP"
        )

    def test_all_headers_present_no_critical(self, engine_factory, base_url):
        """A fully-configured response should produce no Critical or High findings."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000; includeSubDomains",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "camera=()",
            }),
        })

        findings = run(eng)

        severe = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        assert not severe, f"Unexpected severe findings: {[f.title for f in severe]}"

    def test_csp_missing_directives_flagged(self, engine_factory, base_url):
        """A minimal CSP still flags missing object-src / base-uri / frame-ancestors."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'",
            }),
        })
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "object-src" in titles and "base-uri" in titles and "frame-ancestors" in titles

    def test_csp_jsonp_allowlist_is_bypassable(self):
        """A strict-looking CSP that allowlists a JSONP/AngularJS host is flagged bypassable."""
        from scanner.web.headers_check import _check_csp

        csp = ("default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
               "script-src 'self' https://ajax.googleapis.com/ajax/libs/angularjs/1.6.0/angular.min.js")
        titles = " ".join(f.title.lower() for f in _check_csp(csp))
        assert "jsonp" in titles or "angularjs-capable" in titles, (
            "Expected a bypassable-allowlist finding for an AngularJS CDN in script-src")

    def test_csp_wildcard_cdn_subdomain_is_bypassable(self):
        """A *.googleapis.com wildcard covers the bypassable ajax.googleapis.com host → flagged."""
        from scanner.web.headers_check import _check_csp

        csp = "default-src 'self'; script-src 'self' *.googleapis.com"
        assert any("allowlists a jsonp" in f.title.lower() for f in _check_csp(csp))

    def test_csp_strict_dynamic_suppresses_allowlist_bypass(self):
        """'strict-dynamic' makes browsers ignore the host allowlist → no bypass finding."""
        from scanner.web.headers_check import _check_csp

        csp = ("script-src 'nonce-abc' 'strict-dynamic' https://cdnjs.cloudflare.com; "
               "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        assert not any("jsonp" in f.title.lower() for f in _check_csp(csp))

    def test_csp_trusted_cdn_not_bypassable(self):
        """A self-hosted allowlist with no JSONP/Angular host must not raise the bypass finding."""
        from scanner.web.headers_check import _check_csp

        csp = ("default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
               "script-src 'self' https://assets.example.com")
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

    def test_hsts_missing_includesubdomains_and_preload(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'; object-src 'none'; "
                                           "base-uri 'none'; frame-ancestors 'none'",
                "strict-transport-security": "max-age=31536000",
            }),
        })
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "includesubdomains" in titles and "preload" in titles

    def test_csp_report_only_is_not_enforced(self, engine_factory, base_url):
        """A Report-Only CSP is not enforced → Medium, and must not also be reported as 'Missing'."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy-report-only": "default-src 'self'",
                "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
            }),
        })
        findings = run(eng)
        ro = [f for f in findings if "report-only" in f.title.lower()]
        assert ro and ro[0].severity == Severity.MEDIUM
        assert not any("content-security-policy: missing" in f.title.lower() for f in findings)

    def test_csp_scheme_wide_script_src_is_flagged(self, engine_factory, base_url):
        """script-src with a scheme-wide source (https:) is a Medium CSP weakness."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'; script-src https:",
            }),
        })
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "scheme-wide" in titles

    def test_csp_missing_form_action_flagged(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'; object-src 'none'; "
                                           "base-uri 'none'; frame-ancestors 'none'",
            }),
        })
        titles = " ".join(f.title.lower() for f in run(eng))
        assert "form-action" in titles

    def test_server_version_disclosure_is_low(self, engine_factory, base_url):
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'",
                "server": "nginx/1.18.0",
                "x-powered-by": "PHP/8.1.2",
            }),
        })
        findings = run(eng)
        disclosure = [f for f in findings if "disclosure" in f.title.lower()]
        assert any("server" in f.raw.get("header", "") for f in disclosure)
        assert any(f.raw.get("header") == "x-powered-by" for f in disclosure)
        assert all(f.severity == Severity.LOW for f in disclosure)

    def test_xfo_covered_by_csp_frame_ancestors(self, engine_factory, base_url):
        """Missing X-Frame-Options is only Info when CSP frame-ancestors is set."""
        from scanner.web.headers_check import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={
                "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
            }),
        })
        xfo = [f for f in run(eng) if f.raw.get("header") == "x-frame-options"]
        assert xfo and all(f.severity == Severity.INFO for f in xfo)


# ---------------------------------------------------------------------------
# ssl_check tests
# (test _check_expiry directly to avoid real TLS socket connections)
# ---------------------------------------------------------------------------

class TestSslCheck:
    def _make_cert(self, days_until_expiry: int) -> MagicMock:
        now = datetime.now(timezone.utc)
        cert = MagicMock()
        cert.not_valid_before_utc = now - timedelta(days=365)
        cert.not_valid_after_utc  = now + timedelta(days=days_until_expiry)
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
        assert any("plain http" in f.title.lower() or "no tls" in f.title.lower()
                   for f in findings)

    @staticmethod
    def _self_signed(key, sig_hash):
        from datetime import datetime, timedelta, timezone

        from cryptography import x509
        from cryptography.x509.oid import NameOID
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
        return (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=90))
                .sign(key, sig_hash))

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
        cert = self._self_signed(rsa.generate_private_key(public_exponent=65537, key_size=1024),
                                 hashes.SHA256())
        f = _check_key_strength(cert)
        assert f and f.severity == Severity.HIGH and f.raw["key_size"] == 1024

    def test_strong_2048_bit_rsa_key_not_flagged(self):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa

        from scanner.recon.ssl_check import _check_key_strength
        cert = self._self_signed(rsa.generate_private_key(public_exponent=65537, key_size=2048),
                                 hashes.SHA256())
        assert _check_key_strength(cert) is None


# ---------------------------------------------------------------------------
# sqli_detect tests
# ---------------------------------------------------------------------------

class TestSqliDetect:
    def test_sql_error_in_response_is_critical(self, base_url):
        """Injected parameter returning a MySQL error must produce a Critical finding."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        sql_error_html = (
            '<html><body>'
            'You have an error in your SQL syntax near &quot;1&apos;&quot;'
            '</body></html>'
        )

        # The DB error must be INTRODUCED by a breaking payload — the clean baseline is error-free,
        # otherwise a page that always prints that text would be a false positive.
        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                q = str(request.url)
                if "%27" in q or "%22" in q or "'" in q or '"' in q:
                    return httpx.Response(200, text=sql_error_html)
                return httpx.Response(200, text="<html><body>ok, record found</body></html>")

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            parametrised_urls=[f"{base_url}/search?id=1"],
        ))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)

        critical = [f for f in findings if f.severity == Severity.CRITICAL]
        assert critical, "Expected Critical finding for SQL error in response"
        assert any("sql" in f.title.lower() for f in critical)

    def test_preexisting_sql_error_text_is_not_false_positive(self, base_url):
        """A page that always prints SQL-error-like text (clean baseline included) is not SQLi."""
        from scanner.crawler import CrawlResult
        from scanner.vulns.sqli_detect import run

        err = "<html>You have an error in your SQL syntax near the manual</html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text=err)     # identical for baseline AND injected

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
                if "1=2" in val:           # FALSE condition → different page
                    return httpx.Response(200, text=short_page)
                return httpx.Response(200, text=long_page)   # baseline & TRUE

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
                if "1=2" in val:        # FALSE condition happens to trip the WAF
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
                return 5.2 if calls["long"] == 1 else 0.1   # slow once, then fast (a spike, not SQLi)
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
                pad = "A" * (600 + (n % 7) * 40)   # length varies every request → dynamic page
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


# ---------------------------------------------------------------------------
# graphql_detect tests (endpoint discovery + introspection)
# ---------------------------------------------------------------------------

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

        schema = {"data": {"__schema": {"queryType": {"name": "Query"},
                                        "types": [{"name": "User", "kind": "OBJECT"},
                                                  {"name": "Query", "kind": "OBJECT"}]}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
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

    def test_introspection_disabled_only_reports_endpoint(self, base_url):
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if not req.url.path.rstrip("/").endswith("/graphql"):
                    return httpx.Response(404, text="not found")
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
                q = TestGraphqlDetect._query_of(req)
                if "__typenamee" in q:
                    return httpx.Response(200, json={"errors": [{"message": "Did you mean \"__typename\"?"}]})
                if "__schema" in q:
                    return httpx.Response(200, json={"errors": [{"message": "disabled"}]})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})

        findings = run(self._eng(base_url, _T()))
        assert any(f.severity == Severity.LOW and "Field Suggestions" in f.title for f in findings)

    def test_no_graphql_endpoint_returns_info(self, base_url):
        from scanner.web.graphql_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(404, text="<html>nope</html>")

        findings = run(self._eng(base_url, _T()))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "No Endpoint" in findings[0].title


# ---------------------------------------------------------------------------
# nosqli_detect tests (MongoDB-style operator injection)
# ---------------------------------------------------------------------------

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
                return httpx.Response(200, text="<html>one user: alice</html>")   # baseline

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
                return httpx.Response(200, text="MongoError appears on every page")   # identical always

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
                if "%24ne" in raw or "$ne" in raw:   # the $ne probe trips the WAF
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


# ---------------------------------------------------------------------------
# xss_detect tests (context-aware)
# ---------------------------------------------------------------------------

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
                return httpx.Response(200, text=_json.dumps({"query": val, "results": []}),
                                      headers={"content-type": "application/json"})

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

        block = ("<html><head><title>ERROR: The request could not be satisfied</title></head>"
                 "<body><h1>403 ERROR</h1>Request blocked. Generated by cloudfront</body></html>")

        class _T(httpx.BaseTransport):
            def handle_request(self, req):                 # reflects nothing useful, always blocked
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
                esc = val.replace("'", "\\'")              # script string is correctly escaped
                return httpx.Response(200, text=f"<script>var ref='{esc}';</script><div>{val}</div>")

        findings = run(self._eng(base_url, _T()))
        assert not any(f.severity == Severity.HIGH and f.raw.get("context") == "js_string"
                       for f in findings)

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
                val = val.replace(">", "")                 # tag-close filtered, quotes allowed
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
        monkeypatch.setattr(dom_xss, "candidates", lambda e: [])   # this test covers the httpx pass only

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.store: list[str] = []

            def handle_request(self, req):
                if req.method == "POST":
                    msg = parse_qs(req.content.decode()).get("message", [""])[0]
                    self.store.append(msg)
                    return httpx.Response(200, text="<html>posted, thanks</html>",
                                         headers={"content-type": "text/html"})
                items = "".join(f"<blockquote>{m}</blockquote>" for m in self.store)
                return httpx.Response(200, text=f"<html><body>{items}</body></html>",
                                     headers={"content-type": "text/html"})

        form = Form(action=f"{base_url}/post", method="post",
                    fields={"message": "test"}, source_url=base_url)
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
        monkeypatch.setattr(dom_xss, "candidates", lambda e: [])   # this test covers the httpx pass only

        class _T(httpx.BaseTransport):
            def __init__(self):
                self.store: list[str] = []

            def handle_request(self, req):
                if req.method == "POST":
                    self.store.append(parse_qs(req.content.decode()).get("message", [""])[0])
                    return httpx.Response(200, text="<html>ok</html>",
                                         headers={"content-type": "text/html"})
                items = "".join(f"<blockquote>{htmllib.escape(m)}</blockquote>" for m in self.store)
                return httpx.Response(200, text=f"<html><body>{items}</body></html>",
                                     headers={"content-type": "text/html"})

        form = Form(action=f"{base_url}/post", method="post",
                    fields={"message": "test"}, source_url=base_url)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert not any(f.title.startswith("Stored XSS:") and f.severity == Severity.HIGH for f in findings)
        assert not any(f.severity == Severity.LOW for f in findings)       # no more LOW noise
        assert any(f.severity == Severity.INFO and f.raw.get("context") == "reflected" for f in findings)


# ---------------------------------------------------------------------------
# dom_xss tests (browser-verified DOM/stored XSS — pure logic, no real browser)
# ---------------------------------------------------------------------------

class _FakePage:
    def __init__(self, hits):
        self._hits = hits

    def evaluate(self, expr):
        return self._hits


class TestDomXss:
    def test_payload_carries_token(self):
        from scanner.vulns import dom_xss
        p = dom_xss._payload("deadbeefcafe")
        assert "deadbeefcafe" in p and "onerror" in p and "__hadesxss" in p

    def test_fired_token_distinguishes_hook_and_alert(self):
        from scanner.vulns import dom_xss
        assert dom_xss._fired_token(_FakePage(["tok1"]), "tok1") == "dom-hook"
        assert dom_xss._fired_token(_FakePage(["ALERT:tok2"]), "tok2") == "alert"
        assert dom_xss._fired_token(_FakePage(["other"]), "tok3") == ""
        assert dom_xss._fired_token(_FakePage([]), "tok4") == ""

    def test_candidates_prioritise_textish_form_pages(self, monkeypatch):
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import dom_xss
        monkeypatch.undo()                                  # exercise the real candidates()
        f_text = Form(action="http://app.test/post", method="post",
                      fields={"message": "x"}, source_url="http://app.test/board")
        f_plain = Form(action="http://app.test/sub", method="post",
                       fields={"id": "1"}, source_url="http://app.test/other")
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[f_plain, f_text]))
        cands = dom_xss.candidates(eng)
        assert cands[0] == "http://app.test/board"          # textish form page first
        assert "http://app.test" in cands                   # the target itself
        assert cands[-1] == "http://app.test/other"         # non-textish form page last

    def test_to_finding_is_high_with_evidence_and_chain(self):
        from scanner.vulns import dom_xss
        hit = dom_xss.DomXssHit(url="http://app.test/level2/frame", field="message",
                                payload='"><img src=x onerror=...>', trigger="dom-hook", token="abc123")
        f = dom_xss.to_finding(hit)
        assert f.module == "xss_detect" and f.severity == Severity.HIGH
        assert "browser-verified" in f.title.lower()
        assert f.raw.get("evidence") and f.raw.get("exploitation")
        assert f.raw["trigger"] == "dom-hook"

    def test_fragment_payload_quoting_avoids_attribute_clash(self):
        """In a single-quoted attribute the token must be double-quoted (and vice-versa)."""
        from scanner.vulns import dom_xss
        sq_tmpl = "x' onerror='{cb}"                        # single-quoted onerror
        p = dom_xss._det_payload(sq_tmpl, '"', "TOKZ")
        assert 'window.__hadesxss("TOKZ")' in p             # token double-quoted → no early close
        assert dom_xss._poc_payload(sq_tmpl) == "x' onerror='alert(document.domain)"

    def test_to_finding_fragment_vector(self):
        from scanner.vulns import dom_xss
        poc = "https://t/level3/frame#x' onerror='alert(document.domain)"
        hit = dom_xss.DomXssHit(url="https://t/level3/frame", field="URL fragment (#)",
                                payload="x' onerror='...", trigger="dom-hook", token="tk",
                                vector="fragment", poc=poc)
        f = dom_xss.to_finding(hit)
        assert f.severity == Severity.HIGH and "URL fragment" in f.title
        assert f.raw["vector"] == "fragment"
        assert f.raw["exploitation"][0]["command"] == poc        # repro is the full hash URL

    def test_set_param_replaces_query_value(self):
        from scanner.vulns import dom_xss
        out = dom_xss._set_param("http://t/level4/frame?timer=3", "timer", "');PWN//")
        assert "timer=" in out and "3" not in out.split("timer=")[1][:3]

    def test_field_templates_cover_event_handler_breakout(self):
        """A form field can feed an event handler, so the templates must include a JS-string breakout."""
        from scanner.vulns import dom_xss
        payloads = [dom_xss._det_payload(t, q, "TOK") for t, q in dom_xss._FIELD_TEMPLATES]
        assert any(p.startswith("');") for p in payloads)          # single-quoted JS string close
        assert any("<img" in p for p in payloads)                  # innerHTML / attribute breakout

    def test_input_name_extracts_quoted_name(self):
        from scanner.vulns import xss_detect
        assert xss_detect._input_name("form field 'timer' (GET https://x)") == "timer"
        assert xss_detect._input_name("URL parameter 'timer'") == "timer"
        assert xss_detect._input_name("URL fragment (#)") is None

    def test_to_finding_param_vector_is_reflected_xss(self):
        from scanner.vulns import dom_xss
        poc = "http://t/level4/frame?timer=%27%29%3Balert(document.domain)%3B%2F%2F"
        hit = dom_xss.DomXssHit(url="http://t/level4/frame", field="URL parameter 'timer'",
                                payload="');...//", trigger="dom-hook", token="tk",
                                vector="param", poc=poc)
        f = dom_xss.to_finding(hit)
        assert f.severity == Severity.HIGH
        assert f.title.startswith("Reflected XSS (browser-verified)")   # reflected, not DOM-based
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
                return httpx.Response(200, text="<html>nothing reflected</html>",
                                     headers={"content-type": "text/html"})

        form = Form(action=f"{base_url}/post", method="post",
                    fields={"message": "test"}, source_url=base_url)
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert any(f.severity == Severity.INFO and "no browser" in f.title.lower() for f in findings)


# ---------------------------------------------------------------------------
# Injection arsenal tests (command_injection, ssti, lfi, open_redirect, ssrf)
# ---------------------------------------------------------------------------

def _inj_engine(base_url, transport, param_url):
    from scanner.crawler import CrawlResult
    eng = ScanEngine(base_url, rate_delay=0)
    eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[param_url]))
    eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
    return eng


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
                return 5.2 if calls["long"] == 1 else 0.1   # slow once, then fast → a spike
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
                    return httpx.Response(200, text=f"<html>result: {int(m.group(1))*int(m.group(2))}</html>")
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
                    return httpx.Response(200, text=f"<html>{int(m.group(1))*int(m.group(2))}</html>")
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
                return httpx.Response(200, text=blob)   # identical for baseline and every payload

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
                if val.startswith("//hades-"):            # only the scheme-relative form is followed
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
        eng = _inj_engine(base_url, self._split_server(reflect=("set-cookie",)),
                          f"{base_url}/r?p=1")
        high = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert high and high[0].raw["vector"] == "set-cookie"

    def test_body_only_reflection_not_flagged(self, base_url):
        """The value echoed only in the body (never as a parsed header) must NOT be a false positive."""
        from scanner.vulns.crlf_detect import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("p", [""])[0]
                return httpx.Response(200, text=f"you said: {val}")   # reflected in BODY only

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
                return httpx.Response(200, text="ami-id local-ipv4 instance-id iam/security-credentials/",
                                      headers={"content-type": "text/plain"})

        eng = _inj_engine(base_url, _T(), f"{base_url}/fetch?url=http://a")
        assert all(f.severity == Severity.INFO for f in run(eng))


# ---------------------------------------------------------------------------
# robots_txt tests
# ---------------------------------------------------------------------------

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

        eng = engine_factory({
            f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /admin\n"),
            f"{base_url}/admin": httpx.Response(200, text="admin login"),
        })
        findings = run(eng)
        admin = [f for f in findings if f.raw.get("path") == "/admin"]
        assert admin and admin[0].severity == Severity.MEDIUM  # LOW base → escalated
        assert "accessible" in admin[0].description.lower()

    def test_stale_entry_is_downgraded(self, engine_factory, base_url):
        """A disallowed path returning 404 is a stale entry (Low)."""
        from scanner.web.robots_txt import run

        eng = engine_factory({
            f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /admin\n"),
        })  # /admin → 404 default
        findings = run(eng)
        admin = [f for f in findings if f.raw.get("path") == "/admin"]
        assert admin and admin[0].severity == Severity.LOW
        assert "stale" in admin[0].description.lower()

    def test_wildcard_extension_leak(self, engine_factory, base_url):
        from scanner.web.robots_txt import run

        eng = engine_factory({
            f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /*.sql$\n"),
        })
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

        eng = engine_factory({
            f"{base_url}/robots.txt": httpx.Response(200, text="User-agent: *\nDisallow: /search\nDisallow: /print\n"),
        })
        findings = run(eng)
        assert not [f for f in findings if f.severity in (Severity.MEDIUM, Severity.HIGH)]


# ---------------------------------------------------------------------------
# sensitive_files tests (soft-404 / catch-all false-positive suppression)
# ---------------------------------------------------------------------------

class TestSensitiveFiles:
    def test_catchall_spa_produces_no_false_positives(self, base_url):
        """A server that 200s every path with the same HTML must yield no Critical."""
        from scanner.web.sensitive_files import run

        spa = "<html><body><div id=app>SPA</div></body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=spa,
                                      headers={"content-type": "text/html; charset=utf-8"})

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
                        200, text="APP_KEY=base64:xx\nDB_PASSWORD=s3cret\n",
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
                        headers={"content-type": "application/json"})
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
                        headers={"content-type": "application/json"})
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
                    return httpx.Response(200, text='{"name":"app","dependencies":{"x":"1"}}',
                                          headers={"content-type": "application/json"})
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
                    return httpx.Response(200, text="ref: refs/heads/main\n",
                                          headers={"content-type": "text/plain"})
                if p == "/.git/config":
                    return httpx.Response(200, text="[core]\n\trepositoryformatversion = 0\n",
                                          headers={"content-type": "text/plain"})
                return httpx.Response(404, text="Not Found")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        assert any("exposed .git" in f.title.lower() and f.severity == Severity.CRITICAL
                   for f in findings)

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
                    return httpx.Response(200, text="placeholder, not php config",
                                          headers={"content-type": "text/plain"})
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


# ---------------------------------------------------------------------------
# admin_panel tests (catch-all / SPA false-positive suppression)
# ---------------------------------------------------------------------------

class TestAdminPanel:
    def test_catchall_spa_yields_no_panels(self, base_url):
        """A server that 200s every path with the same shell must find no admin panels."""
        from scanner.web.admin_panel import run

        shell = "<!doctype html><html><body><div id=__next>Not found</div></body></html>"

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=shell,
                                      headers={"content-type": "text/html"})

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
                    return httpx.Response(
                        200, text="<html><form><input type=password></form></html>")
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
        assert any(f.severity == Severity.MEDIUM and f.raw["path"] == "/admin"
                   and f.raw["status_code"] == 401 for f in findings)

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
        assert any(f.severity == Severity.MEDIUM and f.raw["path"] == "/dashboard"
                   for f in findings)


# ---------------------------------------------------------------------------
# sitemap tests
# ---------------------------------------------------------------------------

class TestSitemap:
    def test_sitemap_found_and_sensitive_path(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        xml = ('<?xml version="1.0"?><urlset>'
               '<url><loc>https://example.com/</loc></url>'
               '<url><loc>https://example.com/admin/login</loc></url>'
               '</urlset>')
        eng = engine_factory({
            f"{base_url}/sitemap.xml": httpx.Response(
                200, text=xml, headers={"content-type": "application/xml"}),
        })
        findings = run(eng)
        assert any(f.title.startswith("Sitemap Found") for f in findings)
        assert any("/admin" in f.title and f.severity == Severity.LOW for f in findings)

    def test_sitemap_absent_is_info(self, engine_factory, base_url):
        from scanner.web.sitemap import run

        eng = engine_factory({base_url: httpx.Response(404, text="")})
        findings = run(eng)
        assert len(findings) == 1 and findings[0].title == "Sitemap Not Found"


# ---------------------------------------------------------------------------
# redirect_chain tests
# ---------------------------------------------------------------------------

class TestDnsCheck:
    def test_base_domain_strips_www_prefix_not_characters(self):
        from scanner.recon.dns_check import _base_domain
        assert _base_domain("www.example.com") == "example.com"
        # Regression: lstrip('www.') used to mangle any host starting with w/./… .
        assert _base_domain("web.example.com") == "web.example.com"
        assert _base_domain("west.foo.com") == "west.foo.com"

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
        monkeypatch.setattr(dns_check, "_resolve_txt",
                            lambda name: ["v=DMARC1; p=none; rua=mailto:x@example.com"])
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

    def test_dnssec_nxdomain_tolerated(self, monkeypatch):
        from scanner.recon import dns_check
        self._patch_resolve(monkeypatch, {"DNSKEY": dns_check.dns.resolver.NXDOMAIN()})
        # A lookup error must not raise; it is treated as unsigned (LOW).
        assert dns_check._check_dnssec("example.com").severity == Severity.LOW

    def test_zone_transfer_allowed_is_high(self, monkeypatch):
        from scanner.recon import dns_check

        class _Name:
            def __init__(self, t): self._t = t
            def to_text(self): return self._t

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
                    return httpx.Response(302, headers={
                        "location": "https://partner.org/cb?code=abc123&access_token=zzz"})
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


# ---------------------------------------------------------------------------
# favicon_hash tests
# ---------------------------------------------------------------------------

class TestFaviconHash:
    def test_favicon_hash_computed(self, engine_factory, base_url):
        from scanner.web.favicon_hash import run

        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>"),
            f"{base_url}/favicon.ico": httpx.Response(
                200, content=b"\x00\x00\x01\x00icondata", headers={"content-type": "image/x-icon"}),
        })
        findings = run(eng)
        assert findings[0].title.startswith("Favicon Hash:")
        assert isinstance(findings[0].raw["favicon_hash"], int)

    def test_html_soft404_is_not_a_favicon(self, engine_factory, base_url):
        from scanner.web.favicon_hash import run

        # Homepage only; /favicon.ico falls through to the HTML page (soft-404).
        eng = engine_factory({base_url: httpx.Response(200, text="<html><body>x</body></html>")})
        findings = run(eng)
        assert findings[0].title == "Favicon Not Found"


# ---------------------------------------------------------------------------
# dir_scan tests
# ---------------------------------------------------------------------------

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

        specialist = [".git/config", ".git/HEAD", ".aws/credentials", ".ssh/id_rsa",
                      "config.php", "settings.php", "secrets.json", "credentials.json",
                      "backup.sql", "dump.sql", "server.key", "private.key",
                      "site.zip", "backup.tar.gz", "debug.log", "db.sqlite3", "adminer.php"]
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
                    return httpx.Response(200, text="<html><title>Index of /uploads</title>"
                                                    "<a href='..'>Parent Directory</a></html>")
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
        assert any(f.severity == Severity.LOW and f.raw["path"] == "/manager"
                   and f.raw["status_code"] == 401 for f in findings)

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


# ---------------------------------------------------------------------------
# http_methods tests
# ---------------------------------------------------------------------------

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
                    return httpx.Response(403)        # advertised but blocked
                return httpx.Response(200, text="home")

        findings = run(self._eng(_T()))
        put = [f for f in findings if f.raw.get("method") == "PUT"]
        assert put and put[0].severity == Severity.LOW       # NOT high/critical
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
        assert calls["put"] == 0                              # no active write in passive mode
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
                    return httpx.Response(405)       # advertised declaratively, not actually handled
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
                    return httpx.Response(404)       # non-existent path, but DELETE is routed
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
        assert calls == {"delete": 0, "patch": 0}     # no active probe in passive mode
        delete = [f for f in findings if f.raw.get("method") == "DELETE"]
        assert delete and delete[0].severity == Severity.MEDIUM   # advertised-only fallback


# ---------------------------------------------------------------------------
# broken_links tests
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# port_scan tests
# ---------------------------------------------------------------------------

class TestPortScan:
    def test_open_db_port_is_high(self, base_url, monkeypatch):
        from scanner.recon import port_scan
        monkeypatch.setattr(port_scan, "_resolve", lambda host: "203.0.113.5")
        monkeypatch.setattr(port_scan, "_is_accept_all", lambda ip, timeout=1.5: False)
        # MySQL (3306) open with a banner, HTTPS (443) open, everything else closed
        monkeypatch.setattr(port_scan, "_probe_port",
                            lambda ip, port, timeout=1.5:
                            (True, "5.7.40-MySQL") if port == 3306 else
                            (True, "") if port == 443 else (False, ""))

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


# ---------------------------------------------------------------------------
# subdomain_scan tests
# ---------------------------------------------------------------------------

class TestSubdomainScan:
    def _patch(self, monkeypatch, labels, resolve, crtsh=None, fetch=None, cname=None):
        from scanner.web import subdomain_scan
        monkeypatch.setattr(subdomain_scan, "_load_labels", lambda: labels)
        monkeypatch.setattr(subdomain_scan, "_resolve", resolve)
        monkeypatch.setattr(subdomain_scan, "_crtsh", crtsh or (lambda d: set()))
        monkeypatch.setattr(subdomain_scan, "_fetch_body", fetch or (lambda eng, host: None))
        monkeypatch.setattr(subdomain_scan, "_cname_targets", cname or (lambda host: set()))
        return subdomain_scan

    def test_sensitive_subdomain_flagged(self, monkeypatch):
        def fake_resolve(host):
            return {"203.0.113.10"} if host.startswith(("www.", "staging.", "blog.")) else None
        mod = self._patch(monkeypatch, ["www", "staging", "blog"], fake_resolve)
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        assert any(f.title.startswith("Subdomains Discovered") for f in findings)
        assert any(f.severity == Severity.LOW and "staging" in f.raw.get("subdomain", "")
                   for f in findings)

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
        mod = self._patch(monkeypatch, ["www"], fake_resolve,
                          crtsh=lambda d: {"api.example.com"})
        findings = mod.run(ScanEngine("https://example.com", rate_delay=0))
        disc = [f for f in findings if f.title.startswith("Subdomains Discovered")]
        assert disc and "api.example.com" in disc[0].raw["subdomains"]

    def test_subdomain_takeover_detected(self, monkeypatch):
        """Fingerprint + DNS pointing at the service (CNAME → *.amazonaws.com) → High takeover."""
        def fake_resolve(host):
            return {"203.0.113.7"} if host == "shop.example.com" else None
        mod = self._patch(monkeypatch, ["shop"], fake_resolve,
                          fetch=lambda eng, host: "<html>NoSuchBucket</html>",
                          cname=lambda host: ({"shop.example.com.s3.amazonaws.com"}
                                              if host == "shop.example.com" else set()))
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
        mod = self._patch(monkeypatch, ["apac"], fake_resolve,
                          fetch=lambda eng, host: ("<h1>Error: Not Found</h1>The requested URL was not "
                                                   "found on this server."),
                          cname=lambda host: set())          # resolves to Google A records, no service CNAME
        findings = mod.run(ScanEngine("https://appspot.com", rate_delay=0))
        assert not any("takeover" in f.title.lower() for f in findings)

    def test_takeover_requires_dns_correlation_unbounce(self, monkeypatch):
        """A real dangling Unbounce sub (CNAME → *.unbouncepages.com + its 404) IS reported — but Medium,
        because the fingerprint is a generic 404 (verify-manually rather than High)."""
        def fake_resolve(host):
            return {"1.2.3.4"} if host.startswith("promo.") else None
        mod = self._patch(monkeypatch, ["promo"], fake_resolve,
                          fetch=lambda eng, host: "The requested URL was not found on this server.",
                          cname=lambda host: ({"abc123.unbouncepages.com"}
                                              if host.startswith("promo.") else set()))
        findings = mod.run(ScanEngine("https://victim.com", rate_delay=0))
        takeover = [f for f in findings if "takeover" in f.title.lower()]
        assert takeover and takeover[0].raw["service"] == "Unbounce"
        assert takeover[0].severity == Severity.MEDIUM      # generic fingerprint → verify, not High
        assert takeover[0].raw.get("evidence")


# ---------------------------------------------------------------------------
# cookie_analysis severity calibration
# ---------------------------------------------------------------------------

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
        assert f and f[0].severity == Severity.LOW    # non-session cookie -> not High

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


# ---------------------------------------------------------------------------
# dir_listing tests
# ---------------------------------------------------------------------------

class TestDirListing:
    def test_open_listing_is_high(self, base_url, monkeypatch):
        from scanner.web import dir_listing
        monkeypatch.setattr(dir_listing, "_candidates", lambda eng: ["/uploads/"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/uploads/":
                    return httpx.Response(200, text="<html><title>Index of /uploads</title>"
                                                    "<a href='secret.zip'>secret.zip</a></html>")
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


# ---------------------------------------------------------------------------
# clickjacking tests
# ---------------------------------------------------------------------------

class TestClickjacking:
    def test_framable_login_page_is_high(self, engine_factory, base_url):
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html><form><input type=password></form></html>"),
        })
        findings = run(eng)
        assert findings[0].severity == Severity.HIGH and "framable" in findings[0].title.lower()

    def test_xfo_deny_is_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>", headers={"x-frame-options": "DENY"}),
        })
        findings = run(eng)
        assert findings[0].severity == Severity.INFO and findings[0].raw["protected"] is True

    def test_csp_frame_ancestors_none_is_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>",
                                     headers={"content-security-policy": "frame-ancestors 'none'"}),
        })
        assert run(eng)[0].raw["protected"] is True

    def test_framable_finding_carries_evidence(self, engine_factory, base_url):
        """A framable verdict must ship a non-empty evidence proof block."""
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html><form><input type=password></form></html>"),
        })
        assert run(eng)[0].raw.get("evidence")

    def test_scheme_wide_frame_ancestors_is_not_protected(self, engine_factory, base_url):
        """frame-ancestors with a scheme-wide source (https:) lets any HTTPS origin frame → framable."""
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html><form><input type=password></form></html>",
                                     headers={"content-security-policy": "frame-ancestors https:"}),
        })
        findings = run(eng)
        assert findings[0].raw["protected"] is False and findings[0].severity == Severity.HIGH

    def test_concrete_frame_ancestors_allowlist_is_protected(self, engine_factory, base_url):
        """A concrete host allowlist (no wildcard/scheme) genuinely protects."""
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>",
                                     headers={"content-security-policy":
                                              "frame-ancestors 'self' https://trusted.example"}),
        })
        assert run(eng)[0].raw["protected"] is True

    def test_wildcard_subdomain_frame_ancestors_not_protected(self, engine_factory, base_url):
        from scanner.web.clickjacking import run
        eng = engine_factory({
            base_url: httpx.Response(200, text="<html></html>",
                                     headers={"content-security-policy": "frame-ancestors *.example.com"}),
        })
        assert run(eng)[0].raw["protected"] is False


# ---------------------------------------------------------------------------
# backup_files tests
# ---------------------------------------------------------------------------

class TestBackupFiles:
    def test_zip_archive_is_critical(self, base_url, monkeypatch):
        from scanner.web import backup_files
        monkeypatch.setattr(backup_files, "_candidates", lambda eng: ["/backup.zip"])

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/backup.zip":
                    return httpx.Response(200, content=b"PK\x03\x04rest-of-zip",
                                          headers={"content-type": "application/zip"})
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
                    return httpx.Response(200, content=b"SQLite format 3\x00rest-of-db",
                                          headers={"content-type": "application/octet-stream"})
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
                return httpx.Response(200, text="<!doctype html><html>not found</html>",
                                      headers={"content-type": "text/html"})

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
                    return httpx.Response(200, content=b"\x89PNG\r\n\x1a\nnotazip",
                                          headers={"content-type": "image/png"})
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert not [f for f in backup_files.run(eng) if f.severity == Severity.CRITICAL]


# ---------------------------------------------------------------------------
# default_creds tests
# ---------------------------------------------------------------------------

class TestDefaultCreds:
    def test_phpmyadmin_detected_advisory(self, engine_factory, base_url):
        from scanner.vulns.default_creds import run
        from scanner.web import dir_listing  # noqa: F401 - ensure package import path

        eng = engine_factory({
            f"{base_url}/phpmyadmin/": httpx.Response(
                200, text="<html><title>phpMyAdmin</title></html>"),
        })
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
        eng = engine_factory({
            f"{base_url}/zabbix/": httpx.Response(200, text="<html><title>Zabbix</title></html>"),
        })
        findings = run(eng)
        zbx = [f for f in findings if "zabbix" in f.title.lower()]
        assert zbx and zbx[0].severity == Severity.MEDIUM
        assert "Admin/zabbix" in zbx[0].raw["default_credentials"]

    def test_detection_via_www_authenticate_realm(self, engine_factory, base_url):
        """A service identified only by its WWW-Authenticate realm (401) is still detected."""
        from scanner.vulns.default_creds import run
        eng = engine_factory({
            f"{base_url}/manager/html": httpx.Response(
                401, text="", headers={"www-authenticate": 'Basic realm="Tomcat Manager Application"'}),
        })
        findings = run(eng)
        assert any("tomcat" in f.title.lower() and f.severity == Severity.MEDIUM for f in findings)

    def test_homepage_namedrop_is_not_detected(self, engine_factory, base_url):
        """A homepage that merely mentions a product in its body (a blog/marketing page) must NOT be
        fingerprinted as that root-path service."""
        from scanner.vulns.default_creds import run
        # "/" responds with a page that name-drops Grafana/Prometheus/Netdata in body text only.
        eng = engine_factory({
            base_url: httpx.Response(200, text=(
                "<html><title>Our Blog</title><body>We love Grafana, Prometheus and Netdata "
                "for monitoring — here is how we use them.</body></html>")),
        })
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


# ---------------------------------------------------------------------------
# blacklist_check tests
# ---------------------------------------------------------------------------

class TestBlacklistCheck:
    def test_listed_ip_is_flagged(self, base_url, monkeypatch):
        from scanner.web import blacklist_check
        monkeypatch.setattr(blacklist_check, "_resolve", lambda h: "203.0.113.7")
        # Listed on two IP DNSBLs, clean elsewhere.
        monkeypatch.setattr(blacklist_check, "_is_listed",
                            lambda q: q.startswith("7.113.0.203.") and "spamhaus" in q or "spamcop" in q)

        findings = blacklist_check.run(ScanEngine(base_url, rate_delay=0))
        assert findings[0].severity in (Severity.MEDIUM, Severity.HIGH)
        assert "blocklist" in findings[0].title.lower()

    def test_clean_ip_is_info(self, base_url, monkeypatch):
        from scanner.web import blacklist_check
        monkeypatch.setattr(blacklist_check, "_resolve", lambda h: "203.0.113.7")
        monkeypatch.setattr(blacklist_check, "_is_listed", lambda q: False)

        findings = blacklist_check.run(ScanEngine(base_url, rate_delay=0))
        assert len(findings) == 1 and "clean" in findings[0].title.lower()

    def test_dnsbl_error_codes_are_not_listings(self, monkeypatch):
        import socket

        from scanner.web import blacklist_check

        answers = {"a.bl": "127.0.0.2",            # genuine listing
                   "b.bl": "127.255.255.254",      # Spamhaus "public resolver" error code
                   "c.bl": "127.255.255.252",      # config-error code
                   "d.bl": "9.9.9.9"}              # not a 127.x answer

        def fake_resolve(query: str) -> str:
            if query in answers:
                return answers[query]
            raise OSError("NXDOMAIN")
        monkeypatch.setattr(socket, "gethostbyname", fake_resolve)

        assert blacklist_check._is_listed("a.bl") is True
        assert blacklist_check._is_listed("b.bl") is False   # error code, not a real listing
        assert blacklist_check._is_listed("c.bl") is False
        assert blacklist_check._is_listed("d.bl") is False
        assert blacklist_check._is_listed("missing.bl") is False


# ---------------------------------------------------------------------------
# screenshot tests
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# exploit (sqlmap launcher) tests — sqlmap is always mocked, never really run
# ---------------------------------------------------------------------------

class TestExploit:
    def _sqli(self):
        return Finding("sqli_detect", "SQLi", "", Severity.CRITICAL, "",
                       {"url": "http://t/c?id=1", "parameter": "id",
                        "sqlmap_args": ["-u", "http://t/c?id=1", "-p", "id", "--batch", "--dbs"]})

    def test_no_sqli_is_noop(self, monkeypatch):
        from scanner import exploit
        ran = {"n": 0}
        monkeypatch.setattr(exploit.subprocess, "run", lambda *a, **k: ran.__setitem__("n", ran["n"] + 1))
        exploit.offer([_make_finding(Severity.HIGH, module="headers_check")], auto=True)
        assert ran["n"] == 0

    def test_sqlmap_missing_does_not_run(self, monkeypatch):
        from scanner import exploit
        # Force "not found" regardless of whether sqlmap is installed on this machine.
        monkeypatch.setattr(exploit, "_sqlmap_path", lambda: None)
        ran = {"n": 0}
        monkeypatch.setattr(exploit.subprocess, "run", lambda *a, **k: ran.__setitem__("n", 1))
        exploit.offer([self._sqli()], auto=True)
        assert ran["n"] == 0

    def test_auto_runs_sqlmap_with_resolved_path(self, monkeypatch):
        from scanner import exploit
        monkeypatch.setattr(exploit.shutil, "which",
                            lambda name: "C:/tools/sqlmap.exe" if name == "sqlmap" else None)
        captured = {}
        monkeypatch.setattr(exploit.subprocess, "run", lambda args, **k: captured.update(args=args))
        exploit.offer([self._sqli()], auto=True)
        assert captured["args"][0] == "C:/tools/sqlmap.exe"
        assert "--dbs" in captured["args"] and "id" in captured["args"]


# ---------------------------------------------------------------------------
# db_security tests (db_scan profile)
# ---------------------------------------------------------------------------

class _All404(httpx.BaseTransport):
    def handle_request(self, request):
        return httpx.Response(404, text="nope")


class TestDbSecurity:
    def _engine(self, transport=None, params=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine("http://db.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=params or []))
        eng._client = httpx.Client(transport=transport or _All404(), follow_redirects=True, verify=False)
        return eng

    def test_open_port_3306_mysql_detected(self, monkeypatch):
        from scanner.db import db_security
        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.5")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(db_security, "_probe_port",
                            lambda ip, port, timeout=1.5: (True, "5.7.40-0ubuntu0.18") if port == 3306 else (False, ""))
        monkeypatch.setattr(db_security, "_check_tls", lambda *a: [])

        findings = db_security.run(self._engine())
        mysql = [f for f in findings if f.raw.get("engine") == "MySQL/MariaDB"
                 and f.raw.get("db_category") == "open_port"]
        assert mysql and mysql[0].raw["version"] == "5.7.40"

    def test_redis_unauthenticated_is_critical(self, monkeypatch):
        from scanner.db import db_security
        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.6")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(db_security, "_probe_port",
                            lambda ip, port, timeout=1.5: (True, "") if port == 6379 else (False, ""))
        monkeypatch.setattr(db_security, "_check_tls", lambda *a: [])

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            return b""

        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        findings = db_security.run(self._engine())
        crit = [f for f in findings if f.severity == Severity.CRITICAL and f.raw.get("engine") == "Redis"]
        assert crit and crit[0].raw["db_category"] == "unauth"

    def test_sql_error_is_critical_and_exploitable(self, monkeypatch):
        from scanner.db import db_security
        from scanner.exploit import _sqli_targets
        monkeypatch.setattr(db_security, "_resolve", lambda h: None)  # skip port scan

        class _Err(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="You have an error in your SQL syntax near '1'")

        eng = self._engine(transport=_Err(), params=["http://db.test/p?id=1"])
        findings = db_security.run(eng)
        crit = [f for f in findings if f.severity == Severity.CRITICAL and f.raw.get("db_category") == "sqli"]
        assert crit and crit[0].raw["engine"] == "MySQL"
        # The SQLi must carry a sqlmap command so --exploit can attack it.
        assert crit[0].raw["sqlmap_args"][:2] == ["-u", "http://db.test/p?id=1"]
        assert crit[0] in _sqli_targets(findings)

    def test_accept_all_host_skips_port_scan(self, monkeypatch):
        from scanner.db import db_security
        monkeypatch.setattr(db_security, "_resolve", lambda h: "203.0.113.9")
        monkeypatch.setattr(db_security, "_is_accept_all", lambda ip, timeout=1.5: True)
        # If the scan were not skipped this would mark every port open:
        monkeypatch.setattr(db_security, "_probe_port", lambda ip, port, timeout=1.5: (True, ""))

        findings = db_security.run(self._engine())
        assert not [f for f in findings if f.raw.get("db_category") == "open_port"]
        assert any("answers all ports" in f.title.lower() for f in findings)

    # --- Axis 1: broadened engine coverage ---
    def test_modern_mongodb_op_msg_detected(self, monkeypatch):
        from scanner.db import db_security
        reply = (b"\x01" * 16 + b" databases sizeOnDisk "
                 + b"\x02name\x00\x05\x00\x00\x00prod\x00"
                 + b"\x02name\x00\x06\x00\x00\x00users\x00")
        monkeypatch.setattr(db_security, "_tcp_send_recv",
                            lambda host, port, payload, timeout=3.0, read=4096: reply)
        m = db_security._check_mongodb("10.0.0.2", 27017)
        assert m and m[0].raw["db_category"] == "unauth" and m[0].raw["databases"] == ["prod", "users"]
        assert m[0].raw.get("evidence") and m[0].raw.get("exploitation")

    def test_clickhouse_unauth_detected(self):
        from scanner.db import db_security

        class _CH(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="default\nsystem\nshop\n",
                                      headers={"x-clickhouse-server-display-name": "ch01",
                                               "content-type": "text/plain"})
        ch = db_security._check_clickhouse(self._engine(transport=_CH()), "10.0.0.1", 8123)
        assert ch and ch[0].raw["db_category"] == "unauth" and "ClickHouse" in ch[0].title
        assert ch[0].raw.get("evidence") and ch[0].raw.get("exploitation")

    def test_zookeeper_four_letter_word_unauth(self, monkeypatch):
        from scanner.db import db_security
        monkeypatch.setattr(db_security, "_tcp_send_recv",
                            lambda host, port, payload, timeout=3.0, read=4096:
                            b"Zookeeper version: 3.4.10-39d3a4f\nClients:\n /10.0.0.5:52810")
        z = db_security._check_zookeeper("10.0.0.3", 2181)
        assert z and z[0].raw["engine"] == "Zookeeper" and z[0].raw.get("evidence")

    # --- Axis 3: version → CVE correlation ---
    def test_cve_correlation_fires_on_vulnerable_version_only(self):
        from scanner.db.db_security import _check_versions, _OpenPort
        vuln = _check_versions("1.2.3.4", [_OpenPort(6379, "Redis", "redis_version:6.0.5", "6.0.5")])
        assert vuln and vuln[0].raw["cve_id"] == "CVE-2022-0543" and vuln[0].raw["db_category"] == "cve"
        patched = _check_versions("1.2.3.4", [_OpenPort(6379, "Redis", "redis_version:7.2.0", "7.2.0")])
        assert not patched

    # --- Axis 3: every actionable finding is evidence-grade + carries a kill-chain ---
    def test_redis_finding_has_evidence_and_exploitation(self, monkeypatch):
        from scanner.db import db_security

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            if b"DBSIZE" in payload:
                return b":42\r\n"
            if b"KEYS" in payload:
                return b"*1\r\nsession:abc\r\n"
            return b""
        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        r = db_security._check_redis("10.0.0.9", 6379)
        assert r and r[0].raw.get("evidence")
        steps = r[0].raw.get("exploitation")
        assert isinstance(steps, list) and any("redis-cli" in s["command"] for s in steps)

    def test_build_playbook_expands_multistep_chain(self):
        from scanner.db.db_security import build_playbook
        from scanner.engine import Finding, Severity
        f = Finding(module="db_security", title="Redis unauth", description="", severity=Severity.CRITICAL,
                    raw={"db_category": "unauth", "exploitation": [
                        {"step": 1, "description": "connect", "command": "redis-cli -h h -p 6379"},
                        {"step": 2, "description": "dump", "command": "KEYS *"}]})
        plan = build_playbook([f])
        assert plan and len(plan[0]["steps"]) == 2 and plan[0]["command"].startswith("redis-cli")

    def test_connection_string_leak_is_critical_and_redacted(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            pages={"http://app.test/main.js": "const uri='mongodb://admin:s3cretPW@10.0.0.5:27017/prod';"}))

        findings = db_security._check_connstrings(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["has_credentials"] is True
        assert "***" in findings[0].raw["snippet"] and "s3cretPW" not in findings[0].raw["snippet"]

    def test_graphql_introspection_is_high(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.method == "POST" and request.url.path == "/graphql":
                    return httpx.Response(200, json={"data": {"__schema": {
                        "types": [{"name": "User"}, {"name": "Secret"}, {"name": "__Type"}]}}})
                return httpx.Response(404)

        eng = ScanEngine("http://api.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = db_security._check_graphql(eng)
        assert findings and findings[0].severity == Severity.HIGH
        assert "User" in findings[0].raw["types"] and "__Type" not in findings[0].raw["types"]

    def test_redis_config_reachable_is_rce(self, monkeypatch):
        from scanner.db import db_security

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0.5\r\n"
            if b"DBSIZE" in payload:
                return b":42\r\n"
            if b"KEYS" in payload:
                return b"*2\r\n$4\r\nuser\r\n$7\r\nsession\r\n"
            if b"CONFIG" in payload:
                return b"*2\r\n$3\r\ndir\r\n$11\r\n/var/lib/db\r\n"
            return b""

        monkeypatch.setattr(db_security, "_tcp_send_recv", fake_tcp)
        findings = db_security._check_redis("203.0.113.6", 6379)
        assert any(f.severity == Severity.CRITICAL and "remote code execution" in f.title.lower()
                   for f in findings)
        unauth = [f for f in findings if "Unauthenticated Redis" in f.title]
        assert unauth and unauth[0].raw["keys_count"] == "42"
        assert "user" in unauth[0].raw["sample_keys"]

    def test_secret_env_file_is_critical_and_redacted(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.path == "/.env":
                    return httpx.Response(
                        200, text="APP_ENV=prod\nDB_HOST=10.0.0.5\nDB_PASSWORD=SuperS3cret\n",
                        headers={"content-type": "text/plain"})
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://app.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = db_security._check_secret_files(eng, catch_all=False)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["db_category"] == "creds_leak"
        assert "SuperS3cret" not in findings[0].raw["secret_match"]
        assert "***" in findings[0].raw["secret_match"]

    def test_secret_file_html_page_is_ignored(self):
        from scanner.db import db_security

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                # SPA returns 200 HTML for everything, including /.env — must NOT flag.
                return httpx.Response(200, text="<!doctype html><html>app</html>",
                                      headers={"content-type": "text/html"})

        eng = ScanEngine("http://spa.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert db_security._check_secret_files(eng, catch_all=False) == []

    def test_playbook_and_loot_built_from_findings(self):
        from scanner.db import db_security as d
        findings = [
            d._f("SQL Injection (error-based): id (MySQL)", "x", Severity.CRITICAL, "r", "sqli",
                 sqlmap='sqlmap -u "http://t/p?id=1" -p id --batch --dbs', parameter="id"),
            d._f("Unauthenticated Redis Access: h:6379", "x", Severity.CRITICAL, "r", "unauth",
                 exploit_cmd="redis-cli -h h -p 6379", sample_keys=["user", "token"], keys_count="9"),
            d._f("Database Port Open: 3306/tcp", "x", Severity.LOW, "r", "open_port"),  # no command
        ]
        plan = d.build_playbook(findings)
        assert len(plan) == 2 and plan[0]["severity"] == "critical"
        assert any("sqlmap" in s["command"] for s in plan)
        loot = d.collect_loot(findings)
        assert any("Redis keys" in item for item in loot)

    # --- Offensive red-team layer -------------------------------------------------

    def test_attack_tag_attached_to_finding(self):
        from scanner.db import db_security as d
        f = d._f("Unauthenticated Redis", "x", Severity.CRITICAL, "r", "unauth", host="h", port=6379)
        assert f.raw.get("attack", "").startswith("T1190")

    def test_header_sqli_via_user_agent(self):
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                ua = request.headers.get("user-agent", "")
                if "'" in ua:
                    return httpx.Response(200, text="You have an error in your SQL syntax near ''")
                return httpx.Response(200, text="<html>ok</html>")

        eng = ScanEngine("http://hdr.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = d._check_injection_headers(eng, safe=False)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["parameter"] == "User-Agent"
        # Safe mode skips header injection entirely.
        assert d._check_injection_headers(eng, safe=True) == []

    def test_header_sqli_negative(self):
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>nothing reflected</html>")

        eng = ScanEngine("http://hdr.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert d._check_injection_headers(eng, safe=False) == []

    def test_nosql_authbypass_on_login_form(self):
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if b'"$ne"' in request.content:
                    return httpx.Response(200, text="<html>welcome admin</html>",
                                          headers={"set-cookie": "session=abc123; Path=/"})
                return httpx.Response(200, text="<html>invalid login</html>")

        form = Form(action="http://app.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://app.test/login")
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = d._check_nosql_authbypass(eng, safe=False)
        assert findings and findings[0].raw["db_category"] == "authbypass"
        assert findings[0].severity == Severity.CRITICAL

    def test_cloud_db_firebase_open(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.host == "myproj.firebaseio.com":
                    return httpx.Response(200, text='{"users":{"1":{"email":"a@b.c"}}}')
                return httpx.Response(404)

        eng = ScanEngine("http://site.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            pages={"http://site.test/app.js": "var c={databaseURL:'https://myproj.firebaseio.com'}"}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = d._check_cloud_db(eng)
        assert findings and findings[0].severity == Severity.CRITICAL
        assert findings[0].raw["project"] == "myproj" and findings[0].raw["db_category"] == "cloud_db"

    def test_cloud_db_firebase_locked_is_silent(self):
        from scanner.crawler import CrawlResult
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if request.url.host == "locked.firebaseio.com":
                    return httpx.Response(401, text='{"error":"Permission denied"}')
                return httpx.Response(404)

        eng = ScanEngine("http://site.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            pages={"http://site.test/x.js": "databaseURL:'https://locked.firebaseio.com'"}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_cloud_db(eng) == []

    def test_credential_reuse_success_is_critical(self, monkeypatch):
        from scanner.db import db_security as d
        monkeypatch.setattr(d, "_harvest_credentials",
                            lambda eng: [("mysql", "root", "leakedpw", "10.0.0.9", 3306)])
        monkeypatch.setattr(d, "_try_db_login", lambda *a: True)
        findings = d._exploit_cred_reuse(self._engine())
        assert findings and findings[0].raw["db_category"] == "cred_reuse"
        assert "leakedpw" not in findings[0].description  # password masked

    def test_active_extraction_gated_by_exploit(self, monkeypatch, tmp_path):
        from scanner.db import db_security as d
        monkeypatch.setattr(d, "_resolve", lambda h: "203.0.113.7")
        monkeypatch.setattr(d, "_is_accept_all", lambda ip, timeout=1.5: False)
        monkeypatch.setattr(d, "_probe_port",
                            lambda ip, port, timeout=1.5: (True, "") if port == 6379 else (False, ""))
        monkeypatch.setattr(d, "_check_tls", lambda *a: [])
        monkeypatch.setattr(d, "_loot_dir", lambda eng: tmp_path)

        def fake_tcp(host, port, payload, timeout=3.0, read=4096):
            if b"PING" in payload:
                return b"+PONG\r\n"
            if b"INFO" in payload:
                return b"redis_version:7.0\r\n"
            if b"DBSIZE" in payload:
                return b":3\r\n"
            if b"KEYS" in payload:
                return b"*1\r\n$4\r\nuser\r\n"
            if b"TYPE" in payload:
                return b"+string\r\n"
            if b"GET" in payload:
                return b"$5\r\nadmin\r\n"
            return b""

        monkeypatch.setattr(d, "_tcp_send_recv", fake_tcp)

        passive = self._engine()
        passive.exploit = False
        assert not [x for x in d.run(passive) if x.raw.get("db_category") == "extraction"]

        offensive = self._engine()
        offensive.exploit = True
        ext = [x for x in d.run(offensive) if x.raw.get("db_category") == "extraction"]
        assert ext and ext[0].raw.get("evidence_file")
        assert (tmp_path / "redis_203.0.113.7_6379.txt").exists()

    def test_nosql_not_flagged_on_sql_param(self):
        # A SQL-injectable param must NOT be double-reported as NoSQL (false positive).
        from scanner.db import db_security as d
        base_url = "http://t.test"

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                val = parse_qs(urlparse(str(req.url)).query).get("id", [""])[0]
                if val != "1":  # operator payload breaks the SQL query → SQL error
                    return httpx.Response(200, text="You have an error in your SQL syntax near '{'")
                return httpx.Response(200, text="<html>row 1</html>")

        eng = ScanEngine(base_url, rate_delay=0)
        from scanner.crawler import CrawlResult
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[f"{base_url}/p?id=1"]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        assert d._check_nosql(eng, safe=False) == []

    def test_nosql_authbypass_skips_aspnet_viewstate(self):
        # ASP.NET WebForms (MSSQL stack) must be skipped — a Mongo bypass is impossible there.
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                # Even if it 'looked' successful, the ViewState skip must prevent a finding.
                return httpx.Response(200, text="<html>welcome</html>",
                                      headers={"set-cookie": "ASP.NET_SessionId=xyz"})

        form = Form(action="http://aspnet.test/login.aspx", method="post",
                    fields={"__VIEWSTATE": "abc", "txtUser": "x", "txtPassword": "y"},
                    source_url="http://aspnet.test/login.aspx")
        eng = ScanEngine("http://aspnet.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_nosql_authbypass(eng, safe=False) == []

    def test_nosql_authbypass_no_failuretransition_is_silent(self):
        # Both baseline and attempt render the same login page → no bypass, no finding.
        from scanner.crawler import CrawlResult, Form
        from scanner.db import db_security as d

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text="<html><form>Please log in</form></html>",
                                      headers={"set-cookie": "session=new"})

        form = Form(action="http://app.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://app.test/login")
        eng = ScanEngine("http://app.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert d._check_nosql_authbypass(eng, safe=False) == []


# ---------------------------------------------------------------------------
# nmap_scan integration tests
# ---------------------------------------------------------------------------

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/>
        <service name="redis" product="Redis key-value store" version="6.0.16"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/>
        <service name="https"/></port>
    </ports>
    <os><osmatch name="Linux 5.4"/></os>
  </host>
</nmaprun>"""


class TestNmapScan:
    def test_parse_open_ports_and_os(self):
        from scanner.integrations import nmap_scan
        ports, os_guess = nmap_scan._parse(_NMAP_XML)
        by_port = {p[0]: p for p in ports}
        assert set(by_port) == {22, 6379}                       # the closed 443 is excluded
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


# ---------------------------------------------------------------------------
# gobuster_scan integration tests
# ---------------------------------------------------------------------------

_GOBUSTER_OUT = """/admin                (Status: 301) [Size: 234] [--> /admin/]
/images               (Status: 200) [Size: 1234]
/.git                 (Status: 200) [Size: 92]
/server-status        (Status: 403) [Size: 300]
"""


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


# ---------------------------------------------------------------------------
# external-tool integration wiring (standalone single-modules — not a scan profile)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# crawler tests
# ---------------------------------------------------------------------------

def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=f"<html><body>{body}</body></html>",
                          headers={"content-type": "text/html"})


class TestCrawler:
    def _site(self, base_url: str) -> dict[str, httpx.Response]:
        return {
            base_url: _html(
                '<a href="/products?id=1">P</a>'
                '<a href="/contact">C</a>'
                '<a href="https://external.com/page">E</a>'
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
        assert not _is_real_email("logo@2x.png")              # retina asset reference
        assert not _is_real_email("sprite@3x.svg")
        assert not _is_real_email("app@bundle.min.js")
        assert not _is_real_email("you@example.com")          # RFC-2606 placeholder
        assert not _is_real_email("deadbeef@o12.ingest.sentry.io")   # Sentry DSN
        assert not _is_real_email("notanemail")

    def test_max_pages_is_respected(self, engine_factory, base_url):
        from scanner.crawler import crawl

        eng = engine_factory(self._site(base_url))
        result = crawl(eng, max_depth=2, max_pages=1)
        assert len(result.pages) == 1

    def test_robots_disallow_excludes_path(self, engine_factory, base_url):
        from scanner.crawler import crawl

        site = self._site(base_url)
        site[f"{base_url}/robots.txt"] = httpx.Response(
            200, text="User-agent: *\nDisallow: /products\n"
        )
        eng = engine_factory(site)  # ignore_robots defaults to False
        result = crawl(eng, max_depth=2, max_pages=50)

        assert not any("/products" in u for u in result.parametrised_urls)
        assert not any("/products" in u for u in result.internal_links)

    def test_ignore_robots_includes_path(self, engine_factory, base_url):
        from scanner.crawler import crawl

        site = self._site(base_url)
        site[f"{base_url}/robots.txt"] = httpx.Response(
            200, text="User-agent: *\nDisallow: /products\n"
        )
        eng = engine_factory(site)
        eng.ignore_robots = True
        result = crawl(eng, max_depth=2, max_pages=50)

        assert f"{base_url}/products?id=1" in result.parametrised_urls


# ---------------------------------------------------------------------------
# scorer tests
# ---------------------------------------------------------------------------

class TestScorer:
    def test_no_findings_is_100(self):
        score, grade = calculate_score([])
        assert score == 100
        assert grade == "A"

    def test_single_critical_uses_config_penalty(self):
        """A lone critical deducts exactly SEVERITY_PENALTY['critical'] (config-driven)."""
        from config import SEVERITY_PENALTY

        score, _ = calculate_score([_make_finding(Severity.CRITICAL)])
        assert score == round(100 - SEVERITY_PENALTY["critical"])

    def test_info_findings_do_not_change_score(self):
        score, _ = calculate_score([_make_finding(Severity.INFO)] * 5)
        assert score == 100

    def test_diminishing_returns_within_module(self):
        """Findings in one module penalise less than the same findings spread out."""
        same_module = [_make_finding(Severity.CRITICAL, module="m") for _ in range(3)]
        spread      = [_make_finding(Severity.CRITICAL, module=f"m{i}") for i in range(3)]

        same_score, _   = calculate_score(same_module)
        spread_score, _ = calculate_score(spread)
        assert same_score > spread_score

    def test_five_criticals_not_mechanically_zero(self):
        """Five criticals in one module no longer collapse the score to 0."""
        findings = [_make_finding(Severity.CRITICAL, module="noisy") for _ in range(5)]
        score, _ = calculate_score(findings)
        assert score > 0

    def test_low_confidence_penalised_less(self):
        high = calculate_score([_make_finding(Severity.HIGH, confidence="high")])[0]
        low  = calculate_score([_make_finding(Severity.HIGH, confidence="low")])[0]
        assert low > high  # lower confidence ⇒ smaller penalty ⇒ higher score

    @pytest.mark.parametrize("findings,expected_grade", [
        ([], "A"),
        ([_make_finding(Severity.CRITICAL, module="a")], "B"),                       # 75
        ([_make_finding(Severity.CRITICAL, module="a"),
          _make_finding(Severity.LOW, module="b")], "C"),                            # 73
        ([_make_finding(Severity.CRITICAL, module="a"),
          _make_finding(Severity.CRITICAL, module="b")], "D"),                       # 50
        ([_make_finding(Severity.CRITICAL, module=f"m{i}") for i in range(3)], "F"), # 25
    ])
    def test_grade_boundaries(self, findings, expected_grade):
        _, grade = calculate_score(findings)
        assert grade == expected_grade

    def test_signatures_stable(self):
        from scanner.output.scorer import score_findings

        findings = [_make_finding(Severity.HIGH)]
        score, grade = calculate_score(findings)
        assert isinstance(score, int) and isinstance(grade, str)
        assert isinstance(score_findings(findings), int)


# ---------------------------------------------------------------------------
# js_recon tests
# ---------------------------------------------------------------------------

class TestJsRecon:
    def test_leaked_aws_key_and_endpoints(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import js_recon
        base = "http://js.test"
        html = '<html><head><script src="/bundle.js"></script></head></html>'
        js = ('var cfg={awsKey:"AKIAZ7Q4RXBN2VWPL3KD"};'
              'fetch("/api/internal/users");axios.get("/admin/config");')

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/bundle.js":
                    return httpx.Response(200, text=js,
                                          headers={"content-type": "application/javascript"})
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={base: html}))
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        findings = js_recon.run(eng)
        assert any(f.raw.get("type") == "AWS Access Key ID" and f.severity == Severity.CRITICAL
                   for f in findings)
        # Secret is redacted, never shown in full.
        assert all("AKIAZ7Q4RXBN2VWPL3KD" not in f.description for f in findings)
        eps = next((f for f in findings if f.raw.get("endpoints")), None)
        assert eps and "/api/internal/users" in eps.raw["endpoints"]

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


# ---------------------------------------------------------------------------
# cloud_buckets tests
# ---------------------------------------------------------------------------

class TestCloudBuckets:
    def test_open_s3_bucket_is_critical(self):
        from scanner.crawler import CrawlResult
        from scanner.recon import cloud_buckets

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "buckettest.s3.amazonaws.com":
                    return httpx.Response(200, text="<ListBucketResult><Contents><Key>"
                                                    "dump.sql</Key></Contents></ListBucketResult>")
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


# ---------------------------------------------------------------------------
# jwt_attacks tests
# ---------------------------------------------------------------------------

def _make_jwt(payload: dict, secret: str = "secret", alg: str = "HS256") -> str:
    import base64
    import hashlib
    import hmac
    import json as _json

    def b64(d):
        return base64.urlsafe_b64encode(_json.dumps(d).encode()).rstrip(b"=").decode()
    signing = f'{b64({"alg": alg, "typ": "JWT"})}.{b64(payload)}'
    if alg == "none":
        return signing + "."
    h = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), signing.encode(), h).digest()).rstrip(b"=").decode()
    return f"{signing}.{sig}"


import functools as _functools


@_functools.lru_cache(maxsize=1)
def _rsa_jwks_and_token():
    """Build (jwks_json, rs256_token): an RSA keypair published as a JWKS plus an RS256 token.

    Generated once (cached) so the suite pays the RSA key-gen cost a single time.
    """
    import base64 as _b64
    import json as _json

    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()

    def b64u_int(i: int) -> str:
        b = i.to_bytes((i.bit_length() + 7) // 8, "big")
        return _b64.urlsafe_b64encode(b).rstrip(b"=").decode()

    jwks = _json.dumps({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256",
                                  "n": b64u_int(nums.n), "e": b64u_int(nums.e)}]})

    def b64u(d) -> str:
        return _b64.urlsafe_b64encode(_json.dumps(d).encode()).rstrip(b"=").decode()
    token = f'{b64u({"alg": "RS256", "typ": "JWT"})}.{b64u({"role": "admin"})}.AAAAsignatureAAAA'
    return jwks, token


class TestJwtAttacks:
    def _jwks_engine(self, token: str, jwks: str | None, exploit: bool = False):
        """ScanEngine serving *token* in a JS page and (optionally) a JWKS at the standard path."""
        from scanner.crawler import CrawlResult
        responses = {}
        if jwks is not None:
            responses["http://jwt.test/.well-known/jwks.json"] = httpx.Response(
                200, text=jwks, headers={"content-type": "application/json"})
        eng = ScanEngine("http://jwt.test", rate_delay=0, exploit=exploit)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'var t="{token}";'}))
        eng._client = httpx.Client(transport=MockTransport(responses, default_status=404),
                                   follow_redirects=True, verify=False)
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
        assert f.verified is False                    # detection-only without --exploit
        assert "forged_token" not in f.raw
        assert f.cwe == "CWE-347"                      # auto-tagged by the module taxonomy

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
        assert f.raw.get("forged_token")              # a local HS256 PoC was minted
        assert f.raw.get("confidence") == "high"
        assert "forged" in (f.verification or "").lower()

    def test_symmetric_token_has_no_alg_confusion(self):
        from scanner.vulns import jwt_attacks
        jwks, _ = _rsa_jwks_and_token()
        tok = _make_jwt({"role": "admin"}, secret="secret")   # HS256 — not asymmetric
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
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            pages={"http://jwt.test/a.js": f'a="{none_tok}"; b="{weak_tok}"'}))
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
        tok = _make_jwt({"sub": "1234567890", "name": "John Doe", "iat": 1516239022},
                        secret="your-256-bit-secret")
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
        tok = _make_jwt({"user": "bob", "password": "hunter2"},
                        secret="b7f3c1a9e6d4f8821094aa55cc77ee33longrandom")
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        f = [x for x in jwt_attacks.run(eng) if x.raw.get("sensitive_claims")]
        assert f and f[0].severity == Severity.MEDIUM and "password" in f[0].raw["sensitive_claims"]


# ---------------------------------------------------------------------------
# auth_bypass tests
# ---------------------------------------------------------------------------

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
                    return httpx.Response(200, text=home)     # mutations route to the homepage
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert auth_bypass.run(eng) == []

    def test_mutation_to_login_page_is_not_a_bypass(self):
        """A 403 path whose mutation returns a 200 LOGIN page is not a bypass — you still must log in."""
        from scanner.vulns import auth_bypass

        login = ("<html><body><h1>Sign in</h1><form>"
                 "<input name='user'><input type='password' name='pw'></form></body></html>")

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                p = req.url.path
                if p == "/admin":
                    return httpx.Response(403, text="Forbidden")
                if p.lower().startswith("/admin"):
                    return httpx.Response(200, text=login)   # mutations land on the login form
                return httpx.Response(404, text="nf")

        eng = ScanEngine("http://ab.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert auth_bypass.run(eng) == []


# ---------------------------------------------------------------------------
# bruteforce tests (opt-in)
# ---------------------------------------------------------------------------

class TestBruteforce:
    def test_disabled_by_default(self):
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns import bruteforce
        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
        eng = ScanEngine("http://bf.test", rate_delay=0)   # bruteforce defaults to False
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

        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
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
                return httpx.Response(200, text=page)   # identical for every credential pair

        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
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
        assert any(f.raw.get("kind") == "HTTP Basic-Auth" and f.raw["password"] == "admin"
                   for f in findings)


# ---------------------------------------------------------------------------
# git_dumper tests
# ---------------------------------------------------------------------------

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
                    return httpx.Response(200, text='[remote "origin"]\n\turl = '
                                          'https://deploy:s3cretpw@github.com/acme/app.git\n')
                if p == "/.git/logs/HEAD":
                    return httpx.Response(200, text=("0"*40 + " " + "a"*40 +
                                          " Joe <joe@acme.com> 1620000000 +0000\tcommit: init\n"))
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


# ---------------------------------------------------------------------------
# wayback tests
# ---------------------------------------------------------------------------

class TestWayback:
    def test_archived_urls_and_params(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.host == "web.archive.org":
                    body = '[["original"],["http://t.test/p?id=1&q=2"],'\
                           '["http://t.test/admin/backup.sql"]]'
                    return httpx.Response(200, text=body)
                return httpx.Response(404)

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        findings = wayback.run(eng)
        info = next((f for f in findings if f.severity == Severity.INFO), None)
        assert info and "id" in info.raw["parameters"] and "q" in info.raw["parameters"]
        assert any(f.severity == Severity.MEDIUM and
                   any("backup.sql" in p for p in f.raw["paths"]) for f in findings)

    def test_no_archive_is_silent(self):
        from scanner.recon import wayback

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                return httpx.Response(200, text='[["original"]]')   # header only, no URLs

        eng = ScanEngine("http://t.test", rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=False, verify=False)
        assert wayback.run(eng) == []


# ---------------------------------------------------------------------------
# CORS severity calibration
# ---------------------------------------------------------------------------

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
        assert f and f[0].severity == Severity.LOW          # public CDN/API config — not HIGH

    def test_wildcard_with_creds_is_critical(self, base_url):
        assert any(x.severity == Severity.CRITICAL for x in self._run(base_url, "wildcard", True))

    def test_reflected_no_creds_is_medium(self, base_url):
        f = [x for x in self._run(base_url, "reflect", False) if "No Credentials" in x.title]
        assert f and f[0].severity == Severity.MEDIUM       # readable but unauthenticated → not HIGH

    def test_reflected_with_creds_is_critical(self, base_url):
        assert any(x.severity == Severity.CRITICAL for x in self._run(base_url, "reflect", True))

    def test_prefix_match_allowlist_bypass_detected(self, base_url):
        """A naive `origin.startswith('https://'+host)` allowlist is bypassed by host.evil.example."""
        from urllib.parse import urlparse

        import scanner.web.cors_check as cors
        host = urlparse(base_url).netloc

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                origin = request.headers.get("Origin", "")
                headers = {"content-type": "text/html"}
                if origin.startswith(f"https://{host}"):     # vulnerable prefix check
                    headers["access-control-allow-origin"] = origin
                    headers["access-control-allow-credentials"] = "true"
                return httpx.Response(200, text="<html></html>", headers=headers)

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        out = cors.run(eng)
        crit = [x for x in out if x.severity == Severity.CRITICAL]
        assert crit and crit[0].raw["probe_origin"].endswith(".evil.example")


class TestCveMapping:
    _NVD = {"vulnerabilities": [{"cve": {
        "id": "CVE-2021-23017", "published": "2021-05-25T00:00:00", "lastModified": "2021-06-01T00:00:00",
        "descriptions": [{"lang": "en", "value": "nginx resolver off-by-one"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"},
                                       "baseSeverity": "CRITICAL"}]},
        "weaknesses": [{"description": [{"value": "CWE-787"}]}], "references": [],
        "configurations": [{"nodes": [{"cpeMatch": [{
            "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", "vulnerable": True,
            "versionStartIncluding": "0.6.18", "versionEndExcluding": "1.21.0"}]}]}]}}]}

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


class TestWafDetect:
    @staticmethod
    def _eng(home_status: int, headers: dict | None = None, probe_status: int | None = None):
        import scanner.recon.waf_detect as waf

        class _T(httpx.BaseTransport):
            def handle_request(self, request: httpx.Request) -> httpx.Response:
                if request.url.query and probe_status is not None:      # the malicious probe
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
        eng, waf = self._eng(503, probe_status=503)        # site down, not a WAF
        assert not any("Generic WAF" in f.title for f in waf.run(eng))

    def test_payload_block_is_generic_waf(self):
        eng, waf = self._eng(200, probe_status=406)        # clean 200, malicious 406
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


# ---------------------------------------------------------------------------
# Playbook HTML rendering (clickable badge -> readable page, not raw Markdown)
# ---------------------------------------------------------------------------

class TestPlaybookHtmlRendering:
    def test_local_md_playbook_rendered_to_html(self, tmp_path):
        import re
        from pathlib import Path

        from scanner.engine import Finding, Severity
        from scanner.output.report_html import generate_html

        skilldir = tmp_path / "skills" / "exploiting-sql-injection-vulnerabilities"
        skilldir.mkdir(parents=True)
        md = skilldir / "SKILL.md"
        md.write_text("---\nname: x\ntags:\n  - sqli\n---\n# Exploit SQLi\n\n```bash\nsqlmap -u URL\n```\n",
                      encoding="utf-8")

        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [{"name": "exploiting-sql-injection-vulnerabilities",
                         "description": "Weaponize SQL injection.", "href": md.as_uri(),
                         "tags": ["sqli"], "mitre": ["T1190"]}]

        out = generate_html([f], "http://demo.test", 40, output_path=str(tmp_path / "reports"))
        report = Path(out).read_text(encoding="utf-8")
        hrefs = re.findall(r'class="ref-pill ref-play" href="([^"]+)"', report)
        assert hrefs and hrefs[0].endswith(".html")            # badge now points to rendered HTML
        pb = tmp_path / "reports" / "playbooks" / "exploiting-sql-injection-vulnerabilities.html"
        assert pb.is_file()
        page = pb.read_text(encoding="utf-8")
        assert "<pre>" in page and "sqlmap -u URL" in page      # markdown actually rendered
        assert "name: x" not in page                            # YAML frontmatter stripped

    def test_github_https_playbook_link_left_untouched(self, tmp_path):
        from scanner.engine import Finding, Severity
        from scanner.output.report_html import generate_html

        gh = "https://github.com/x/y/blob/main/skills/z/SKILL.md"
        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.HIGH)
        f.skill_refs = [{"name": "z", "description": "d", "href": gh, "tags": [], "mitre": []}]
        generate_html([f], "http://d.test", 30, output_path=str(tmp_path / "reports"))
        assert f.skill_refs[0]["href"] == gh                    # GitHub renders Markdown already

    def test_github_url_helper_resolves_bundle(self):
        from scanner.intel.skills_kb import github_url
        u = github_url("exploiting-sql-injection-vulnerabilities")
        assert u.startswith("https://github.com/") and u.endswith("SKILL.md")
        assert github_url("does-not-exist-zzz") == ""

    def test_unreadable_local_md_falls_back_to_github(self, tmp_path):
        # A local file:// SKILL.md href that cannot be read must NOT stay a raw .md link:
        # the badge is repointed to the skill's GitHub (rendered) page.
        from scanner.engine import Finding, Severity
        from scanner.intel.skills_kb import github_url
        from scanner.output.report_html import generate_html

        name = "exploiting-sql-injection-vulnerabilities"
        missing = tmp_path / "skills" / name / "SKILL.md"   # never created → unreadable
        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [{"name": name, "description": "d", "href": missing.as_uri(),
                         "tags": [], "mitre": []}]
        generate_html([f], "http://d.test", 40, output_path=str(tmp_path / "reports"))
        href = f.skill_refs[0]["href"]
        assert href == github_url(name)
        assert href.startswith("https://github.com/") and not href.startswith("file:")

    def test_missing_markdown_lib_repoints_to_github(self, tmp_path, monkeypatch):
        # When the `markdown` library is absent, a local SKILL.md cannot be rendered — the badge
        # must fall back to the GitHub page (rendered), never a raw file:// .md (the reported bug).
        import builtins

        from scanner.engine import Finding, Severity
        from scanner.intel.skills_kb import github_url
        from scanner.output.report_html import generate_html

        name = "exploiting-sql-injection-vulnerabilities"
        skilldir = tmp_path / "skills" / name
        skilldir.mkdir(parents=True)
        md = skilldir / "SKILL.md"
        md.write_text("# x\n", encoding="utf-8")             # exists locally, but markdown is missing

        real_import = builtins.__import__

        def fake_import(n, *a, **k):
            if n == "markdown":
                raise ImportError("simulated missing markdown")
            return real_import(n, *a, **k)

        monkeypatch.setattr(builtins, "__import__", fake_import)

        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [{"name": name, "description": "d", "href": md.as_uri(),
                         "tags": [], "mitre": []}]
        generate_html([f], "http://d.test", 40, output_path=str(tmp_path / "reports"))
        href = f.skill_refs[0]["href"]
        assert href == github_url(name)
        assert href.startswith("https://github.com/") and "/blob/" in href
        assert not href.startswith("file:")                 # never a raw local .md


class TestExpandedSkillMatching:
    """The 754-skill library: smarter offensive matching, curated blue-team remediation, and the
    Skills Library page — all additive and precise."""

    @pytest.fixture(autouse=True)
    def _fresh_caches(self):
        from scanner.intel import skills_kb
        caches = (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail,
                  skills_kb._load_bundle, skills_kb._skill_meta)
        for fn in caches:
            fn.cache_clear()
        yield
        for fn in caches:
            fn.cache_clear()

    def test_finding_has_remediation_refs_default(self):
        f = Finding(module="x", title="t", description="", severity=Severity.LOW)
        assert f.remediation_refs == []

    def test_curated_offensive_map_still_authoritative(self):
        from scanner.intel import skills_kb
        f = Finding(module="sqli_detect", title="SQL Injection: id", description="",
                    severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        assert [s["name"] for s in f.skill_refs][:1] == ["exploiting-sql-injection-vulnerabilities"]

    def test_offensive_fallback_is_offensive_only(self):
        """A module absent from the curated map still gets an offensive playbook (never blue-team)."""
        import config
        from scanner.intel import skills_kb
        assert "sensitive_files" not in config.MODULE_SKILL_MAP
        f = Finding(module="sensitive_files", title=".env file exposed", description="",
                    severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        names = [s["name"] for s in f.skill_refs]
        assert names, "the scorer should attach a relevant offensive playbook"
        assert all(n.startswith(skills_kb._OFFENSIVE_PREFIXES) for n in names)

    def test_broad_technique_alone_never_matches(self):
        """A shared but broad ATT&CK technique with zero lexical overlap must not attach noise."""
        from scanner.intel import skills_kb
        f = Finding(module="zz_unknown", title="Xyzzy plugh quux", description="",
                    severity=Severity.MEDIUM)
        f.mitre = ["T1190"]                       # shared by many skills; lexically irrelevant title
        assert skills_kb.match_skills(f) == []

    def test_module_keyword_beats_incidental_token(self):
        """Offline (no ATT&CK data), the module keyword is the authoritative lexical signal: it wins
        over an incidental title token so the fallback stays precise."""
        from scanner.intel import skills_kb
        f = Finding(module="sensitive_files", title=".env file exposed", description="",
                    severity=Severity.CRITICAL)
        f.mitre = []                               # force the offline, technique-less path
        names = [s["name"] for s in skills_kb.match_skills(f)]
        assert names, "a module-keyword match should attach a playbook even with no ATT&CK data"
        # The top match reflects the vuln class, not the incidental 'file' token (→ file-carving).
        assert "sensitive" in names[0]
        assert not any("carving" in n for n in names)

    def test_curated_remediation_is_blue_team(self):
        from scanner.intel import skills_kb
        f = Finding(module="sqli_detect", title="SQL Injection: id", description="",
                    severity=Severity.CRITICAL)
        skills_kb.enrich([f])
        names = [s["name"] for s in f.remediation_refs]
        assert "implementing-web-application-logging-with-modsecurity" in names
        assert all(not n.startswith(skills_kb._OFFENSIVE_PREFIXES) for n in names)

    def test_remediation_never_duplicates_offensive(self):
        from scanner.intel import skills_kb
        f = Finding(module="cloud_buckets", title="Open S3 bucket readable", description="",
                    severity=Severity.HIGH)
        skills_kb.enrich([f])
        off = {s["name"] for s in f.skill_refs}
        rem = {s["name"] for s in f.remediation_refs}
        assert off.isdisjoint(rem)

    def test_info_finding_gets_no_remediation(self):
        from scanner.intel import skills_kb
        f = Finding(module="ssl_check", title="TLS configuration", description="",
                    severity=Severity.INFO)
        assert skills_kb.match_remediation(f) == []

    def test_all_skills_accessor(self):
        from scanner.intel.skills_kb import all_skills
        sk = all_skills()
        assert len(sk) >= 100
        keys = {"name", "description", "subdomain", "tags", "mitre", "offensive", "href"}
        assert keys <= set(sk[0])

    def test_skills_library_page_builds(self):
        from scanner.intel.skills_library import _build_html
        html = _build_html()
        assert html.count('class="skill"') >= 100      # one card per skill
        assert 'id="q"' in html                          # searchable
        assert "intent off" in html and "intent def" in html   # red/blue markers
        assert "chip atk" in html                        # ATT&CK chips
        assert "<section" in html                        # grouped by subdomain

    def test_bundle_has_subdomain_and_scale(self):
        import json
        from pathlib import Path
        p = Path(__file__).resolve().parent.parent / "scanner" / "intel" / "playbooks.json"
        bundle = json.loads(p.read_text(encoding="utf-8"))
        assert len(bundle) >= 700
        assert all("subdomain" in s and "offensive" in s for s in bundle)


class TestReportRefsCollapse:
    """Per-finding detail is collapsed into an expandable <details> so the report stays scannable."""

    def test_secondary_refs_collapsed_primary_visible(self):
        from scanner.output.report_html import _refs_html
        f = Finding(module="sqli_detect", title="SQLi: id", description="x",
                    severity=Severity.CRITICAL, cwe="CWE-89", owasp="A03:2021 Injection", cvss=9.8)
        f.mitre = ["T1190"]
        f.redteam_tools = ["sqlmap"]
        f.skill_refs = [{"name": "exploiting-sql-injection-vulnerabilities",
                         "href": "https://x/y", "mitre": []}]
        f.remediation_refs = [{"name": "implementing-web-application-logging-with-modsecurity",
                               "href": "https://x/z", "mitre": []}]
        f.poc = "sqlmap -u URL --batch"
        html = _refs_html(f, "#f85149")
        before = html.split("<details")[0]      # the always-visible part
        # at-a-glance classification stays visible
        for cls in ("ref-id", "ref-cvss", "ref-cwe", "ref-owasp"):
            assert cls in before, f"{cls} should be visible up front"
        # the heavy stuff is NOT in the always-visible row …
        for cls in ("ref-mitre", "ref-tool", "ref-play", "ref-fix", "poc-block"):
            assert cls not in before, f"{cls} should be collapsed"
        # … it lives inside the <details>
        assert "<details" in html and "</details>" in html
        for cls in ("ref-mitre", "ref-tool", "ref-play", "ref-fix", "poc-block"):
            assert cls in html, f"{cls} should still be present inside the details"

    def test_no_details_for_sparse_finding(self):
        from scanner.output.report_html import _refs_html
        f = Finding(module="basic_info", title="IP Address", description="1.2.3.4",
                    severity=Severity.INFO)
        html = _refs_html(f, "#58a6ff")
        assert "<details" not in html                 # nothing to collapse
        assert '<div class="refs">' in html           # primary row (finding ID) still rendered

    def test_poc_not_duplicated_in_description_cell(self):
        from scanner.output.report_html import _findings_table_html
        f = Finding(module="sqli_detect", title="SQLi", description="param id",
                    severity=Severity.CRITICAL)
        f.poc = "sqlmap -u URL --batch"
        table = _findings_table_html([f])
        # the PoC appears once (inside the details), not also in the description cell
        assert table.count("poc-block") == 1


# ---------------------------------------------------------------------------
# hephaestus_tls — offensive TLS audit (SSLyze) — tls_scan / menu option 9
# ---------------------------------------------------------------------------

from types import SimpleNamespace as _NS  # noqa: E402


def _att(result):
    return _NS(status=_NS(name="COMPLETED"), result=result)


def _cipher(name, anon=False, ks=256, eph=None):
    return _NS(cipher_suite=_NS(name=name, openssl_name=name, is_anonymous=anon, key_size=ks),
               ephemeral_key=eph)


def _ciphers(specs):
    return _att(_NS(accepted_cipher_suites=[_cipher(*s) if isinstance(s, tuple) else _cipher(s)
                                            for s in specs]))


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
        sr = _NS(ssl_3_0_cipher_suites=_ciphers(["DES-CBC3-SHA"]),
                 tls_1_0_cipher_suites=_ciphers(["AES128-SHA"]),
                 tls_1_2_cipher_suites=_ciphers([("ECDHE-RSA-AES128-GCM-SHA256", False, 128, object())]))
        findings, supported = _analyze_protocols(sr, "t.test", 443)
        sev = {f.title: f.severity for f in findings}
        assert sev.get("SSL 3.0 Enabled") == Severity.HIGH
        assert sev.get("TLS 1.0 Enabled") == Severity.MEDIUM
        assert sev.get("TLS 1.3 Not Supported") == Severity.LOW   # 1.2 present, 1.3 absent
        assert "SSL 3.0" in supported and "TLS 1.2" in supported

    def test_weak_and_anonymous_ciphers(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers
        sr = _NS(tls_1_2_cipher_suites=_ciphers([
            ("RC4-MD5", False, 128, None),            # weak
            ("ADH-AES128-SHA", True, 128, object()),  # anonymous
            ("ECDHE-RSA-AES256-GCM-SHA384", False, 256, object())]))
        titles = {f.title: f.severity for f in _analyze_ciphers(sr, "t.test", 443)}
        assert titles.get("Anonymous/NULL Cipher Suites Accepted") == Severity.HIGH
        assert titles.get("Weak Cipher Suites Accepted") == Severity.MEDIUM

    def test_no_forward_secrecy(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers
        sr = _NS(tls_1_2_cipher_suites=_ciphers([("AES256-SHA", False, 256, None)]))   # static RSA only
        titles = [f.title for f in _analyze_ciphers(sr, "t.test", 443)]
        assert "No Forward Secrecy" in titles

    def test_forward_secrecy_present_not_flagged(self):
        from scanner.tls.hephaestus_tls import _analyze_ciphers
        sr = _NS(tls_1_2_cipher_suites=_ciphers([("ECDHE-RSA-AES128-GCM-SHA256", False, 128, object())]))
        assert "No Forward Secrecy" not in [f.title for f in _analyze_ciphers(sr, "t.test", 443)]

    def test_known_tls_vulnerabilities(self):
        from scanner.tls.hephaestus_tls import _analyze_vulns
        sr = _NS(heartbleed=_att(_NS(is_vulnerable_to_heartbleed=True)),
                 openssl_ccs_injection=_att(_NS(is_vulnerable_to_ccs_injection=True)),
                 robot=_att(_NS(robot_result=_NS(name="VULNERABLE_STRONG_ORACLE"))),
                 tls_compression=_att(_NS(supports_compression=True)),
                 session_renegotiation=_att(_NS(supports_secure_renegotiation=False)))
        sev = {f.title.split(" (")[0]: f.severity for f in _analyze_vulns(sr, "t.test", 443)}
        assert sev.get("Heartbleed") == Severity.CRITICAL
        assert sev.get("OpenSSL CCS Injection") == Severity.HIGH
        assert sev.get("ROBOT Attack Exposure") == Severity.HIGH
        assert sev.get("TLS Compression Enabled") == Severity.MEDIUM
        assert sev.get("Insecure Renegotiation Supported") == Severity.MEDIUM

    def test_certificate_findings(self):
        from scanner.tls.hephaestus_tls import _cert_findings
        # expired (also fails chain validation) + hostname mismatch — must NOT double-report untrusted
        exp = {"days_left": -5, "expiry": "2020-01-01", "subject": "CN=old",
               "hostname_match": False, "self_signed": False, "trusted": False, "weak_sig": False}
        sev = {f.title: f.severity for f in _cert_findings(exp, "t.test", 443)}
        assert sev.get("Certificate Expired") == Severity.HIGH
        assert sev.get("Certificate Hostname Mismatch") == Severity.HIGH
        assert "Untrusted Certificate Chain" not in sev    # expiry already explains the untrust
        # genuinely untrusted (unknown CA) but valid dates and not self-signed -> still reported
        unk = {"days_left": 200, "expiry": "x", "subject": "CN=ok", "hostname_match": True,
               "self_signed": False, "trusted": False, "weak_sig": False}
        assert any(f.title == "Untrusted Certificate Chain" for f in _cert_findings(unk, "t.test", 443))
        # self-signed
        ss = {"days_left": 200, "expiry": "x", "subject": "CN=self", "hostname_match": True,
              "self_signed": True, "trusted": False, "weak_sig": False}
        assert any(f.title == "Self-Signed / Untrusted Certificate" and f.severity == Severity.HIGH
                   for f in _cert_findings(ss, "t.test", 443))
        # weak signature -> MEDIUM
        ws = {"days_left": 200, "expiry": "x", "subject": "CN=ok", "hostname_match": True,
              "self_signed": False, "trusted": True, "weak_sig": True, "sig": "sha1"}
        assert any(f.title == "Weakly Signed Certificate" and f.severity == Severity.MEDIUM
                   for f in _cert_findings(ws, "t.test", 443))
        # all good -> INFO valid chain
        ok = {"days_left": 200, "expiry": "x", "subject": "CN=ok", "hostname_match": True,
              "self_signed": False, "trusted": True, "weak_sig": False}
        valid = _cert_findings(ok, "t.test", 443)
        assert valid and valid[0].severity == Severity.INFO

    def test_finding_carries_offensive_schema(self):
        from scanner.tls.hephaestus_tls import _analyze_vulns
        f = _analyze_vulns(_NS(heartbleed=_att(_NS(is_vulnerable_to_heartbleed=True))), "t.test", 443)[0]
        assert f.module == "hephaestus_tls" and f.cwe and f.owasp.startswith("A02:2021")
        assert f.raw["offensive_impact"] and f.raw["evidence"] and f.raw["references"]
        assert f.raw["affected_component"] == "TLS/SSL endpoint (t.test:443)"
        assert "T1557" in f.mitre

    def test_run_graceful_when_host_unresolvable(self):
        from scanner.tls import hephaestus_tls
        eng = _NS(url="https://nonexistent.invalid.host.local")
        fs = hephaestus_tls.run(eng)
        assert len(fs) == 1 and fs[0].severity == Severity.INFO and "Skipped" in fs[0].title


# ---------------------------------------------------------------------------
# Hades v1.0 polish — entry point, reports, confidence, graceful install
# ---------------------------------------------------------------------------

class TestReportJsonContract:
    """Lock the JSON report's downstream contract: top-level shape, severity counts, coverage
    passthrough, and the verified/verification proof fields."""

    def test_top_level_structure_and_counts(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        findings = [
            Finding("xxe_detect", "XXE", "d", Severity.HIGH, raw={"confidence": "high"}),
            Finding("graphql_detect", "GraphQL introspection", "d", Severity.MEDIUM, raw={}),
            Finding("headers_check", "note", "d", Severity.INFO, raw={}),
        ]
        coverage = {"modules": {"run": 5, "skipped": 1}, "surface": {"params": 3}}
        out = generate_json(findings, "http://t.test", 61, output_path=str(tmp_path), coverage=coverage)
        data = json.load(open(out, encoding="utf-8"))
        for k in ("scan_date", "target", "score", "grade", "findings_count", "coverage",
                  "attack_path", "findings"):
            assert k in data, f"missing top-level key {k}"
        assert data["target"] == "http://t.test" and data["score"] == 61
        assert data["coverage"] == coverage                    # passed through verbatim
        assert data["findings_count"]["high"] == 1
        assert data["findings_count"]["medium"] == 1
        assert data["findings_count"]["info"] == 1
        assert len(data["findings"]) == 3

    def test_verified_proof_serialised(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        f = Finding("sqli_detect", "SQLi", "d", Severity.CRITICAL,
                    raw={"verified": True, "verification": "boolean split confirmed",
                         "confidence": "high"})
        out = generate_json([f], "http://t.test", 30, output_path=str(tmp_path))
        fj = json.load(open(out, encoding="utf-8"))["findings"][0]
        assert fj["verified"] is True and fj["verification"] == "boolean split confirmed"

    def test_unverified_finding_serialises_false(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        f = Finding("headers_check", "Missing header", "d", Severity.LOW, raw={})
        out = generate_json([f], "http://t.test", 90, output_path=str(tmp_path))
        fj = json.load(open(out, encoding="utf-8"))["findings"][0]
        assert fj["verified"] is False


class TestConfigFile:
    """hades.toml project defaults: loading, key validation, and CLI precedence."""

    def _write(self, tmp_path, text):
        p = tmp_path / "hades.toml"
        p.write_text(text, encoding="utf-8")
        return str(p)

    def test_load_hades_table(self, tmp_path):
        from scanner.config_file import load_config
        path = self._write(tmp_path, '[hades]\nprofile = "full"\nthreads = 20\nno_open = true\n')
        cfg = load_config(path)
        assert cfg == {"profile": "full", "threads": 20, "no_open": True}

    def test_load_flat_top_level_keys(self, tmp_path):
        from scanner.config_file import load_config
        path = self._write(tmp_path, 'profile = "passive"\nscope = ["*.ex.com"]\n')
        cfg = load_config(path)
        assert cfg["profile"] == "passive" and cfg["scope"] == ["*.ex.com"]

    def test_missing_file_is_empty_not_fatal(self, tmp_path):
        from scanner.config_file import load_config
        assert load_config(str(tmp_path / "nope.toml")) == {}
        assert load_config(None) == {}

    def test_malformed_toml_is_ignored(self, tmp_path):
        from scanner.config_file import load_config
        path = self._write(tmp_path, "this is = = not valid toml [[[")
        assert load_config(path) == {}

    def test_find_config_prefers_explicit_then_local(self, tmp_path, monkeypatch):
        from scanner.config_file import find_config
        explicit = self._write(tmp_path, "[hades]\n")
        assert find_config(explicit) == explicit
        monkeypatch.chdir(tmp_path)
        assert find_config(None) == "hades.toml"          # ./hades.toml picked up
        (tmp_path / "hades.toml").unlink()
        assert find_config(None) is None

    def test_select_defaults_filters_unknown_and_normalises_hyphens(self):
        from scanner.config_file import select_defaults
        cfg = {"profile": "full", "ignore-file": ".hadesignore", "totally_unknown": 1}
        valid = {"profile", "ignore_file", "threads"}
        out = select_defaults(cfg, valid)
        assert out == {"profile": "full", "ignore_file": ".hadesignore"}   # unknown dropped, hyphen→_

    def test_cli_flag_overrides_config_default(self, tmp_path):
        from main import _parse_args_with_config, build_parser
        self._write(tmp_path, '[hades]\nthreads = 25\nprofile = "full"\n')
        import os
        cwd = os.getcwd()
        try:
            os.chdir(tmp_path)
            # No CLI threads → config's 25 applies.
            import sys
            argv = sys.argv
            sys.argv = ["hades"]
            try:
                args, path = _parse_args_with_config(build_parser())
                assert args.threads == 25 and args.profile == "full" and path == "hades.toml"
                # Explicit --threads wins over the config default.
                sys.argv = ["hades", "--threads", "99"]
                args2, _ = _parse_args_with_config(build_parser())
                assert args2.threads == 99
            finally:
                sys.argv = argv
        finally:
            os.chdir(cwd)

    def test_config_flag_registered(self):
        from main import build_parser
        ns = build_parser().parse_args(["--config", "x.toml"])
        assert ns.config == "x.toml"


class TestReportSchema:
    """The published JSON Schema (``hades --schema``) must stay in lockstep with the real report."""

    def _assert(self, cond, msg):
        assert cond, msg

    def _check_type(self, value, spec):
        """Minimal, dependency-free JSON-Schema type check (handles our subset)."""
        t = spec.get("type")
        if t is None:
            return True
        types = t if isinstance(t, list) else [t]
        ok = False
        for name in types:
            if name == "null":
                ok = ok or value is None
            elif name == "string":
                ok = ok or isinstance(value, str)
            elif name == "integer":
                ok = ok or (isinstance(value, int) and not isinstance(value, bool))
            elif name == "number":
                ok = ok or (isinstance(value, (int, float)) and not isinstance(value, bool))
            elif name == "boolean":
                ok = ok or isinstance(value, bool)
            elif name == "array":
                ok = ok or isinstance(value, list)
            elif name == "object":
                ok = ok or isinstance(value, dict)
        return ok

    def _validate(self, data, schema):
        """Recursively validate required keys + declared types against our schema subset."""
        for req in schema.get("required", []):
            self._assert(req in data, f"missing required key: {req}")
        for key, spec in schema.get("properties", {}).items():
            if key not in data:
                continue
            val = data[key]
            self._assert(self._check_type(val, spec),
                         f"type mismatch for {key}: {val!r} vs {spec.get('type')}")
            if spec.get("type") == "array" and isinstance(val, list) and "items" in spec \
                    and isinstance(spec["items"], dict) and spec["items"].get("properties"):
                for item in val:
                    if isinstance(item, dict):
                        self._validate(item, spec["items"])
            if spec.get("type") == "object" and isinstance(val, dict) and spec.get("properties"):
                self._validate(val, spec)

    def test_schema_dump_is_valid_json(self):
        import json

        from scanner.output.report_schema import SCHEMA_VERSION, schema_json
        doc = json.loads(schema_json())
        assert doc["x-hades-schema-version"] == SCHEMA_VERSION
        assert doc["type"] == "object"
        assert "findings" in doc["properties"]

    def test_generated_report_matches_schema(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        from scanner.output.report_schema import get_schema
        findings = [
            Finding("sqli_detect", "SQLi in id", "d", Severity.CRITICAL,
                    raw={"verified": True, "verification": "boolean split", "confidence": "high",
                         "retest": "still-present", "first_seen": "2026-11-16T00:00:00+00:00",
                         "days_open": 12}),
            Finding("headers_check", "Missing HSTS", "d", Severity.LOW, raw={}),
        ]
        coverage = {"counts": {"ran": 10}, "surface": {"params": 2}}
        retest = {"baseline": False, "previous_date": "2026-11-16T00:00:00+00:00",
                  "previous_score": 70, "previous_grade": "C",
                  "new": [], "still_present": findings[:1], "fixed": []}
        out = generate_json(findings, "http://t.test", 42, output_path=str(tmp_path),
                            retest=retest, coverage=coverage)
        data = json.load(open(out, encoding="utf-8"))
        self._validate(data, get_schema())            # dependency-free structural check

    def test_against_jsonschema_if_available(self, tmp_path):
        import json
        jsonschema = pytest.importorskip("jsonschema")
        from scanner.output.report_json import generate_json
        from scanner.output.report_schema import get_schema
        f = Finding("xss_detect", "Reflected XSS in q", "d", Severity.HIGH, raw={"confidence": "high"})
        out = generate_json([f], "http://t.test", 55, output_path=str(tmp_path))
        data = json.load(open(out, encoding="utf-8"))
        jsonschema.validate(data, get_schema())        # full draft-2020-12 validation when present

    def test_schema_flag_registered(self):
        from main import build_parser
        ns = build_parser().parse_args(["--schema"])
        assert ns.schema is True


class TestV1Polish:
    def test_every_finding_has_a_confidence(self):
        # A module that sets no confidence still gets one, derived from severity.
        assert Finding("m", "t", "d", Severity.HIGH).raw["confidence"] == "high"
        assert Finding("m", "t", "d", Severity.MEDIUM).raw["confidence"] == "medium"
        assert Finding("m", "t", "d", Severity.INFO).raw["confidence"] == "low"
        # An explicit confidence is preserved.
        assert Finding("m", "t", "d", Severity.HIGH, raw={"confidence": "low"}).raw["confidence"] == "low"

    def test_json_report_schema_and_always_written(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        f = Finding("hephaestus_tls", "TLS 1.0 Enabled", "d", Severity.MEDIUM,
                    cwe="CWE-326", owasp="A02:2021 Cryptographic Failures", mitre=["T1557"],
                    raw={"confidence": "high", "evidence": ["Protocol: TLS 1.0"],
                         "references": ["https://example/ref"]})
        out = generate_json([f], "http://t.test", 55, output_path=str(tmp_path))
        fj = json.load(open(out, encoding="utf-8"))["findings"][0]
        for k in ("severity", "confidence", "cwe", "owasp", "mitre_attack", "evidence",
                  "references", "recommendation", "poc"):
            assert k in fj, f"missing JSON key: {k}"
        assert fj["confidence"] == "high" and fj["evidence"] == ["Protocol: TLS 1.0"]

    def test_pdf_output_was_removed(self):
        import main
        assert not hasattr(main, "OUTPUT_FORMATS")
        with pytest.raises(SystemExit):                 # --output flag no longer exists
            main.build_parser().parse_args(["--output", "pdf"])

    def test_favicon_graceful_without_mmh3(self, monkeypatch):
        from scanner.web import favicon_hash
        monkeypatch.setattr(favicon_hash, "mmh3", None)
        fs = favicon_hash.run(_NS(url="http://t.test"))
        assert len(fs) == 1 and fs[0].severity == Severity.INFO and "Skipped" in fs[0].title

    def test_whois_graceful_without_lib(self, monkeypatch):
        from scanner.recon import whois_lookup
        monkeypatch.setattr(whois_lookup, "whois", None)
        fs = whois_lookup.run(_NS(url="http://t.test"))
        assert len(fs) == 1 and fs[0].severity == Severity.INFO and "Skipped" in fs[0].title

    def test_print_report_paths_runs(self):
        from scanner.output.console import print_report_paths
        print_report_paths("reports/x.html", "reports/x.json", "logs/x.log")   # must not raise

    def test_cli_entrypoint_exists(self):
        import hades
        import main
        assert callable(main.cli) and hasattr(hades, "cli")


# ---------------------------------------------------------------------------
# RedTeam Arsenal — reference page (menu option 666 / --arsenal)
# ---------------------------------------------------------------------------

class TestRedTeamArsenal:
    def test_tool_data_integrity(self):
        from scanner.arsenal.arsenal_data import CATEGORIES
        from scanner.arsenal.redteam_arsenal import _tool_url
        assert len(CATEGORIES) >= 18
        total = linked = nolink = 0
        for c in CATEGORIES:
            assert c["icon"] and c["name"] and c["attack"] and c["tools"]
            for (name, desc, url, star) in c["tools"]:
                total += 1
                assert name and desc and isinstance(star, bool)
                resolved = _tool_url(url)
                if url is None:
                    nolink += 1
                    assert resolved == ""                 # no link is ever invented
                else:
                    linked += 1
                    assert resolved.startswith(("http://", "https://"))   # a real project link
        assert total >= 150
        # Almost every tool now carries a real link; only built-ins/bundles have none.
        assert nolink <= 12 and linked >= total - 12

    def test_html_page_generation(self, tmp_path):
        from pathlib import Path

        from scanner.arsenal.redteam_arsenal import generate_arsenal
        out = generate_arsenal(output_path=str(tmp_path))
        assert out and out.endswith("hades_redteam_arsenal.html")
        page = Path(out).read_text(encoding="utf-8")
        for needle in ("RED", "Active Directory", "Sqlmap", "BloodHound",
                       "github.com/projectdiscovery/nuclei", 'id="q"', "★"):
            assert needle in page, f"missing in arsenal page: {needle}"

    def test_open_arsenal_does_not_open_browser(self, monkeypatch):
        import scanner.arsenal.redteam_arsenal as arsenal
        called = {"open": False}
        monkeypatch.setattr(arsenal.webbrowser, "open", lambda *a, **k: called.__setitem__("open", True))
        path = arsenal.open_arsenal(open_browser=False)
        assert path and not called["open"]

    def test_arsenal_flag_registered(self):
        import main
        assert main.build_parser().parse_args(["--arsenal"]).arsenal is True


class _RecordTransport(httpx.BaseTransport):
    """Mock transport that records every request (prefix-matched responses)."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.requests: list = []

    def handle_request(self, request: httpx.Request):
        self.requests.append(request)
        u = str(request.url)
        for key, resp in self.responses.items():
            if u.startswith(key):
                return resp
        return httpx.Response(404, text="")


class _FreshTransport(httpx.BaseTransport):
    """Builds a FRESH response per call (so self-baseline re-fetches work); handler(url) -> body|None."""

    def __init__(self, handler):
        self.handler = handler

    def handle_request(self, request: httpx.Request):
        body = self.handler(str(request.url))
        return httpx.Response(404, text="") if body is None else httpx.Response(200, html=body)


class TestAuthenticatedSession:
    def _engine(self, transport) -> ScanEngine:
        eng = ScanEngine("https://example.com", rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_login_establishes_session_and_replays_csrf(self):
        login_form = ('<form method="post" action="/login">'
                      '<input type="hidden" name="csrf" value="tok123">'
                      '<input name="username"><input type="password" name="password"></form>')
        t = _RecordTransport({
            "https://example.com/login": httpx.Response(
                200, html=login_form, headers={"set-cookie": "session=abc; Path=/"}),
            "https://example.com": httpx.Response(200, html="<p>Welcome admin — Logout</p>"),
        })
        eng = self._engine(t)
        eng.login_url, eng.login_data, eng.login_check = (
            "/login", "username=admin&password=secret", "Logout")
        eng._establish_session()
        assert eng.authenticated is True
        assert eng._client.cookies.get("session") == "abc"     # cookie persisted in the shared jar
        posts = [r for r in t.requests if r.method == "POST"]
        assert posts, "a login POST should have been sent"
        body = posts[0].content
        assert b"username=admin" in body and b"password=secret" in body
        assert b"csrf=tok123" in body                           # hidden CSRF field replayed
        eng.close()

    def test_login_not_confirmed_when_check_absent(self):
        t = _RecordTransport({
            "https://example.com/login": httpx.Response(
                200, html='<form method="post" action="/login"><input name="username"></form>'),
            "https://example.com": httpx.Response(200, html="<p>Please log in</p>"),
        })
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
        assert r.text == "ANON"          # routed through the anonymous client …
        assert not sess.requests         # … and never touched the session client
        eng.close()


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
        return ("<html><body>" + self._NAV + "<h1>Account</h1><p>Owner: " + owner +
                "</p><footer>(c) corp test corp test corp test</footer></body></html>")

    def test_idor_enumeration_detected(self):
        from scanner.vulns import idor_detect
        eng = self._eng({
            "https://example.com/account?id=5": httpx.Response(200, html=self._record("Alice Anderson 5")),
            "https://example.com/account?id=6": httpx.Response(200, html=self._record("Robert Brown 6")),
        })
        self._crawl(eng, ["https://example.com/account?id=5"])
        findings = idor_detect.run(eng)
        assert findings, "expected an IDOR enumeration finding"
        f = findings[0]
        assert f.module == "idor_detect" and f.severity.value == "high"
        assert "id=6" in f.raw.get("proof_url", "")
        assert "authorization check" in f.recommendation.lower()   # actionable remediation present
        eng.close()

    def test_bola_missing_authz_detected(self):
        from scanner.vulns import idor_detect
        obj = "<html><body>" + ("private account record " * 50) + "<p>Owner id 10</p></body></html>"
        eng = self._eng({"https://example.com/doc?id=10": httpx.Response(200, html=obj)})
        eng._anon_client = httpx.Client(
            transport=MockTransport({"https://example.com/doc?id=10": httpx.Response(200, html=obj)}),
            follow_redirects=True, verify=False)
        eng.authenticated = True
        self._crawl(eng, ["https://example.com/doc?id=10"])
        findings = idor_detect.run(eng)
        assert any("without a session" in f.title for f in findings)
        eng.close()

    def test_no_fp_on_identical_pages(self):
        from scanner.vulns import idor_detect
        same = "<html><body>" + ("catalogue product page " * 50) + "</body></html>"
        eng = self._eng({
            "https://example.com/p?id=5": httpx.Response(200, html=same),
            "https://example.com/p?id=6": httpx.Response(200, html=same),
        })
        self._crawl(eng, ["https://example.com/p?id=5"])
        assert idor_detect.run(eng) == []          # identical objects (ratio ~1.0) → not flagged
        eng.close()

    def test_non_id_params_ignored(self):
        from scanner.vulns import idor_detect
        # 'cat' is not an object-reference name → never probed (keeps catalogue params out of noise).
        eng = self._eng({
            "https://example.com/list?cat=5": httpx.Response(200, html=self._record("A 5")),
            "https://example.com/list?cat=6": httpx.Response(200, html=self._record("B 6")),
        })
        self._crawl(eng, ["https://example.com/list?cat=5"])
        assert idor_detect.run(eng) == []
        eng.close()

    def test_skipped_in_safe_mode(self):
        import config
        from scanner.vulns import idor_detect
        eng = self._eng({"https://example.com/account?id=5": httpx.Response(200, html="x" * 400)},
                        rate_delay=config.SAFE_MODE_RATE_DELAY)
        self._crawl(eng, ["https://example.com/account?id=5"])
        assert idor_detect.run(eng) == []
        eng.close()

    # ── JSON / API awareness ──────────────────────────────────────────────
    def test_idor_json_api_enumeration(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import idor_detect
        def obj(i, name):
            return httpx.Response(200, json={"id": i, "name": name, "email": f"{name}@corp.test",
                                             "role": "user"})
        eng = self._eng({
            "https://example.com/api/users/5": obj(5, "alice"),
            "https://example.com/api/users/6": obj(6, "bob"),
        })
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
            follow_redirects=True, verify=False)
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
        assert idor_detect.run(eng) == []          # token-only churn must NOT look like another object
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
        eng._anon_client = httpx.Client(transport=MockTransport(anon_responses),
                                        follow_redirects=True, verify=False)
        eng.authenticated = True
        eng.exploit = exploit
        return eng

    _LOGIN = ('<html><body>Please sign in'
              '<form><input type="password" name="pw"></form></body></html>')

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
        assert idor_detect.active_idor_confirmation_enabled(eng) is False     # needs --exploit
        eng.exploit = True
        eng.authenticated = False
        assert idor_detect.active_idor_confirmation_enabled(eng) is False     # needs a session
        eng.close()
        safe = ScanEngine("https://example.com", rate_delay=config.SAFE_MODE_RATE_DELAY)
        safe.authenticated = True
        safe.exploit = True
        assert idor_detect.active_idor_confirmation_enabled(safe) is False    # safe mode closes it
        safe.close()

    def test_menu_option_11_maps_to_auth_idor(self):
        from unittest.mock import patch

        import main
        with patch("main.Prompt.ask", return_value="11"):
            assert main.prompt_scan_choice() == ("auth_idor", None)

    def test_extract_login_form_parses_real_form(self):
        from bs4 import BeautifulSoup

        import main
        html = ('<form action="/do_login" method="post">'
                '<input type="hidden" name="csrf" value="x">'
                '<input type="text" name="pseudo"><input type="password" name="mdp"></form>')
        action, uf, pf = main._extract_login_form(BeautifulSoup(html, "html.parser"),
                                                  "https://site.tld/login")
        assert action == "https://site.tld/do_login" and uf == "pseudo" and pf == "mdp"

    def test_discover_login_searches_root_not_deep_path(self):
        from unittest.mock import patch

        import main
        # Target is a deep /signup/ page, but discovery must search the site ROOT and follow the
        # homepage 'login' link — not read the signup form on the targeted page.
        home = '<html><a href="/connexion">Se connecter</a><a href="/about">About</a></html>'
        login = ('<form action="/auth" method="post">'
                 '<input name="pseudo"><input type="password" name="mdp"></form>')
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
        with patch("main._discover_login", return_value=None), \
             patch("main._autodetect_login_form", return_value=None), \
             patch("main.Prompt.ask", side_effect=answers):
            url, data, check = main.prompt_login("https://t")
        assert url == "https://t/login"
        assert data == "pseudo=testhades&password=hades31"   # field names typed manually
        assert check == "Déconnexion"

    def test_prompt_login_autodiscovers_login_page(self):
        from unittest.mock import patch

        import main
        # The login page + fields are found from just the site URL; the user accepts (Enter) and
        # only types the values.
        answers = ["https://t/do_login", "", "testhades", "", "hades31", "Logout"]
        with patch("main._discover_login", return_value=("https://t/do_login", "pseudo", "pwd")), \
             patch("main.Prompt.ask", side_effect=answers):
            url, data, check = main.prompt_login("https://t")
        assert url == "https://t/do_login"                   # discovered submit action is used
        assert data == "pseudo=testhades&pwd=hades31"        # discovered field names applied

    def test_prompt_login_blank_url_cancels(self):
        from unittest.mock import patch

        import main
        with patch("main._discover_login", return_value=None), \
             patch("main.Prompt.ask", side_effect=[""]):
            assert main.prompt_login("https://t") == (None, None, None)

    def test_idor_wired(self):
        import config
        from scanner.output.console import _VERIFIABLE_MODULES
        assert "scanner.vulns.idor_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["idor_detect"]["cwe"] == "CWE-639"
        assert "idor_detect" in _VERIFIABLE_MODULES
        assert main_login_flags_registered()


def main_login_flags_registered() -> bool:
    import main
    ns = main.build_parser().parse_args(
        ["--url", "https://x", "--login-url", "/login", "--login-data", "u=a&p=b", "--login-check", "Logout"])
    return ns.login_url == "/login" and ns.login_data == "u=a&p=b" and ns.login_check == "Logout"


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
                time.sleep(1.0)                          # far past the 0.3s budget
                return []
            return [Finding(module=path, title=f"f-{path}", description="", severity=Severity.LOW)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run)
        start = time.monotonic()
        findings = eng.run_scan()
        elapsed = time.monotonic() - start

        names = sorted(f.module for f in findings)
        assert names == ["fast_a", "fast_c"]             # the OK modules' findings are returned
        assert elapsed < 0.9                             # did NOT wait for the 1s hang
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
        findings = eng.run_scan()                        # must not raise
        assert [f.module for f in findings] == ["good"]
        statuses = {s["name"]: s["status"] for s in eng._run_stats}
        assert statuses == {"good": "ok", "boom": "error"}
        eng.close()

    def test_run_summary_stats_recorded(self, monkeypatch):
        eng = self._engine(["m1", "m2"])
        monkeypatch.setattr(ScanEngine, "_run_module",
                            lambda self, path: [Finding(module=path, title="t", description="",
                                                        severity=Severity.LOW)])
        eng.run_scan()
        assert len(eng._run_stats) == 2
        assert all({"name", "seconds", "count", "status"} <= set(s) for s in eng._run_stats)
        assert sum(s["count"] for s in eng._run_stats) == 2
        eng.close()


class _CountingTransport(httpx.BaseTransport):
    """Counts requests per URL; returns a fixed status (default 200 'ok')."""

    def __init__(self, status: int = 200):
        self.status = status
        self.count: dict[str, int] = {}

    def handle_request(self, request: httpx.Request):
        u = str(request.url)
        self.count[u] = self.count.get(u, 0) + 1
        return httpx.Response(self.status, text="ok")


class _BoomTransport(httpx.BaseTransport):
    """Simulates an unreachable host (connection refused)."""

    def handle_request(self, request: httpx.Request):
        raise httpx.ConnectError("connection refused")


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
            eng.get()                                # homepage ×5 → one fetch
        for _ in range(3):
            eng.get("/robots.txt")                   # robots ×3 → one fetch
        assert t.count["https://example.com"] == 1
        assert t.count["https://example.com/robots.txt"] == 1
        eng.close()

    def test_non_allowlisted_and_kwargs_gets_not_cached(self):
        t = _CountingTransport()
        eng = self._engine(t)
        for _ in range(2):
            eng.get("/dir/probe")                    # not allowlisted → not cached
        for _ in range(2):
            eng.get(headers={"X-Probe": "1"})        # kwargs → not cached (even for the homepage)
        assert t.count["https://example.com/dir/probe"] == 2
        assert t.count["https://example.com"] == 2
        eng.close()

    def test_preflight_aborts_on_unreachable_host(self):
        eng = self._engine(_BoomTransport(), profile="full")
        assert eng.run_scan() == []                  # connection error → abort, no modules run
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
        assert ran["n"] == 2 and len(findings) == 2   # the 500 root did NOT abort the scan
        eng.close()

    def test_preflight_skipped_for_non_web_profile(self, monkeypatch):
        eng = self._engine(_BoomTransport(), profile="db_scan")
        ran = {"n": 0}
        monkeypatch.setattr(ScanEngine, "_run_module",
                            lambda self, path: ran.__setitem__("n", ran["n"] + 1) or [])
        monkeypatch.setattr("scanner.engine.PROFILE_MODULES", {"db_scan": ["db"], "full": ["x"]})
        eng.run_scan()                               # must NOT abort despite the unreachable HTTP root
        assert ran["n"] == 1
        eng.close()

    def test_preflight_skipped_for_single_module_run(self, monkeypatch):
        eng = self._engine(_BoomTransport(), modules=["only_one"])
        ran = {"n": 0}
        monkeypatch.setattr(ScanEngine, "_run_module",
                            lambda self, path: ran.__setitem__("n", ran["n"] + 1) or [])
        eng.run_scan()                               # explicit --module run → no pre-flight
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
        for _ in range(3):                           # 3 consecutive timeouts trip the breaker
            with pytest.raises(httpx.HTTPError):
                eng.request("GET", "https://example.com/x")
        assert t.n == 3
        with pytest.raises(httpx.ConnectError):      # breaker open → fast-fail, transport NOT hit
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
        for _ in range(2):                           # 2 fails — below the threshold of 3
            with pytest.raises(httpx.HTTPError):
                eng.request("GET", "https://example.com/x")
        f.fail = False
        assert eng.request("GET", "https://example.com/x").status_code == 200   # success resets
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
        serial = measure(1)             # one lane → ~ (n-1)*0.05 ≈ 0.45s
        concurrent = measure(5)         # five lanes → bursts, far faster
        assert concurrent < serial / 3

    def test_safe_mode_is_a_single_polite_lane(self):
        import config
        eng = ScanEngine("https://x", rate_delay=config.SAFE_MODE_RATE_DELAY)
        assert eng._rate_limiter._burst == 1                       # strictly serial when polite
        assert eng._rate_limiter._delay == config.SAFE_MODE_RATE_DELAY   # is_safe_mode() still works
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
            assert is_safe_mode(object()) is False                 # no engine API → graceful False
        finally:
            safe.close()
            fast.close()

    def test_normal_mode_caps_concurrency(self):
        import config
        eng = ScanEngine("https://x", rate_delay=0.5, threads=20)
        assert eng._rate_limiter._burst == config.MAX_CONCURRENCY   # capped, not 20
        eng.close()


class TestVulnInfoSeparation:
    """Informational (INFO) findings are presented separately from real vulnerabilities."""

    @staticmethod
    def _vuln():
        return Finding(module="headers_check", title="Missing CSP", description="No CSP header",
                       severity=Severity.HIGH, cwe="CWE-693", owasp="A05:2021 Misconfig", cvss=6.1)

    @staticmethod
    def _info(title="Server: nginx", desc="banner"):
        return Finding(module="basic_info", title=title, description=desc, severity=Severity.INFO)

    # ── HTML ──────────────────────────────────────────────────────────────
    def test_html_splits_vulns_and_info(self, tmp_path):
        import re
        from pathlib import Path

        from scanner.output.report_html import generate_html
        out = generate_html([self._vuln(), self._info("Server: IIS", "banner")], "http://d.test", 55,
                            output_path=str(tmp_path / "reports"))
        h = Path(out).read_text(encoding="utf-8")
        assert ">Vulnerabilities<" in h and ">Information<" in h
        table = re.search(r'<table class="findings-table">.*?</table>', h, re.S).group(0)
        assert "Missing CSP" in table                 # the vuln is in the severity table
        assert "Server: IIS" not in table             # the INFO item is NOT in the severity table
        assert 'class="info-item"' in h and "info-chip" in h
        assert "Server: IIS" in h.split(">Information<")[1]   # … it's in the Information section
        assert ">INFO<" not in table                  # no INFO sev-badge row

    def test_html_no_info_section_when_no_info(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html
        h = Path(generate_html([self._vuln()], "http://d.test", 70,
                               output_path=str(tmp_path / "reports"))).read_text(encoding="utf-8")
        assert ">Information<" not in h and 'class="info-item"' not in h

    def test_html_no_vulnerabilities_note_when_info_only(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html
        h = Path(generate_html([self._info()], "http://d.test", 100,
                               output_path=str(tmp_path / "reports"))).read_text(encoding="utf-8")
        assert "No vulnerabilities found" in h
        assert 'class="info-item"' in h and ">Information<" in h

    # ── Console ───────────────────────────────────────────────────────────
    def _render(self, findings):
        from rich.console import Console

        import scanner.output.console as cons
        rec = Console(record=True, width=120)
        old = cons.console
        cons.console = rec
        try:
            cons.print_findings(findings, "http://t")
        finally:
            cons.console = old
        return rec.export_text()

    def test_console_splits_vulns_and_info(self):
        txt = self._render([self._vuln(), self._info("Server: nginx", "banner")])
        assert "Vulnerabilities —" in txt
        assert "Information & Recon" in txt and "not scored" in txt
        assert "Server: nginx" in txt and "Missing CSP" in txt

    def test_console_no_info_section_when_no_info(self):
        txt = self._render([self._vuln()])
        assert "Vulnerabilities —" in txt
        assert "Information & Recon" not in txt

    def test_console_no_vulns_note_when_info_only(self):
        txt = self._render([self._info()])
        assert "No vulnerabilities found" in txt
        assert "Information & Recon" in txt


# ---------------------------------------------------------------------------
# Evidence layer — builder, per-module wiring, and rendering (console/HTML/JSON)
# ---------------------------------------------------------------------------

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
        assert lines and lines[0].startswith("200")     # no method/path, but never raises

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
        inj = Injector(label="URL parameter 'q'", param="q",
                       inject=lambda p: _resp("result: uid=0(root) gid=0(root)"
                                              if ("id" in p or ";" in p or "|" in p) else "result: 1"),
                       proof=lambda p: "https://t/?q=" + p, url="https://t/?q=1")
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
                return httpx.Response(200, text="ok", headers={
                    "access-control-allow-origin": origin,
                    "access-control-allow-credentials": "true"})
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        vulns = [f for f in run(eng) if f.severity != Severity.INFO]
        assert vulns and all(f.raw.get("evidence") for f in vulns)
        assert any("ACAO" in line for f in vulns for line in f.raw["evidence"])

    def test_headers_missing_csp_has_evidence(self, base_url):
        from scanner.web.headers_check import run
        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html></html>",
                                      headers={"content-type": "text/html"})
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)
        csp = [f for f in run(eng)
               if (f.raw.get("header") or "").lower() == "content-security-policy"
               and "missing" in f.title.lower()]
        assert csp and csp[0].raw.get("evidence")
        assert any("absent" in line.lower() for line in csp[0].raw["evidence"])


class TestEvidenceRendering:
    @staticmethod
    def _f_with_evidence():
        return Finding(module="cors_check", title="CORS reflected origin", description="d",
                       severity=Severity.HIGH,
                       raw={"confidence": "high",
                            "evidence": ["GET / → 200 OK, 1.2 KB (text/html)",
                                         "matched: reflected origin evil.example.com"]})

    def test_html_renders_evidence_box(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html
        out = generate_html([self._f_with_evidence()], "http://d.test", 60,
                            output_path=str(tmp_path / "reports"))
        h = Path(out).read_text(encoding="utf-8")
        assert "evidence-box" in h and "reflected origin evil.example.com" in h

    def test_json_emits_evidence_list(self, tmp_path):
        import json
        from pathlib import Path

        from scanner.output.report_json import generate_json
        out = generate_json([self._f_with_evidence()], "http://d.test", 60,
                            output_path=str(tmp_path / "reports"))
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
        f = Finding(module="sqli_detect", title="SQLi", description="d", severity=Severity.CRITICAL,
                    raw={"confidence": "high", "exploitation": [
                        {"step": 1, "description": "List the databases.", "command": "sqlmap -u X --dbs"},
                        {"step": 2, "description": "Dump the data.", "command": "sqlmap -u X --dump"}]})
        h = Path(generate_html([f], "http://d.test", 20,
                               output_path=str(tmp_path / "reports"))).read_text(encoding="utf-8")
        assert "Exploitation walkthrough" in h and "exp-cmd" in h
        assert "sqlmap -u X --dbs" in h and "List the databases." in h

    def test_console_renders_exploit_chain(self):
        from rich.console import Console

        import scanner.output.console as cons
        from scanner.engine import Finding, Severity
        f = Finding(module="command_injection", title="RCE", description="d", severity=Severity.CRITICAL,
                    raw={"confidence": "high", "exploitation": [
                        {"step": 1, "description": "Confirm the RCE.", "command": "commix -u X --batch"}]})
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
        inj = Injector(label="URL parameter 'q'", param="q", inject=lambda p: None,
                       proof=lambda p: "https://t/?q=" + p, url="https://t/?q=1")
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
            return (f'<html><body><form method="post" action="/login.aspx">'
                    f'<input type="hidden" name="__VIEWSTATE" value="{token}">'
                    f'<input type="text" name="tfUName" value="">'
                    f'<input type="submit" name="btnLogin" value="Login"></form></body></html>')

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                p = request.url.path
                if request.method == "GET" and p in ("", "/"):
                    return httpx.Response(200, text='<a href="/login.aspx">login</a>',
                                          headers={"content-type": "text/html"})
                if p == "/login.aspx" and request.method == "GET":
                    with lock:
                        counter["n"] += 1
                        tok = f"vs{counter['n']}"
                        issued.add(tok)
                    return httpx.Response(200, text=_login_html(tok),
                                          headers={"content-type": "text/html"})
                if p == "/login.aspx" and request.method == "POST":
                    body = parse_qs(request.content.decode("utf-8", "ignore"))
                    vs = (body.get("__VIEWSTATE") or [""])[0]
                    uname = (body.get("tfUName") or [""])[0]
                    with lock:
                        valid = vs in issued
                    if not valid:                       # stale/missing token → framework error page
                        return httpx.Response(200, text="<html>The state information is invalid.</html>",
                                              headers={"content-type": "text/html"})
                    # vulnerable: the posted username is reflected UNENCODED into a value attribute
                    return httpx.Response(
                        200, headers={"content-type": "text/html"},
                        text=f'<html><body><input type="text" name="tfUName" value="{uname}"></body></html>')
                return httpx.Response(404, text="nf")

        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=_T(), follow_redirects=True, verify=False)

        findings = run(eng)
        xss = [f for f in findings
               if f.severity == Severity.HIGH and "tfUName" in (f.raw.get("location") or "")]
        assert xss, "reflected XSS in the token-gated login form should be detected"
        assert xss[0].raw.get("evidence")


# ---------------------------------------------------------------------------
# Retest / diff loop — history store (scanner/output/history.py)
# ---------------------------------------------------------------------------

class TestRetestHistory:
    """Per-target history snapshots + the new/still-present/fixed diff that drives --retest."""

    def _f(self, module, title, severity=Severity.HIGH):
        return Finding(module=module, title=title, description="", severity=severity)

    def test_fingerprint_stable_and_location_aware(self):
        from scanner.output import history
        a = self._f("sqli_detect", "SQL Injection in 'id'")
        b = self._f("sqli_detect", "SQL Injection in 'id'")
        c = self._f("sqli_detect", "SQL Injection in 'q'")
        assert history.fingerprint(a) == history.fingerprint(b)      # deterministic
        assert history.fingerprint(a) != history.fingerprint(c)      # location-aware via title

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
        assert runs[-1]["score"] == history.MAX_RUNS + 4      # newest kept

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
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F",
                         base=str(tmp_path))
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
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F",
                         base=str(tmp_path))
        run1 = history.last_run("https://x.test", base=str(tmp_path))
        fs1 = run1["findings"][0]["first_seen"]
        assert fs1 and run1["findings"][0]["last_seen"] == fs1
        # Second run of the same finding keeps first_seen but advances last_seen.
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F",
                         base=str(tmp_path))
        run2 = history.last_run("https://x.test", base=str(tmp_path))
        e2 = run2["findings"][0]
        assert e2["first_seen"] == fs1          # carried forward, not reset
        assert e2["last_seen"] >= fs1           # last_seen is this run

    def test_first_seen_is_fresh_for_a_new_finding(self, tmp_path):
        from scanner.output import history
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F",
                         base=str(tmp_path))
        history.save_run([self._f("sqli_detect", "SQLi in id"), self._f("xss_detect", "XSS in q")],
                         "https://x.test", 40, "F", base=str(tmp_path))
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
        history.save_run([self._f("sqli_detect", "SQLi in id")], "https://x.test", 50, "F",
                         base=str(tmp_path))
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
        new = Finding(module="ssrf_detect", title="SSRF in url", description="x",
                      severity=Severity.HIGH)
        new.raw["retest"] = "new"
        still = Finding(module="sqli_detect", title="SQLi in id", description="y",
                        severity=Severity.CRITICAL)
        still.raw["retest"] = "still-present"
        diff = {"baseline": False, "previous_date": "2026-11-20T10:00:00+00:00",
                "previous_score": 60, "previous_grade": "F",
                "new": [new], "still_present": [still],
                "fixed": [{"id": "XSS-1", "module": "xss_detect",
                           "title": "Reflected XSS in q", "severity": "medium"}]}
        return [new, still], diff

    def test_json_report_carries_retest(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        findings, diff = self._tagged()
        p = generate_json(findings, "http://x", 72, output_path=str(tmp_path), retest=diff)
        data = json.loads(open(p).read())
        assert data["retest"]["counts"] == {"new": 1, "still_present": 1, "fixed": 1}
        assert data["retest"]["fixed"][0]["module"] == "xss_detect"
        statuses = {f["module"]: f["retest"] for f in data["findings"]}
        assert statuses == {"ssrf_detect": "new", "sqli_detect": "still-present"}

    def test_json_report_retest_null_without_flag(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json
        findings, _ = self._tagged()
        p = generate_json(findings, "http://x", 72, output_path=str(tmp_path))
        assert json.loads(open(p).read())["retest"] is None

    def test_html_report_has_retest_section_and_badges(self, tmp_path):
        from scanner.output.report_html import generate_html
        findings, diff = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path), retest=diff)
        html = open(p).read()
        assert "Retest · change since last scan" in html
        assert "rt-new" in html and "rt-fixed" in html
        assert "Reflected XSS in q" in html                   # the fixed row is rendered

    def test_html_report_baseline_note(self, tmp_path):
        from scanner.output.report_html import generate_html
        findings, _ = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path),
                          retest={"baseline": True})
        assert "baseline" in open(p).read().lower()

    def test_html_report_no_section_without_flag(self, tmp_path):
        from scanner.output.report_html import generate_html
        findings, _ = self._tagged()
        p = generate_html(findings, "http://x", 72, output_path=str(tmp_path))
        assert "Retest · change" not in open(p).read()

    def test_console_diff_panel_renders(self):
        from scanner.output import console
        _, diff = self._tagged()
        console.print_retest_diff(diff, 72, "C")             # must not raise
        console.print_retest_diff({"baseline": True}, 80, "B")
        console.print_retest_diff(None, 80, "B")             # no-op


class TestScopeRules:
    """--scope / --deny allow/deny enforcement (scanner/scope.py)."""

    def test_no_rules_returns_none(self):
        from scanner.scope import ScopeRules
        assert ScopeRules.build("https://t.com") is None
        assert ScopeRules.build("https://t.com", allow=[], deny=[]) is None

    def test_allow_list_scopes_to_patterns(self):
        from scanner.scope import ScopeRules
        r = ScopeRules.build("https://target.com", allow=["*.target.com", "api.other.com/v1"])
        assert r.in_scope("https://target.com/x")            # target host auto-allowed
        assert r.in_scope("https://sub.target.com/a")        # subdomain wildcard
        assert r.in_scope("https://api.other.com/v1/users")  # host + path prefix
        assert not r.in_scope("https://api.other.com/v2/x")  # wrong path prefix
        assert not r.in_scope("https://evil.com/")           # not allowed

    def test_deny_wins_over_allow_and_target(self):
        from scanner.scope import ScopeRules
        r = ScopeRules.build("https://target.com",
                             allow=["*.target.com"], deny=["target.com/admin", "logout.target.com"])
        assert r.in_scope("https://target.com/app")
        assert not r.in_scope("https://target.com/admin/panel")   # denied path prefix
        assert not r.in_scope("https://logout.target.com/")       # denied host

    def test_deny_only_blocks_listed(self):
        from scanner.scope import ScopeRules
        r = ScopeRules.build("https://target.com", deny=["ads.tracker.com"])
        assert r.in_scope("https://anything.com/")               # open except the denied host
        assert not r.in_scope("http://ads.tracker.com/beacon")

    def test_scheme_and_trailing_dot_tolerated(self):
        from scanner.scope import ScopeRules
        r = ScopeRules.build("https://target.com", allow=["https://api.target.com/"])
        assert r.in_scope("https://api.target.com/anything")

    def test_check_raises_and_counts(self):
        from scanner.scope import OutOfScopeError, ScopeRules
        r = ScopeRules.build("https://target.com", allow=["target.com"])
        r.check("https://target.com/ok")                         # in scope → no raise
        with pytest.raises(OutOfScopeError):
            r.check("https://evil.com/x")
        assert r.blocked == 1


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
        eng = ScanEngine("https://target.com", rate_delay=0)   # no scope → gate disabled
        assert eng._scope is None

    def test_collect_scope_merges_file_and_flags(self, tmp_path):
        import main
        f = tmp_path / "scope.txt"
        f.write_text("# header\n*.target.com\n!logout.target.com\n", encoding="utf-8")
        args = main.build_parser().parse_args(
            ["-u", "http://target.com", "--scope-file", str(f), "--deny", "ads.com"])
        allow, deny = main._collect_scope(args)
        assert "*.target.com" in allow
        assert "logout.target.com" in deny and "ads.com" in deny


# ---------------------------------------------------------------------------
# host_header tests (Host-header injection / cache-poisoning indicators)
# ---------------------------------------------------------------------------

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
                return httpx.Response(200, text="<html>plain</html>")   # Host-override req: no reflection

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


# ---------------------------------------------------------------------------
# deser_detect tests (insecure-deserialization indicators, heuristic only)
# ---------------------------------------------------------------------------

class TestDeserDetect:
    def _eng(self, base_url, parametrised=None, forms=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            parametrised_urls=list(parametrised or []), forms=list(forms or [])))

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


# ---------------------------------------------------------------------------
# security_txt tests (RFC 9116 disclosure posture)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# report_md tests (Markdown report exporter)
# ---------------------------------------------------------------------------

class TestReportMarkdown:
    def _findings(self):
        crit = Finding("sqli_detect", "SQL Injection in id", "The id param is injectable.",
                       Severity.CRITICAL, "Use parameterised queries.",
                       {"evidence": ["payload: 1 OR 1=1", "error reflected"], "confidence": "high",
                        "verified": True, "proof_url": "https://x/c?id=1"})
        low = Finding("headers_check", "Missing HSTS", "No Strict-Transport-Security header.",
                      Severity.LOW, "Add HSTS.", {"confidence": "medium"})
        info = Finding("robots_txt", "robots.txt Found", "A robots.txt is present.",
                       Severity.INFO, "", {"confidence": "high"})
        return [low, crit, info]   # deliberately unordered

    def test_build_markdown_structure_and_ordering(self):
        from scanner.output.report_md import build_markdown
        md = build_markdown(self._findings(), "https://example.com", 62)
        assert md.startswith("# Hades Security Report — https://example.com")
        assert "## Summary" in md and "| **Total** | **3** |" in md
        # Critical is actionable and must appear before the Low in the Findings section.
        assert md.index("SQL Injection in id") < md.index("Missing HSTS")
        # Info findings are bundled into the collapsed block, not a full section.
        assert "<summary><b>Informational (1)</b></summary>" in md
        assert "robots.txt Found" in md

    def test_build_markdown_renders_metadata_evidence_and_poc(self):
        from scanner.output.report_md import build_markdown
        md = build_markdown(self._findings(), "https://example.com", 62)
        assert "CWE-89" in md and "A03:2021 Injection" in md
        assert "✓ verified" in md
        assert "```" in md and "payload: 1 OR 1=1" in md
        assert '```bash' in md and 'curl -sk "https://x/c?id=1"' in md

    def test_build_markdown_retest_diff_line(self):
        from scanner.output.report_md import build_markdown
        diff = {"baseline": False, "new": [1], "still_present": [], "fixed": [1, 2]}
        md = build_markdown(self._findings(), "https://example.com", 62, retest=diff)
        assert "Retest diff vs previous scan:" in md
        assert "1 new · 0 still present · 2 fixed" in md

    def test_build_markdown_baseline_has_no_diff_line(self):
        from scanner.output.report_md import build_markdown
        md = build_markdown(self._findings(), "https://example.com", 62,
                            retest={"baseline": True})
        assert "Retest diff" not in md

    def test_no_actionable_findings_message(self):
        from scanner.output.report_md import build_markdown
        info = Finding("robots_txt", "robots.txt Found", "present", Severity.INFO, "", {})
        md = build_markdown([info], "https://example.com", 100)
        assert "No actionable" in md

    def test_pipe_in_value_is_escaped(self):
        from scanner.output.report_md import build_markdown
        f = Finding("xss_detect", "XSS in a|b param", "reflects a|b value", Severity.HIGH, "", {})
        md = build_markdown([f], "https://example.com", 70)
        assert "XSS in a\\|b param" in md    # the cell-breaking pipe is escaped

    def test_generate_md_writes_file(self, tmp_path):
        from scanner.output.report_md import generate_md
        p = generate_md(self._findings(), "https://example.com", 62, output_path=str(tmp_path))
        assert p and p.endswith(".md")
        content = open(p, encoding="utf-8").read()
        assert "# Hades Security Report" in content


# ---------------------------------------------------------------------------
# suppress tests (.hadesignore false-positive suppression)
# ---------------------------------------------------------------------------

class TestSuppress:
    def _findings(self):
        return [
            Finding("dir_listing", "Directory Listing at /backup", "x", Severity.LOW, "", {}),
            Finding("sqli_detect", "SQL Injection in id", "x", Severity.CRITICAL, "", {}),
            Finding("headers_check", "Missing X-Frame-Options", "x", Severity.MEDIUM, "", {}),
        ]

    def test_parse_rules_kinds_and_comments(self):
        from scanner.output.suppress import parse_rules
        rules = parse_rules(
            "# a comment\n\nmodule:dir_listing\nid:SQLI-1\nfingerprint:abc123\n"
            "fp:deadbeef\ntitle:*X-Frame*\nBAREFP123\nbogus:thing\n"
        )
        kinds = [(r.kind, r.value) for r in rules]
        assert ("module", "dir_listing") in kinds
        assert ("id", "sqli-1") in kinds
        assert ("fingerprint", "abc123") in kinds
        assert ("fp", "deadbeef") in kinds
        assert ("title", "*x-frame*") in kinds
        assert ("any", "barefp123") in kinds        # bare token
        assert all(r.kind != "bogus" for r in rules)  # unrecognised rule skipped

    def test_apply_module_rule(self):
        from scanner.output.suppress import apply, parse_rules
        kept, sup = apply(self._findings(), parse_rules("module:dir_listing"))
        assert [f.module for f in sup] == ["dir_listing"]
        assert "dir_listing" not in [f.module for f in kept]

    def test_apply_title_glob(self):
        from scanner.output.suppress import apply, parse_rules
        kept, sup = apply(self._findings(), parse_rules("title:*x-frame*"))
        assert len(sup) == 1 and sup[0].module == "headers_check"

    def test_apply_id_and_bare_token(self):
        from scanner.output.suppress import apply, parse_rules
        fs = self._findings()
        fid = fs[1].finding_id
        kept, sup = apply(fs, parse_rules(f"id:{fid}"))
        assert len(sup) == 1 and sup[0] is fs[1]
        # Bare token matches the same finding by ID.
        kept2, sup2 = apply(fs, parse_rules(fid))
        assert len(sup2) == 1 and sup2[0] is fs[1]

    def test_apply_fingerprint(self):
        from scanner.output.history import fingerprint
        from scanner.output.suppress import apply, parse_rules
        fs = self._findings()
        fp = fingerprint(fs[0])
        kept, sup = apply(fs, parse_rules(f"fingerprint:{fp}"))
        assert len(sup) == 1 and sup[0] is fs[0]

    def test_no_rules_keeps_everything(self):
        from scanner.output.suppress import apply
        kept, sup = apply(self._findings(), [])
        assert len(kept) == 3 and sup == []

    def test_load_rules_from_file(self, tmp_path):
        from scanner.output.suppress import apply, load_rules
        p = tmp_path / ".hadesignore"
        p.write_text("# suppress the accepted backup listing\nmodule:dir_listing\n", encoding="utf-8")
        rules = load_rules(str(p))
        kept, sup = apply(self._findings(), rules)
        assert len(rules) == 1 and len(sup) == 1 and sup[0].module == "dir_listing"

    def test_load_rules_missing_file_returns_empty(self, tmp_path):
        from scanner.output.suppress import load_rules
        assert load_rules(str(tmp_path / "nope.hadesignore")) == []


# ---------------------------------------------------------------------------
# --diff-only selection helpers
# ---------------------------------------------------------------------------

class TestDiffOnly:
    def _tagged(self):
        new = Finding("ssrf_detect", "SSRF in url", "x", Severity.HIGH)
        new.raw["retest"] = "new"
        still = Finding("sqli_detect", "SQLi in id", "y", Severity.CRITICAL)
        still.raw["retest"] = "still-present"
        untagged = Finding("xss_detect", "XSS in q", "z", Severity.MEDIUM)  # no retest tag
        return [new, still, untagged]

    def test_select_new_findings_keeps_only_new(self):
        from scanner.engine import select_new_findings
        new_only = select_new_findings(self._tagged())
        assert [f.module for f in new_only] == ["ssrf_detect"]

    def test_diff_only_applicable_requires_non_baseline_diff(self):
        from scanner.engine import _diff_only_applicable
        assert _diff_only_applicable({"baseline": False, "new": [1]}) is True
        assert _diff_only_applicable({"baseline": True}) is False
        assert _diff_only_applicable(None) is False

    def test_select_new_findings_empty_when_none_new(self):
        from scanner.engine import select_new_findings
        f = Finding("m", "t", "x", Severity.LOW)
        f.raw["retest"] = "still-present"
        assert select_new_findings([f]) == []


class TestFailOnGate:
    """--fail-on CI exit-code gate (scanner/output/gate.py + CLI wiring)."""

    def _mixed(self):
        return [
            Finding("sqli_detect", "SQLi in id", "x", Severity.CRITICAL),
            Finding("headers", "Missing HSTS", "y", Severity.MEDIUM),
            Finding("basic_info", "IP address", "z", Severity.INFO),
        ]

    def test_gate_is_most_severe_inclusive(self):
        from scanner.output.gate import gate_findings
        titles = lambda thr: sorted(f.title for f in gate_findings(self._mixed(), thr))
        assert titles("critical") == ["SQLi in id"]
        assert titles("medium") == ["Missing HSTS", "SQLi in id"]
        assert titles("info") == ["IP address", "Missing HSTS", "SQLi in id"]

    def test_should_fail_true_and_false(self):
        from scanner.output.gate import should_fail
        assert should_fail(self._mixed(), "high") is True       # critical >= high
        fs = [Finding("headers", "Missing HSTS", "y", Severity.MEDIUM)]
        assert should_fail(fs, "high") is False                 # nothing at/above high

    def test_gate_disabled_or_unknown_is_fail_open(self):
        from scanner.output.gate import gate_findings, should_fail
        assert gate_findings(self._mixed(), None) == []
        assert gate_findings(self._mixed(), "") == []
        assert should_fail(self._mixed(), "nonsense") is False  # typo must not block a pipeline

    def test_exit_code_distinct_from_generic_error(self):
        from scanner.output.gate import EXIT_FAIL_ON
        assert EXIT_FAIL_ON not in (0, 1)

    def test_cli_flag_registered_and_validated(self):
        import main
        a = main.build_parser().parse_args(["--url", "http://t", "--fail-on", "high"])
        assert a.fail_on == "high"
        with pytest.raises(SystemExit):                         # invalid severity rejected
            main.build_parser().parse_args(["--url", "http://t", "--fail-on", "bogus"])

    def test_run_scan_returns_gate_exit_code(self, monkeypatch, tmp_path):
        """run_scan returns EXIT_FAIL_ON when a finding meets the threshold, else 0."""
        from scanner import engine
        from scanner.output.gate import EXIT_FAIL_ON

        class _StubEngine:
            authenticated = False
            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def run_scan(self):
                return [Finding("sqli_detect", "SQLi in id", "x", Severity.CRITICAL)]

        # Neutralise everything with side effects so only the gate decision is under test.
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(engine, "ScanEngine", _StubEngine)
        for name in ("print_findings", "print_verification_links", "print_summary",
                     "print_playbooks", "print_report_paths"):
            monkeypatch.setattr(engine, name, lambda *a, **k: None)
        monkeypatch.setattr(engine, "generate_html", lambda *a, **k: None)
        monkeypatch.setattr(engine, "generate_json", lambda *a, **k: None)

        code = engine.run_scan("http://t", profile="full", open_report=False, fail_on="high")
        assert code == EXIT_FAIL_ON
        code_ok = engine.run_scan("http://t", profile="full", open_report=False, fail_on=None)
        assert code_ok == 0


class TestReportCSV:
    """CSV export (scanner/output/report_csv.py) — pure renderer, one row per finding."""

    def _findings(self):
        crit = Finding("sqli_detect", "SQL Injection in id", "injectable", Severity.CRITICAL,
                       "Use parameterised queries.",
                       {"confidence": "high", "verified": True, "proof_url": "https://x/c?id=1"},
                       verified=True, verification="error signature")
        med = Finding("headers_check", "Missing HSTS", "no HSTS", Severity.MEDIUM, "Add HSTS.",
                      {"confidence": "medium"})
        info = Finding("robots_txt", "robots.txt Found", "present", Severity.INFO, "", {"confidence": "high"})
        return [med, info, crit]   # deliberately unordered

    def test_header_and_row_count(self):
        import csv
        import io

        from scanner.output.report_csv import COLUMNS, build_csv
        rows = list(csv.DictReader(io.StringIO(build_csv(self._findings()))))
        assert list(rows[0].keys()) == COLUMNS
        assert len(rows) == 3

    def test_rows_sorted_most_severe_first(self):
        import csv
        import io

        from scanner.output.report_csv import build_csv
        rows = list(csv.DictReader(io.StringIO(build_csv(self._findings()))))
        assert [r["severity"] for r in rows] == ["critical", "medium", "info"]

    def test_verified_and_url_columns(self):
        import csv
        import io

        from scanner.output.report_csv import build_csv
        rows = {r["module"]: r for r in csv.DictReader(io.StringIO(build_csv(self._findings())))}
        assert rows["sqli_detect"]["verified"] == "yes"
        assert rows["sqli_detect"]["verification"] == "error signature"
        assert rows["sqli_detect"]["url"] == "https://x/c?id=1"
        assert rows["sqli_detect"]["cwe"] == "CWE-89"
        assert rows["headers_check"]["verified"] == "no"

    def test_commas_quotes_newlines_are_escaped(self):
        import csv
        import io

        from scanner.output.report_csv import build_csv
        f = Finding("xss_detect", 'XSS, with "quotes"\nand newline', "d", Severity.HIGH)
        # Round-trips cleanly through a CSV reader → the special chars were quoted, not corrupted.
        rows = list(csv.DictReader(io.StringIO(build_csv([f]))))
        assert rows[0]["title"] == 'XSS, with "quotes"\nand newline'

    def test_generate_csv_writes_file(self, tmp_path):
        import csv

        from scanner.output.report_csv import generate_csv
        p = generate_csv(self._findings(), "https://example.com", output_path=str(tmp_path))
        assert p and p.endswith(".csv")
        rows = list(csv.DictReader(open(p, encoding="utf-8", newline="")))
        assert len(rows) == 3 and rows[0]["severity"] == "critical"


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
        doc = '{"issuer":"https://idp.example.com","authorization_endpoint":"https://idp.example.com/auth",' \
              '"id_token_signing_alg_values_supported":["RS256","ES256"]}'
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


# ---------------------------------------------------------------------------
# csrf_detect tests (missing anti-CSRF token on state-changing forms)
# ---------------------------------------------------------------------------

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
        for c in (set_cookie or []):
            headers.append(("set-cookie", c))
        eng.get = MagicMock(return_value=httpx.Response(
            200, headers=headers, text="<html></html>",
            request=httpx.Request("GET", base_url)))
        return eng

    def _form(self, base_url, fields, method="post", action="/account/update"):
        from scanner.crawler import Form
        return Form(action=f"{base_url}{action}", method=method,
                    fields=dict(fields), source_url=f"{base_url}/account")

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
        assert gap[0].verified is False       # token-absence is an indicator, not active proof

    @pytest.mark.parametrize("token", [
        "csrfmiddlewaretoken", "_token", "authenticity_token",
        "__RequestVerificationToken", "_wpnonce", "form_key", "X-CSRF-Token",
    ])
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
        eng = self._engine(base_url, [self._form(base_url, {"amount": "100"})],
                           set_cookie=["sessionid=abc; Path=/; Secure; SameSite=None",
                                       "theme=dark; SameSite=Lax"])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.MEDIUM
        assert gap[0].raw["samesite_none_cookies"] == ["sessionid"]
        # the non-session cookie must not drive the upgrade
        assert "theme" not in gap[0].raw["samesite_none_cookies"]

    def test_samesite_lax_session_cookie_stays_low(self, base_url):
        from scanner.web.csrf_detect import run
        eng = self._engine(base_url, [self._form(base_url, {"amount": "100"})],
                           set_cookie=["sessionid=abc; Path=/; Secure; SameSite=Lax"])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.LOW
        assert gap[0].raw["samesite_none_cookies"] == []

    def test_login_form_flagged_as_login_csrf(self, base_url):
        from scanner.web.csrf_detect import run
        eng = self._engine(base_url, [self._form(base_url, {"username": "u", "password": "p"},
                                                 action="/login")])
        fs = run(eng)
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].raw["auth_form"] is True
        assert "login" in gap[0].title.lower() or "login csrf" in gap[0].description.lower()

    def test_duplicate_action_reported_once(self, base_url):
        from scanner.web.csrf_detect import run
        f1 = self._form(base_url, {"email": "a@b.c"})
        f2 = self._form(base_url, {"email": "a@b.c"})   # same action, found on another page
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
        fs = run(eng)   # must not raise
        gap = [f for f in fs if f.title.startswith("Missing Anti-CSRF Token")]
        assert gap and gap[0].severity is Severity.LOW

    def test_registered_in_profile_and_taxonomy(self):
        import config
        assert "scanner.web.csrf_detect" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["csrf_detect"]["cwe"] == "CWE-352"
        assert config.MODULE_SKILL_MAP["csrf_detect"] == ["performing-csrf-attack-simulation"]


# ---------------------------------------------------------------------------
# mixed_content tests (cleartext http:// resources on HTTPS pages)
# ---------------------------------------------------------------------------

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
        html = ('<script src="//cdn.test/a.js"></script>'
                '<script src="https://cdn.test/b.js"></script>'
                '<img src="/local/c.png">')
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
        html = ('<link rel="canonical" href="http://secure.test/">'
                '<link rel="dns-prefetch" href="http://cdn.test">')
        fs = run(self._engine({"https://secure.test/": html}))
        assert not any(f.raw.get("category") == "active" for f in fs)

    def test_examples_capped(self):
        from scanner.web.mixed_content import run
        imgs = "".join(f'<img src="http://img.test/{i}.png">' for i in range(20))
        fs = run(self._engine({"https://secure.test/": f"<html>{imgs}</html>"}))
        passive = [f for f in fs if f.raw.get("category") == "passive"][0]
        assert passive.raw["count"] == 20
        assert len(passive.raw["examples"]) == 8      # _MAX_EXAMPLES

    def test_registered_in_profile_and_taxonomy(self):
        import config
        assert "scanner.web.mixed_content" in config.PROFILE_MODULES["passive"]
        assert "scanner.web.mixed_content" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["mixed_content"]["cwe"] == "CWE-319"


# ---------------------------------------------------------------------------
# Additional vuln-module coverage (behaviour that was previously untested)
# ---------------------------------------------------------------------------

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
        tech = Finding("tech_stack", "nginx", "", Severity.INFO,
                       raw={"technology": "nginx", "version": "1.18.0"})
        monkeypatch.setattr("scanner.recon.tech_stack.run", lambda e: [tech])
        cve = Finding("cve_mapping", "CVE-2021-23017", "", Severity.HIGH, raw={"kev": True})
        monkeypatch.setattr(cve_mapping, "lookup", lambda t, v, e: [cve])
        findings = cve_mapping.run(ScanEngine(base_url, rate_delay=0))
        summary = [f for f in findings if "CVE Mapping Summary" in f.title]
        assert summary and "1 in CISA KEV" in summary[0].description

    def test_lookup_unknown_product_returns_nothing(self, base_url):
        from scanner.vulns import cve_mapping
        # A product with no CPE alias must map to nothing (no guessing → no false CVEs).
        assert cve_mapping.lookup("totally-made-up-product-xyz", "1.0.0",
                                  ScanEngine(base_url, rate_delay=0)) == []


class TestJwtClaimsPosture:
    def test_claims_exposed_low_when_no_exp(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks
        strong = "b7f3c1a9e6d4f8821094aa55cc77ee33longrandomsecretvalue"
        tok = _make_jwt({"role": "admin", "user": "bob"}, secret=strong)   # has role, no exp
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{tok}"'}))
        eng._client = httpx.Client(transport=_All404(), follow_redirects=True, verify=False)
        low = [f for f in jwt_attacks.run(eng) if f.severity == Severity.LOW]
        assert low and "Claims Exposed" in low[0].title
        assert "no expiry" in low[0].description

    def test_weak_secret_supersedes_low_notes(self):
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks
        tok = _make_jwt({"role": "admin"}, secret="secret")   # crackable → CRITICAL, not the LOW note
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
                        200, text=f'<html><head><meta http-equiv="refresh" content="0;url={val}">'
                                  f'</head></html>')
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
        inj = Injector(label="form field 'cmd' (POST /run)", param="cmd",
                       inject=lambda p: None, proof=None)
        steps = _exploitation_steps(inj, ";id")
        # With no proof URL the commix chain falls back to a placeholder target but is still produced.
        assert steps and steps[0]["step"] == 1
        assert all("commix" in s["command"] for s in steps)
        assert "<injectable request>" in steps[0]["command"]


class TestJwtAndInjectorCoverage:
    def test_alg_confusion_noop_without_key(self):
        from scanner.vulns import jwt_attacks
        header = {"alg": "RS256"}
        # No retrievable public key → the confusion check must return nothing (not a crash/FP).
        assert jwt_attacks._alg_confusion("a.b.c", header, {"role": "admin"}, None, None) == []

    def test_alg_confusion_noop_for_symmetric_alg(self):
        from scanner.vulns import jwt_attacks
        # Even with a key present, an HS256 token is not an algorithm-confusion candidate.
        assert jwt_attacks._alg_confusion("a.b.c", {"alg": "HS256"}, {}, None,
                                          ("/jwks.json", {"kty": "RSA", "n": "x", "e": "AQAB"})) == []

    def test_alg_confusion_via_openid_discovery_jwks_uri(self):
        """The RS256→HS256 risk is found when the key is published via an OpenID discovery jwks_uri."""
        from scanner.crawler import CrawlResult
        from scanner.vulns import jwt_attacks
        jwks, token = _rsa_jwks_and_token()
        oidc = '{"issuer":"http://jwt.test","jwks_uri":"http://jwt.test/oauth/keys"}'
        responses = {
            "http://jwt.test/.well-known/openid-configuration":
                httpx.Response(200, text=oidc, headers={"content-type": "application/json"}),
            "http://jwt.test/oauth/keys":
                httpx.Response(200, text=jwks, headers={"content-type": "application/json"}),
        }
        eng = ScanEngine("http://jwt.test", rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"http://jwt.test/a.js": f'"{token}"'}))
        eng._client = httpx.Client(transport=MockTransport(responses, default_status=404),
                                   follow_redirects=True, verify=False)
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
        form = Form(action=f"{base_url}/submit", method="post",
                    fields={"comment": "x", "name": "y"}, source_url=f"{base_url}/page")
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[form]))
        names = {i.param for i in iter_injectors(eng)}
        assert {"comment", "name"} <= names
        form_inj = [i for i in iter_injectors(eng) if i.param == "comment"][0]
        assert form_inj.proof is None       # POST form → no shareable GET proof URL


class TestDomXssPureHelpers:
    """dom_xss's browser-independent logic (payload builders, candidate selection, finding mapping)."""

    def test_detection_and_poc_payloads_wire_the_hook(self):
        from scanner.vulns import dom_xss
        det = dom_xss._det_payload("<img src=x onerror={cb}>", "'", "TKN123")
        assert "window.__hadesxss" in det and "TKN123" in det
        poc = dom_xss._poc_payload("<img src=x onerror={cb}>")
        assert "{cb}" not in poc                        # the template was filled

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
        f = to_finding(DomXssHit(url="https://t/s?q=1", field="URL parameter 'q'",
                                 payload="<img src=x onerror=...>", trigger="dom-hook",
                                 token="abc", vector="param", poc="https://t/s?q=PWN"))
        assert f.module == "xss_detect" or f.module == "dom_xss" or f.module  # module is set
        assert "Reflected XSS" in f.title
        assert f.raw["vector"] == "param" and f.verified is True   # normalised to a bool by Finding
        assert f.severity == Severity.HIGH

    def test_to_finding_fragment_and_form_vectors(self):
        from scanner.vulns.dom_xss import DomXssHit, to_finding
        frag = to_finding(DomXssHit(url="https://t/p", field="URL fragment (#)", payload="x",
                                    trigger="alert", token="t1", vector="fragment", poc="https://t/p#x"))
        assert "DOM-based XSS" in frag.title
        form = to_finding(DomXssHit(url="https://t/c", field="comment", payload="x",
                                    trigger="dom-hook", token="t2", vector="form"))
        assert "form field 'comment'" in form.title
        assert form.raw["exploitation"]           # a reproduction chain is attached


# ---------------------------------------------------------------------------
# debug_endpoints tests (exposed debug/management/monitoring surfaces)
# ---------------------------------------------------------------------------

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
        eng = self._single(base_url, "/actuator",
                           '{"_links":{"self":{"href":"/actuator"},"health":{"href":"/actuator/health"}}}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if x.raw.get("service") == "Spring Boot Actuator"]
        assert f and f[0].severity == Severity.LOW

    def test_actuator_beans_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/beans",
                           '{"beans":{"myBean":{"scope":"singleton","type":"com.x.Y","dependencies":[]}}}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "beans" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_actuator_health_is_info(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/health", '{"status":"UP","components":{"db":{"status":"UP"}}}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "health" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.INFO

    def test_actuator_httpexchanges_is_high(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/httpexchanges",
                           '{"exchanges":[{"timeTaken":"PT0.1S","request":{"uri":"/x","headers":{}}}]}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "httpexchanges" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_actuator_configprops_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/configprops",
                           '{"contexts":{"app":{"beans":{"x":{"configurationProperties":{}}}}}}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "configprops" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_legacy_env_at_root_is_high(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/env", '{"propertySources":[{"name":"applicationConfig"}]}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if x.raw.get("endpoint") == "/env"]
        assert f and f[0].severity == Severity.HIGH

    # ── Jolokia (JMX over HTTP) ──
    def test_jolokia_is_high(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/jolokia",
                           '{"request":{"type":"version"},"value":{"agent":"1.6.2"},"status":200}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "jolokia" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    # ── Symfony / Go ──
    def test_symfony_profiler_is_high(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/_profiler",
                           "<html><title>Symfony Profiler</title><div class='sf-toolbar'></div></html>")
        f = [x for x in run(eng) if "symfony" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_go_pprof_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/debug/pprof/",
                           "<html>/debug/pprof/<br>Types of profiles available:<a href='heap'>heap</a> goroutine</html>")
        f = [x for x in run(eng) if "pprof" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_go_expvar_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/debug/vars",
                           '{"cmdline":["/app"],"memstats":{"Alloc":123,"GC":{}}}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "expvar" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    # ── Rails / Laravel ──
    def test_rails_routes_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/rails/info/routes",
                           "<table><tr><th>Helper</th><th>HTTP Verb</th><th>Path</th></tr></table>")
        f = [x for x in run(eng) if "rails" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_laravel_telescope_is_high(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/telescope/requests",
                           '{"entries":[],"telescope":true}', {"content-type": "application/json"})
        f = [x for x in run(eng) if "telescope" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.HIGH

    def test_laravel_debugbar_is_medium(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/_debugbar/open",
                           '{"phpdebugbar":{"id":"abc"},"messages":[]}',
                           {"content-type": "application/json"})
        f = [x for x in run(eng) if "debugbar" in x.raw.get("service", "").lower()]
        assert f and f[0].severity == Severity.MEDIUM

    def test_actuator_loggers_is_low(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/loggers",
                           '{"levels":["OFF","ERROR"],"loggers":{"ROOT":{"configuredLevel":"INFO"}}}',
                           {"content-type": "application/json"})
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
        eng = self._single(base_url, "/info.php",
                           "<html><body>Changelog: upgraded to PHP Version 8.1 last week.</body></html>")
        assert not [f for f in run(eng) if f.raw.get("service") == "phpinfo()"]

    def test_waf_block_page_with_signature_is_not_flagged(self, base_url):
        """A WAF 403 block page that happens to echo a signature word must not be a finding."""
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/env",
                           "<html>Request blocked. Generated by cloudfront. propertySources</html>",
                           status=403)
        assert not [f for f in run(eng) if f.raw.get("endpoint") == "/actuator/env"]

    def test_heapdump_via_hprof_disposition_is_critical(self, base_url):
        from scanner.web.debug_endpoints import run
        eng = self._single(base_url, "/actuator/heapdump", "",
                           {"content-disposition": 'attachment; filename="heapdump.hprof"'})
        hd = [f for f in run(eng) if "heapdump" in f.title.lower()]
        assert hd and hd[0].severity == Severity.CRITICAL

    def test_actuator_env_is_high(self, base_url):
        from scanner.web.debug_endpoints import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/actuator/env":
                    return httpx.Response(200, text='{"propertySources":[{"name":"systemEnvironment"}]}',
                                          headers={"content-type": "application/json"})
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
        assert len(php) == 1    # deduped across the several phpinfo paths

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
                return httpx.Response(404, text=(
                    "<html>Page not found (404). Using the URLconf defined in myproj.urls. "
                    "You're seeing this error because you have DEBUG = True. Request Method: GET</html>"))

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
                    return httpx.Response(200, text="# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 5",
                                          headers={"content-type": "text/plain"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        assert any(f.raw.get("service", "").startswith("Prometheus") and f.severity == Severity.MEDIUM
                   for f in findings)

    def test_registered_in_profile_and_taxonomy(self):
        import config
        assert "scanner.web.debug_endpoints" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["debug_endpoints"]["cwe"] == "CWE-215"


# ---------------------------------------------------------------------------
# openapi_discovery tests (exposed OpenAPI/Swagger spec enumeration)
# ---------------------------------------------------------------------------

class TestOpenapiDiscovery:
    def _eng(self, base_url, transport):
        eng = ScanEngine(base_url, rate_delay=0)
        eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
        return eng

    _SPEC = {
        "openapi": "3.0.1", "info": {"title": "Acme API", "version": "1.0"},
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
                    return httpx.Response(200, text=json.dumps(TestOpenapiDiscovery._SPEC),
                                          headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        spec = [f for f in findings if f.raw.get("spec_url") == "/openapi.json"]
        assert spec and spec[0].severity == Severity.LOW
        f = spec[0]
        assert f.raw["operation_count"] == 6         # 2 + 2 + 1 + 1
        assert f.raw["write_operations"] == 3        # post, delete, post
        assert "/admin/reset" in f.raw["admin_endpoints"]
        assert f.raw["api_title"] == "Acme API"
        assert any("POST /users" in e for e in f.raw["endpoints"])

    def test_non_spec_json_is_not_flagged(self, base_url):
        """A plain JSON API response (not an OpenAPI doc) at a spec path must not be flagged."""
        from scanner.web.openapi_discovery import run

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path in ("/openapi.json", "/swagger.json", "/api-docs"):
                    return httpx.Response(200, text='{"message":"not a spec","data":[]}',
                                          headers={"content-type": "application/json"})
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
                    return httpx.Response(200, text=json.dumps(TestOpenapiDiscovery._SPEC),
                                          headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        findings = run(self._eng(base_url, _T()))
        specs = [f for f in findings if f.raw.get("spec_url")]
        assert len(specs) == 1       # deduped by endpoint signature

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
        spec = {"swagger": "2.0", "info": {"title": "Legacy API"}, "host": "api.corp",
                "basePath": "/v1", "paths": {"/pay": {"post": {}}, "/me": {"get": {}}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/v2/api-docs":
                    return httpx.Response(200, text=json.dumps(spec),
                                          headers={"content-type": "application/json"})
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
            "openapi": "3.0.0", "info": {"title": "Secured API"},
            "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
            "security": [{"bearer": []}],
            "paths": {"/orders": {"get": {}}, "/public": {"get": {"security": []}}},
        }

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/openapi.json":
                    return httpx.Response(200, text=json.dumps(spec),
                                          headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url")][0]
        assert f.raw["security_schemes"] == 1
        assert f.raw["unauthenticated_operations"] == 1       # only the security:[] opt-out one

    def test_swagger_resources_listing_is_followed(self, base_url):
        """A Springfox /swagger-resources listing points at the real spec, which is then parsed."""
        from scanner.web.openapi_discovery import run
        spec = {"openapi": "3.0.0", "info": {"title": "Followed API"},
                "paths": {"/a": {"get": {}}}}

        class _T(httpx.BaseTransport):
            def handle_request(self, req):
                if req.url.path == "/swagger-resources":
                    return httpx.Response(200, text=json.dumps(
                        [{"name": "default", "location": "/v3/api-docs/custom", "url": "/v3/api-docs/custom"}]),
                        headers={"content-type": "application/json"})
                if req.url.path == "/v3/api-docs/custom":
                    return httpx.Response(200, text=json.dumps(spec),
                                          headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url") == "/v3/api-docs/custom"]
        assert f and f[0].raw["api_title"] == "Followed API"

    def test_yaml_spec_is_parsed(self, base_url):
        """A YAML OpenAPI spec is parsed when PyYAML is available (skipped otherwise)."""
        pytest.importorskip("yaml")
        from scanner.web.openapi_discovery import run
        yaml_spec = ("openapi: 3.0.0\ninfo:\n  title: YAML API\npaths:\n  /things:\n    get: {}\n"
                     "  /things/{id}:\n    delete: {}\n")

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
                    return httpx.Response(200, text=json.dumps(spec),
                                          headers={"content-type": "application/json"})
                if req.url.path == "/":
                    return httpx.Response(200, text="<html>home</html>")
                return httpx.Response(404, text="nope")

        f = [x for x in run(self._eng(base_url, _T())) if x.raw.get("spec_url")][0]
        assert f.raw["operation_count"] == 100
        assert len(f.raw["endpoints"]) == 40          # _MAX_LIST
        assert any("and 60 more" in str(e) for e in f.raw["evidence"])

    def test_registered_in_profile_and_taxonomy(self):
        import config
        assert "scanner.web.openapi_discovery" in config.PROFILE_MODULES["full"]
        assert config.FINDING_TAXONOMY["openapi_discovery"]["cwe"] == "CWE-200"


# ---------------------------------------------------------------------------
# java4shell_detect tests (version-based CVE-2026-114938 assessment)
# ---------------------------------------------------------------------------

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
    @pytest.mark.parametrize("version,verdict", [
        ("17.0.6", "vulnerable"), ("17.0.10", "vulnerable"), ("17.0.21", "vulnerable"),
        ("17.0.21.1", "patched"), ("17.0.22", "patched"), ("17.0.5", "patched"),
        ("21.0.13", "vulnerable"), ("21.0.0", "vulnerable"), ("21.0.13.1", "patched"),
        ("25.0.5", "vulnerable"), ("25.0.6", "patched"),
        ("27.0.1", "vulnerable"), ("27.0.1.1", "patched"), ("27.0.2", "patched"),
        ("1.8.0_131", "not_affected"), ("11.0.20", "not_affected"),
        ("20.0.1", "unlisted"), ("19.0.2", "unlisted"),
    ])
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
        eng = self._home(base_url, headers={
            "x-powered-by": "Servlet/4.0 JSP/2.3 (Apache Tomcat/9.0.50 Java/17.0.10)"})
        hi = [f for f in run(eng) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["java_version"] == "17.0.10"
        assert hi[0].raw["cve"] == "CVE-2026-114938"
        assert hi[0].raw["fixed_version"] == "17.0.21.1"
        assert hi[0].cwe == "CWE-787"
        assert hi[0].verified is False          # version-based inference, not active proof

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
                return httpx.Response(500, text=(
                    "<pre>java.lang.NullPointerException\n\tat app.Main(Main.java:10)\n"
                    "OpenJDK Runtime Environment (build 25.0.5+9)</pre>"))

        hi = [f for f in run(self._eng(base_url, _T())) if f.severity == Severity.HIGH]
        assert hi and hi[0].raw["java_version"] == "25.0.5"
        assert hi[0].raw["affected_line"] == 25

    def test_legacy_java8_not_affected_is_info(self, base_url):
        from scanner.vulns.java4shell_detect import run
        eng = self._home(base_url, headers={
            "x-powered-by": "Servlet/3.1 (Apache Tomcat/8.5.70 Java/1.8.0_131)"})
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


# ---------------------------------------------------------------------------
# php2shell_detect tests (version-based CVE-2026-109618 assessment)
# ---------------------------------------------------------------------------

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

    @pytest.mark.parametrize("version,verdict", [
        ("8.2.34", "vulnerable"), ("8.2.35", "patched"), ("8.2.40", "patched"),
        ("8.3.2", "vulnerable"), ("8.3.35", "vulnerable"), ("8.3.36", "patched"),
        ("8.4.26", "vulnerable"), ("8.4.27", "patched"),
        ("8.5.11", "vulnerable"), ("8.5.12", "patched"),
        ("8.1.30", "affected_backport"), ("8.0.30", "affected_backport"), ("7.4.33", "affected_backport"),
        ("5.6.40", "eol"), ("8.6.0", "unlisted"), ("9.0.0", "unlisted"),
    ])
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
        assert hi[0].raw["fixed_version"] is None       # no upstream fixed version for this branch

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


# ---------------------------------------------------------------------------
# error_disclosure — verbose errors / stack traces / debug pages (CWE-209, passive)
# ---------------------------------------------------------------------------

class TestErrorDisclosure:
    def _run(self, pages):
        from scanner.web.error_disclosure import run
        return run(_FakeCrawlEngine(pages))

    def test_python_traceback_is_medium(self):
        html = ('Traceback (most recent call last):\n'
                '  File "/app/views.py", line 42, in index\n'
                '    raise ValueError(x)\nValueError: boom')
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "python"]
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].cwe == "CWE-209"

    def test_werkzeug_debugger_is_high(self):
        html = ("<title>Werkzeug Debugger</title> werkzeug.debug "
                "The debugger caught an exception in your WSGI application.")
        fs = self._run({"https://t/boom": html})
        assert fs[0].raw["category"] == "werkzeug" and fs[0].severity is Severity.HIGH

    def test_dotnet_ysod_is_medium(self):
        html = ("Server Error in '/' Application. Stack Trace: "
                "System.NullReferenceException: Object reference not set.")
        fs = self._run({"https://t/x.aspx": html})
        assert any(f.raw.get("category") == "dotnet" and f.severity is Severity.MEDIUM for f in fs)

    def test_java_stack_trace_detected(self):
        html = ("java.lang.NullPointerException\n"
                "\tat com.example.Foo.bar(Foo.java:21)\n"
                "\tat org.apache.catalina.core.StandardWrapper.service(StandardWrapper.java:100)")
        fs = self._run({"https://t/app": html})
        assert any(f.raw.get("category") == "java" for f in fs)

    def test_php_warning_is_low(self):
        html = "<b>Warning</b>: mysqli_connect() failed in /var/www/html/db.php on line 12"
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "php"]
        assert hit and hit[0].severity is Severity.LOW

    def test_sql_error_detected(self):
        html = ("You have an error in your SQL syntax; check the manual. "
                "SQLSTATE[42000]: Syntax error or access violation")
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


# ---------------------------------------------------------------------------
# sri_check — missing Subresource Integrity on third-party assets (CWE-353, passive)
# ---------------------------------------------------------------------------

class TestSRICheck:
    def _run(self, pages):
        from scanner.web.sri_check import run
        return run(_FakeCrawlEngine(pages))

    def test_third_party_script_without_sri_is_medium(self):
        html = ('<script src="https://cdn.example.net/jquery.min.js"></script>')
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "script"]
        assert hit and hit[0].severity is Severity.MEDIUM
        assert hit[0].cwe == "CWE-353"
        assert "cdn.example.net/jquery.min.js" in hit[0].raw["examples"][0]

    def test_protocol_relative_third_party_flagged(self):
        html = '<script src="//cdn.other.com/a.js"></script>'
        fs = self._run({"https://t/": html})
        assert any(f.raw.get("category") == "script" for f in fs)

    def test_same_origin_script_not_flagged(self):
        html = '<script src="https://t/local.js"></script><script src="/also-local.js"></script>'
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_script_with_integrity_not_flagged(self):
        html = ('<script src="https://cdn.example.net/x.js" '
                'integrity="sha384-abc" crossorigin="anonymous"></script>')
        fs = self._run({"https://t/": html})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_third_party_stylesheet_is_low(self):
        html = '<link rel="stylesheet" href="https://fonts.vendor.com/style.css">'
        fs = self._run({"https://t/": html})
        hit = [f for f in fs if f.raw.get("category") == "stylesheet"]
        assert hit and hit[0].severity is Severity.LOW

    def test_data_uri_and_inline_ignored(self):
        html = ('<script>var x=1;</script>'
                '<script src="data:text/javascript,alert(1)"></script>'
                '<link rel="icon" href="https://cdn.x.com/favicon.ico">')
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


# ---------------------------------------------------------------------------
# secrets_scan — exposed cloud/SaaS credentials in crawled content (CWE-798, passive)
# ---------------------------------------------------------------------------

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
        assert self._GH not in hit[0].raw["secret"]              # redacted, never the full value

    def test_aws_access_key_id_is_high(self):
        fs = self._run({"https://t/": 'AWS_KEY = "AKIA1234567890ABCDEF"'})
        assert any(f.raw.get("provider") == "AWS Access Key ID" and f.severity is Severity.HIGH
                   for f in fs)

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
        assert any(f.raw.get("provider") == "Private Key (PEM)" and f.severity is Severity.CRITICAL
                   for f in fs)

    def test_shopify_access_token_is_critical(self):
        tok = "shpat_" + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
        fs = self._run({"https://t/app.js": f'SHOP="{tok}"'})
        hit = [f for f in fs if f.raw.get("provider") == "Shopify Access Token"]
        assert hit and hit[0].severity is Severity.CRITICAL and tok not in hit[0].raw["secret"]

    def test_google_oauth_client_secret_is_high(self):
        tok = "GOCSPX-" + "aB3dE5gH7jK9mN1pQ3sU5wX7zB9d"
        fs = self._run({"https://t/": f'client_secret="{tok}"'})
        assert any(f.raw.get("provider") == "Google OAuth Client Secret"
                   and f.severity is Severity.HIGH for f in fs)

    def test_google_access_token_ya29_is_high(self):
        tok = "ya29." + "A0b1C2d3E4f5G6h7I8j9K0l1M2n3O4p5Q6r7S8t9U0v1W2"
        fs = self._run({"https://t/": f'access_token="{tok}"'})
        assert any(f.raw.get("provider") == "Google OAuth Access Token"
                   and f.severity is Severity.HIGH for f in fs)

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
        assert any(f.raw.get("provider") == "Telegram Bot Token"
                   and f.severity is Severity.MEDIUM for f in fs)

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
        fs = self._run({"https://t/": 'A="sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUV"; '
                                      'B="AIzaSyA1234567890abcdefghijklmnopqrst0"'})
        assert all(f.severity is Severity.INFO for f in fs)

    def test_clean_is_info(self):
        fs = self._run({"https://t/": "<html>nothing secret here</html>"})
        assert fs[0].severity is Severity.INFO and "None Detected" in fs[0].title

    def test_registered_in_profile_and_taxonomy(self):
        import config
        assert "scanner.web.secrets_scan" in config.PROFILE_MODULES["passive"]
        assert config.FINDING_TAXONOMY["secrets_scan"]["cwe"] == "CWE-798"

    # ── gated sourcemap pass ──
    def _active_engine(self, pages, transport, profile="full", rate_delay=0):
        from scanner.crawler import CrawlResult
        eng = ScanEngine("https://t", profile=profile, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_sourcemap_reveals_secret_in_active_mode(self):
        from scanner.web import secrets_scan
        gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        sm = json.dumps({"version": 3, "sources": ["app.ts"],
                         "sourcesContent": [f'const token = "{gh}";']})

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                if str(request.url).endswith(".js.map"):
                    return httpx.Response(200, text=sm)
                return httpx.Response(404, text="nope")

        eng = self._active_engine({"https://t/bundle.js": "var a=1;//minified"}, _T())
        fs = secrets_scan.run(eng)
        hit = [f for f in fs if f.raw.get("provider") == "GitHub Token"]
        assert hit and any("sourcemap" in e for e in hit[0].raw["examples"])

    def test_sourcemap_not_fetched_in_passive_profile(self):
        from scanner.web import secrets_scan
        gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
        sm = json.dumps({"sourcesContent": [f'const token = "{gh}";']})

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text=sm)

        eng = self._active_engine({"https://t/bundle.js": "var a=1;"}, _T(), profile="passive")
        fs = secrets_scan.run(eng)
        assert all(f.severity is Severity.INFO for f in fs)   # passive never fetched the map

    def test_sourcemap_pass_tolerates_non_json(self):
        from scanner.web import secrets_scan

        class _T(httpx.BaseTransport):
            def handle_request(self, request):
                return httpx.Response(200, text="<html>not a sourcemap</html>")

        eng = self._active_engine({"https://t/bundle.js": "var a=1;"}, _T())
        fs = secrets_scan.run(eng)        # must not raise
        assert fs and fs[0].severity is Severity.INFO


# ---------------------------------------------------------------------------
# HTTP Parameter Pollution (hpp_detect)
# ---------------------------------------------------------------------------

class _HPPReflect(httpx.BaseTransport):
    """Reflect a duplicated parameter according to *policy*: first|last|both|concat|none."""

    def __init__(self, param: str, policy: str) -> None:
        self.param, self.policy = param, policy

    def handle_request(self, request):
        from urllib.parse import parse_qsl, urlparse
        vals = [v for k, v in parse_qsl(urlparse(str(request.url)).query, keep_blank_values=True)
                if k == self.param]
        if len(vals) < 2 or self.policy == "none":
            return httpx.Response(200, text="<html>no reflection</html>")
        a, b = vals[0], vals[1]
        if self.policy == "first":
            shown = a
        elif self.policy == "last":
            shown = b
        elif self.policy == "concat":
            shown = f"{a},{b}"
        else:  # both
            shown = f"{a} and {b}"
        return httpx.Response(200, text=f"<html>value={shown}</html>")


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


# ---------------------------------------------------------------------------
# Cache posture audit (cache_audit)
# ---------------------------------------------------------------------------

class _CacheTransport(httpx.BaseTransport):
    """Return a configured (headers, body) for the root, and optionally a deception body for .css."""

    def __init__(self, root_headers, root_body="<html>account page for alice</html>",
                 css_body=None, css_ctype="text/html", css_status=200):
        self.root_headers = root_headers
        self.root_body = root_body
        self.css_body = css_body
        self.css_ctype = css_ctype
        self.css_status = css_status

    def handle_request(self, request):
        path = urlparse(str(request.url)).path
        if path.endswith(".css"):
            if self.css_body is None:
                return httpx.Response(404, text="not found")
            return httpx.Response(self.css_status, text=self.css_body,
                                  headers={"content-type": self.css_ctype})
        return httpx.Response(200, text=self.root_body, headers=self.root_headers)


class TestCacheAudit:
    def _engine(self, transport, profile="full", rate_delay=0, pages=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine("http://cache.test", profile=profile, rate_delay=rate_delay)
        eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages or {}))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_cacheable_session_cookie_is_medium(self):
        from scanner.web import cache_audit
        t = _CacheTransport({"set-cookie": "sessionid=abc; Path=/",
                             "cache-control": "public, max-age=600"})
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Served Cacheable" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM and hit[0].verified

    def test_no_store_session_cookie_is_clean(self):
        from scanner.web import cache_audit
        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "no-store"})
        fs = cache_audit.run(self._engine(t))
        assert all(f.severity is Severity.INFO for f in fs)

    def test_private_session_cookie_is_clean(self):
        from scanner.web import cache_audit
        t = _CacheTransport({"set-cookie": "sessionid=abc", "cache-control": "private"})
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
        t = _CacheTransport({"set-cookie": "sessionid=abc"}, root_body=body,
                            css_body=body, css_ctype="text/html")
        fs = cache_audit.run(self._engine(t))
        hit = [f for f in fs if "Deception" in f.title]
        assert hit and hit[0].severity is Severity.MEDIUM

    def test_deception_not_flagged_when_css_is_real_stylesheet(self):
        from scanner.web import cache_audit
        t = _CacheTransport({"set-cookie": "sessionid=abc"},
                            css_body="body{color:red}", css_ctype="text/css")
        fs = cache_audit.run(self._engine(t))
        assert not [f for f in fs if "Deception" in f.title]

    def test_deception_not_flagged_on_soft_404(self):
        from scanner.web import cache_audit
        t = _CacheTransport({"set-cookie": "sessionid=abc"},
                            root_body="<html>account dashboard for alice</html>",
                            css_body="<html>404 totally different error page here</html>")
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


# ---------------------------------------------------------------------------
# Scan resume / checkpoint (scanner/output/checkpoint.py + engine --resume)
# ---------------------------------------------------------------------------

class TestCheckpoint:
    """Module-granular scan-progress persistence and --resume semantics."""

    def _finding(self, module="sqli_detect", title="SQLi in id", sev=Severity.HIGH,
                 verified=False):
        return Finding(module=module, title=title, description="desc",
                       severity=sev, recommendation="fix",
                       raw={"evidence": ["GET /?id=1", "reflected"], "confidence": "high"},
                       verified=verified)

    def test_finding_roundtrip_preserves_fields(self):
        from scanner.output import checkpoint as cp
        f = self._finding(verified=True)
        f.raw["verification"] = "payload reflected"
        g = cp.deserialize_finding(cp.serialize_finding(f))
        assert g.module == f.module
        assert g.title == f.title
        assert g.severity is Severity.HIGH          # back to the enum, not a str
        assert g.severity.value == "high"
        assert g.verified is True
        assert g.finding_id == f.finding_id
        assert g.raw["evidence"] == ["GET /?id=1", "reflected"]
        assert g.cwe == f.cwe and g.owasp == f.owasp   # taxonomy defaults carried

    def test_bad_severity_falls_back_to_info(self):
        from scanner.output import checkpoint as cp
        g = cp.deserialize_finding({"module": "m", "title": "t", "severity": "bogus"})
        assert g.severity is Severity.INFO

    def test_signature_order_independent_but_profile_sensitive(self):
        from scanner.output import checkpoint as cp
        a = cp.signature("full", ["b", "a", "c"])
        b = cp.signature("full", ["c", "b", "a"])
        assert a == b                                 # set, not sequence
        assert cp.signature("quick", ["a", "b", "c"]) != a   # profile matters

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
        assert c.load() is False                      # never raises
        assert c.pending(["m1"]) == ["m1"]

    # -- engine integration --------------------------------------------------

    def test_engine_resume_runs_only_pending(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp
        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect", "scanner.web.headers_check", "scanner.web.cors_check"]
        # Pre-seed as if a prior run finished 2/3 modules then was killed.
        seed = cp.Checkpoint("http://ex.com", "full", mods)
        seed.record(mods[0], [self._finding(module="sqli_detect", title="cached SQLi")])
        seed.record(mods[1], [self._finding(module="headers_check", title="cached hdr",
                                            sev=Severity.LOW)])
        ran: list[str] = []

        def fake_run_module(self, path):
            name = path.split(".")[-1]
            ran.append(name)
            return [Finding(module=name, title=f"{name} fresh", description="d",
                            severity=Severity.MEDIUM)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run_module)
        engine = ScanEngine("http://ex.com", profile="full", modules=mods, resume=True)
        findings = engine.run_scan()

        assert ran == ["cors_check"]                               # only the pending module re-ran
        assert {f.module for f in findings} == {"sqli_detect", "headers_check", "cors_check"}
        assert any(f.title == "cached SQLi" for f in findings)     # restored from checkpoint
        # Completed, so the checkpoint is cleared.
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False

    def test_engine_without_resume_writes_no_checkpoint(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp
        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect"]
        monkeypatch.setattr(ScanEngine, "_run_module",
                            lambda self, path: [Finding(module="sqli_detect", title="x",
                                                        description="d", severity=Severity.LOW)])
        ScanEngine("http://ex.com", profile="full", modules=mods, resume=False).run_scan()
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False

    def test_errored_module_stays_pending_for_resume(self, tmp_path, monkeypatch):
        from scanner.output import checkpoint as cp
        monkeypatch.setattr(cp, "CHECKPOINT_DIR", str(tmp_path))
        mods = ["scanner.vulns.sqli_detect", "scanner.web.cors_check"]

        def fake_run_module(self, path):
            if path.endswith("cors_check"):
                raise RuntimeError("boom")
            return [Finding(module="sqli_detect", title="ok", description="d",
                            severity=Severity.LOW)]

        monkeypatch.setattr(ScanEngine, "_run_module", fake_run_module)
        engine = ScanEngine("http://ex.com", profile="full", modules=mods, resume=True)
        engine.run_scan()
        # A complete run (even with an errored module) clears the checkpoint — the scan finished.
        assert cp.Checkpoint("http://ex.com", "full", mods).load() is False
        # The errored module was never recorded as done at any point.
        seen = {s["name"]: s["status"] for s in engine._run_stats}
        assert seen["cors_check"] == "error"
        assert seen["sqli_detect"] == "ok"


# ---------------------------------------------------------------------------
# proto_pollution tests (server-side prototype-pollution indicator)
# ---------------------------------------------------------------------------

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
                    if m:   # simulate the deep-merge reflecting the nested key as a bare field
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


# ---------------------------------------------------------------------------
# dom_xss tests — browser-verified DOM/stored/reflected XSS pass.
# The real pass drives Playwright; here a duck-typed fake page/context models a
# vulnerable sink (it "executes" any 12-hex token embedded in a navigated URL or
# a filled field value) so the orchestration helpers can be exercised offline.
# ---------------------------------------------------------------------------
import re as _re_domxss


class _FakeField:
    def __init__(self, page, name="comment"):
        self._page, self._name = page, name

    def get_attribute(self, attr):
        return self._name if attr in ("name", "id") else None

    def fill(self, value):
        if self._page.vulnerable:
            self._page._capture(value)          # the sink runs the payload

    def evaluate(self, script):                 # _submit() form-submit helper
        return True

    def press(self, key):
        pass


class _FakePage:
    def __init__(self, vulnerable=True, num_fields=1, prefix=""):
        self.vulnerable = vulnerable
        self.num_fields = num_fields
        self.prefix = prefix                    # how a captured token is recorded ("" or "ALERT:")
        self._hits: list[str] = []
        self.last_url = ""

    def _capture(self, text):
        from urllib.parse import unquote
        # The real browser URL-decodes before the sink runs; decode so a token isn't fused with a
        # neighbouring %27/%22 hex digit.
        for tok in _re_domxss.findall(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])", unquote(text or "")):
            self._hits.append(self.prefix + tok)

    def goto(self, url, timeout=None, wait_until=None):
        self.last_url = url
        if self.vulnerable:
            self._capture(url)

    def wait_for_timeout(self, ms):
        pass

    def evaluate(self, expr):
        return list(self._hits) if "__hadesxss_hits" in expr else None

    def query_selector_all(self, selector):
        return [_FakeField(self) for _ in range(self.num_fields)]

    def close(self):
        pass


class _FakeContext:
    def __init__(self, page_factory):
        self._pf = page_factory

    def new_page(self):
        return self._pf()

    def add_init_script(self, script):
        pass


class TestDomXss:
    def test_is_textish(self):
        from scanner.vulns import dom_xss
        assert dom_xss._is_textish("comment") and dom_xss._is_textish("userMessage")
        assert not dom_xss._is_textish("csrf_token")

    def test_set_param_sets_and_replaces(self):
        from scanner.vulns.dom_xss import _set_param
        assert "q=payload" in _set_param("http://x/s?q=old&p=1", "q", "payload")
        assert "p=1" in _set_param("http://x/s?q=old&p=1", "q", "payload")   # other params kept
        assert "id=9" in _set_param("http://x/s", "id", "9")                 # added when absent

    def test_det_and_poc_payload(self):
        from scanner.vulns import dom_xss
        det = dom_xss._det_payload('"><img src=x onerror="{cb}">', "'", "abc123def456")
        assert "window.__hadesxss('abc123def456')" in det
        assert dom_xss._POC in dom_xss._poc_payload('<img src=x onerror="{cb}">')

    def test_fired_token_distinguishes_hook_and_alert(self):
        from scanner.vulns.dom_xss import _fired_token
        hook = _FakePage(); hook._hits = ["deadbeef0001"]
        alert = _FakePage(); alert._hits = ["ALERT:deadbeef0002"]
        assert _fired_token(hook, "deadbeef0001") == "dom-hook"
        assert _fired_token(alert, "deadbeef0002") == "alert"
        assert _fired_token(hook, "notpresent01") == ""

    def test_candidates_prioritises_textish_forms(self, engine_factory, base_url, monkeypatch):
        monkeypatch.undo()                              # restore the real candidates() (autouse stub)
        from scanner.crawler import CrawlResult, Form
        from scanner.vulns.dom_xss import candidates
        eng = engine_factory({base_url: httpx.Response(200)})
        eng.get_crawl = MagicMock(return_value=CrawlResult(forms=[
            Form(action="/login", method="post", fields={"pin": "1", "code": "x"},
                 source_url="http://testserver/login"),
            Form(action="/post", method="post", fields={"comment": "hi"},
                 source_url="http://testserver/post"),
        ]))
        got = candidates(eng)
        # The textish (comment) form page ranks ahead of the login form page.
        assert got[0] == "http://testserver/post"
        assert eng.url in got                               # target always included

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
        monkeypatch.undo()                              # restore the real verify() (autouse stub)
        psa = pytest.importorskip("playwright.sync_api")  # optional extra; skip when absent
        from scanner.vulns import dom_xss

        class _FakeSP:
            def __enter__(self): return object()
            def __exit__(self, *a): return False

        class _FakeBrowser:
            def close(self): pass

        monkeypatch.setattr(psa, "sync_playwright", lambda: _FakeSP())
        monkeypatch.setattr(dom_xss.br, "launch_context",
                            lambda p, engine: (_FakeBrowser(),
                                               _FakeContext(lambda: _FakePage(vulnerable=True))))
        eng = engine_factory({base_url: httpx.Response(200)})
        hits = dom_xss.verify(eng, pages=["http://x/page"], params=[("http://x/s?id=1", "id")])
        assert hits                                   # at least the param + fragment vectors fire
        assert any(h.vector == "param" for h in hits)
        assert any(h.vector == "fragment" for h in hits)

    def test_verify_returns_empty_without_playwright(self, engine_factory, base_url, monkeypatch):
        monkeypatch.undo()                              # restore the real verify() (autouse stub)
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


# ---------------------------------------------------------------------------
# Logger configuration + structured helpers (scanner/output/logger.py)
# ---------------------------------------------------------------------------

class TestLogger:
    """Offline coverage for the loguru setup and the structured log helpers.

    All sinks are captured into an in-memory list so nothing touches the real
    ``logs/`` directory except the explicit file-sink test, which is redirected
    to a tmp path via monkeypatch.
    """

    def _capture(self):
        """Attach a sink that appends every record's message to a list; return (sink_id, messages)."""
        from loguru import logger
        messages: list[str] = []
        sink_id = logger.add(messages.append, level="DEBUG", format="{level}|{name}|{message}")
        return sink_id, messages

    def test_get_log_path_default_is_str(self):
        from scanner.output import logger as lg
        # Before any setup in a fresh import it is a string (possibly empty or a prior run's path).
        assert isinstance(lg.get_log_path(), str)

    def test_setup_logging_creates_file_and_returns_path(self, tmp_path, monkeypatch):
        from loguru import logger

        from scanner.output import logger as lg
        monkeypatch.setattr(lg, "_LOG_DIR", str(tmp_path / "logs"))
        try:
            path = lg.setup_logging(level="DEBUG", console_level="ERROR")
            assert path == lg.get_log_path()
            assert os.path.isfile(path)
            assert path.startswith(str(tmp_path))
            logger.complete()  # flush the enqueue=True file sink
            with open(path, encoding="utf-8") as fh:
                assert "Logging initialised" in fh.read()
        finally:
            logger.remove()  # tear down the sinks setup_logging added

    def test_log_finding_emits_severity_and_title(self):
        from scanner.output.logger import log_finding
        sink_id, messages = self._capture()
        try:
            f = _make_finding(Severity.HIGH, module="sqli", )
            f.title = "SQL injection"
            f.description = "boolean-based blind"
            log_finding(f)
            assert any("HIGH" in m and "SQL injection" in m for m in messages)
        finally:
            from loguru import logger
            logger.remove(sink_id)

    def test_log_finding_truncates_long_description(self):
        from scanner.output.logger import log_finding
        sink_id, messages = self._capture()
        try:
            f = _make_finding(Severity.LOW, module="x")
            f.description = "A" * 500
            log_finding(f)
            joined = "".join(messages)
            assert "A" * 200 in joined
            assert "A" * 201 not in joined
        finally:
            from loguru import logger
            logger.remove(sink_id)

    def test_log_request_formats_method_and_latency(self):
        from scanner.output.logger import log_request
        sink_id, messages = self._capture()
        try:
            log_request("get", "https://example.test/a", 200, 0.1234)
            msg = "".join(messages)
            assert "GET" in msg and "https://example.test/a" in msg
            assert "200" in msg and "123ms" in msg
        finally:
            from loguru import logger
            logger.remove(sink_id)

    def test_log_error_records_module_and_exception(self):
        from scanner.output.logger import log_error
        sink_id, messages = self._capture()
        try:
            try:
                raise ValueError("boom")
            except ValueError as exc:
                log_error("mymod", exc)
            msg = "".join(messages)
            assert "mymod" in msg and "boom" in msg
        finally:
            from loguru import logger
            logger.remove(sink_id)


# ---------------------------------------------------------------------------
# Console renderers (scanner/output/console.py)
# ---------------------------------------------------------------------------

class TestConsoleRenderers:
    """Exercise the Rich renderers offline by swapping the module-level console for a
    recording Console and asserting the rendered text. These are pure output functions:
    the goal is that every branch renders without raising and surfaces the right content."""

    import io as _io

    def _recorder(self, monkeypatch):
        """Install a recording Console on the console module; return it for .export_text()."""
        from rich.console import Console as _Console

        import scanner.output.console as con
        rec = _Console(file=self._io.StringIO(), record=True, width=200, force_terminal=False)
        monkeypatch.setattr(con, "console", rec)
        return rec

    def _finding(self, sev, module="headers_check", title="T", desc="D", **raw):
        f = _make_finding(sev, module=module, **raw)
        f.title = title
        f.description = desc
        return f

    def test_print_banner(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_banner()
        out = rec.export_text()
        assert "H A D E S" in out and "authorised testing only" in out.lower()

    def test_print_finding_line(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_finding(self._finding(Severity.HIGH, module="sqli_detect", title="SQLi"))
        out = rec.export_text()
        assert "HIGH" in out and "sqli_detect" in out and "SQLi" in out

    def test_print_findings_empty_shows_all_clear(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_findings([], "https://ex.test")
        out = rec.export_text()
        assert "No vulnerabilities found" in out

    def test_print_findings_full_row_enrichment(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        f = self._finding(Severity.CRITICAL, module="sqli_detect", title="SQLi",
                          desc="boolean blind", url="https://ex.test/p?id=1",
                          evidence=["len-diff 512"], verified=True, confidence="high",
                          retest="new",
                          exploitation=[{"step": 1, "description": "dump", "command": "sqlmap -u x"}],
                          status_code=200)
        f.verified = True
        f.verification = "response divergence confirmed"
        f.cwe = "CWE-89"
        f.skill_refs = [{"name": "exploiting-sql-injection"}]
        f.remediation_refs = [{"name": "parameterise-queries"}]
        f.redteam_tools = ["sqlmap"]
        info = self._finding(Severity.INFO, module="wellknown", title="security.txt present",
                             desc="contact present")
        con.print_findings([f, info], "https://ex.test")
        out = rec.export_text()
        assert "SQLi" in out and "verified" in out
        assert "NEW" in out
        assert "Information & Recon" in out and "security.txt present" in out

    def test_print_verification_links(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        f = self._finding(Severity.HIGH, module="sensitive_files", title="exposed .env",
                          url="https://ex.test/.env", status_code=200)
        con.print_verification_links([f], "https://ex.test")
        out = rec.export_text()
        assert "Verification Links" in out and "https://ex.test/.env" in out

    def test_print_verification_links_noop_when_none(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_verification_links([self._finding(Severity.LOW, module="cookie_analysis")],
                                     "https://ex.test")
        assert rec.export_text().strip() == ""

    def test_print_playbooks(self, monkeypatch):
        import scanner.intel.skills_kb as kb
        import scanner.output.console as con
        monkeypatch.setattr(kb, "distinct_skills", lambda findings: [
            {"name": "exploiting-xss", "mitre": ["T1059", "T1189"], "description": "XSS playbook"}])
        rec = self._recorder(monkeypatch)
        con.print_playbooks([self._finding(Severity.MEDIUM, module="xss_detect")])
        out = rec.export_text()
        assert "Recommended Playbooks" in out and "exploiting-xss" in out

    def test_print_playbooks_noop_when_none(self, monkeypatch):
        import scanner.intel.skills_kb as kb
        import scanner.output.console as con
        monkeypatch.setattr(kb, "distinct_skills", lambda findings: [])
        rec = self._recorder(monkeypatch)
        con.print_playbooks([self._finding(Severity.LOW)])
        assert rec.export_text().strip() == ""

    def test_print_retest_diff_baseline(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_retest_diff({"baseline": True}, 90, "A")
        assert "baseline" in rec.export_text().lower()

    def test_print_retest_diff_changes(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        new = [self._finding(Severity.HIGH, module="sqli_detect", title="new sqli")]
        still = [self._finding(Severity.MEDIUM, module="cors_check", title="old cors",
                               days_open=12, first_seen="2026-11-20T00:00:00")]
        fixed = [{"severity": "low", "module": "headers_check", "title": "fixed hdr", "id": "HDR-1"}]
        diff = {"new": new, "still_present": still, "fixed": fixed,
                "previous_score": 70, "previous_date": "2026-12-01T08:00:00"}
        con.print_retest_diff(diff, 85, "B")
        out = rec.export_text()
        assert "1 new" in out and "NEW" in out and "FIXED" in out
        assert "Longest-standing" in out and "open 12d" in out

    def test_print_retest_diff_no_change(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        still = [self._finding(Severity.LOW, module="cookie_analysis", title="x")]
        con.print_retest_diff({"new": [], "still_present": still, "fixed": []}, 80, "B")
        assert "No change" in rec.export_text()

    def test_print_coverage(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        cov = {"counts": {"ran": 40, "skipped": 2, "errored": 1, "timed_out": 0, "not_run": 3},
               "surface": {"crawled": True, "pages": 10, "parametrised_urls": 4, "forms": 2,
                           "params": 7, "probed_by": ["sqli_detect", "xss_detect"]},
               "module_rows": [{"name": "ssrf_detect", "status": "errored"},
                               {"name": "xxe_detect", "status": "timed_out"}]}
        con.print_coverage(cov)
        out = rec.export_text()
        assert "Coverage" in out and "40 ran" in out and "ssrf_detect" in out and "errored" in out

    def test_print_coverage_noop(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_coverage(None)
        assert rec.export_text().strip() == ""

    def test_print_summary(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        crit = self._finding(Severity.CRITICAL, module="sqli_detect", title="SQLi")
        crit.recommendation = "Use parameterised queries"
        info = self._finding(Severity.INFO, module="wellknown", title="info")
        con.print_summary([crit, info], 42)
        out = rec.export_text()
        assert "Scan Summary" in out and "42/100" in out
        assert "Top Critical Findings" in out and "Priority Recommendations" in out
        assert "parameterised queries" in out

    def test_print_report_paths(self, monkeypatch, tmp_path):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_report_paths(str(tmp_path / "r.html"), str(tmp_path / "r.json"),
                               log_path=str(tmp_path / "run.log"),
                               sarif_path=str(tmp_path / "r.sarif"),
                               md_path=str(tmp_path / "r.md"), csv_path=str(tmp_path / "r.csv"))
        out = rec.export_text()
        assert "Reports saved" in out and "r.html" in out and "r.sarif" in out and "r.csv" in out

    def test_print_report_paths_noop(self, monkeypatch):
        import scanner.output.console as con
        rec = self._recorder(monkeypatch)
        con.print_report_paths(None, None)
        assert rec.export_text().strip() == ""


# ---------------------------------------------------------------------------
# Shared injection plumbing (scanner/vulns/_common.py)
# ---------------------------------------------------------------------------

class TestCommonInjectionPlumbing:
    def _engine(self, base_url, transport, parametrised=None, forms=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            parametrised_urls=parametrised or [], forms=forms or []))
        eng._client = httpx.Client(transport=transport, follow_redirects=True, verify=False)
        return eng

    def test_inject_param_replaces_value_and_preserves_others(self):
        from scanner.vulns._common import inject_param
        out = inject_param("http://t/s?id=1&cat=2", "id", "' OR 1=1")
        q = parse_qs(urlparse(out).query)
        assert q["id"] == ["' OR 1=1"] and q["cat"] == ["2"]

    def test_inject_param_adds_missing_param(self):
        from scanner.vulns._common import inject_param
        out = inject_param("http://t/s?a=1", "b", "x")
        q = parse_qs(urlparse(out).query)
        assert q["a"] == ["1"] and q["b"] == ["x"]

    def test_similar_true_within_tolerance_false_outside(self):
        from scanner.vulns._common import similar
        assert similar("a" * 100, "a" * 102) is True
        assert similar("a" * 100, "a" * 200) is False
        assert similar("", "") is True  # guards the max(...,1) zero-division path

    def test_is_safe_mode_tolerant_of_mock_engine(self):
        from scanner.vulns._common import is_safe_mode
        class _NoAttr:  # no is_safe_mode()
            pass
        assert is_safe_mode(_NoAttr()) is False

    def test_get_returns_none_on_httperror(self):
        from scanner.vulns import _common
        eng = self._engine("http://t", httpx.MockTransport(lambda r: httpx.Response(200)))
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert _common.get(eng, "http://t/x") is None

    def test_timed_get_returns_seconds_then_none_on_error(self):
        from scanner.vulns import _common
        eng = self._engine("http://t", httpx.MockTransport(lambda r: httpx.Response(200)))
        eng.request = MagicMock(return_value=httpx.Response(200))
        elapsed = _common.timed_get(eng, "http://t/x")
        assert isinstance(elapsed, float) and elapsed >= 0
        eng.request = MagicMock(side_effect=httpx.ReadTimeout("slow"))
        assert _common.timed_get(eng, "http://t/x") is None

    def test_evidence_with_response(self):
        from scanner.vulns._common import Injector, evidence
        inj = Injector(label="URL parameter 'id'", param="id", inject=lambda p: None, proof=None)
        lines = evidence(inj, "payload", httpx.Response(200, text="hello"), indicator="hit")
        assert any("injected into URL parameter 'id'" in ln for ln in lines)
        assert len(lines) > 1  # response evidence appended

    def test_evidence_without_response_uses_indicator(self):
        from scanner.vulns._common import Injector, evidence
        inj = Injector(label="form field 'q'", param="q", inject=lambda p: None, proof=None)
        lines = evidence(inj, "payload", None, indicator="timing delay 5s")
        assert any("matched" in ln and "timing delay 5s" in ln for ln in lines)

    def test_iter_injectors_dedupes_params_and_fields(self, base_url):
        from scanner.crawler import Form
        from scanner.vulns._common import iter_injectors
        form = Form(action=f"{base_url}/submit", method="post",
                    fields={"id": "1", "comment": "x"}, source_url=base_url)
        eng = self._engine(base_url, httpx.MockTransport(lambda r: httpx.Response(200)),
                           parametrised=[f"{base_url}/a?id=1&id=1", f"{base_url}/b?id=9"],
                           forms=[form])
        injectors = iter_injectors(eng)
        names = [i.param for i in injectors]
        # 'id' appears in several URLs + the form but is enumerated once; 'comment' once.
        assert names.count("id") == 1 and names.count("comment") == 1

    def test_iter_injectors_includes_target_url_query(self):
        from scanner.vulns._common import iter_injectors
        eng = self._engine("http://t/search?q=hi",
                           httpx.MockTransport(lambda r: httpx.Response(200)))
        assert any(i.param == "q" for i in iter_injectors(eng))

    def test_url_injector_sends_payload_and_builds_proof(self, base_url):
        from scanner.vulns._common import iter_injectors
        eng = self._engine(base_url, httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                           parametrised=[f"{base_url}/p?id=1"])
        inj = next(i for i in iter_injectors(eng) if i.param == "id")
        resp = inj.inject("PAYLOAD")
        assert resp is not None and resp.status_code == 200
        assert "PAYLOAD" in inj.proof("PAYLOAD")
        assert inj.url is not None

    def test_form_injector_posts_payload(self, base_url):
        from scanner.crawler import Form
        from scanner.vulns._common import iter_injectors
        seen = {}

        def _handler(req):
            seen["method"] = req.method
            seen["url"] = str(req.url)
            return httpx.Response(200, text="done")

        form = Form(action=f"{base_url}/submit", method="post",
                    fields={"comment": "x"}, source_url=f"{base_url}/form")
        eng = self._engine(base_url, httpx.MockTransport(_handler), forms=[form])
        inj = next(i for i in iter_injectors(eng) if i.param == "comment")
        resp = inj.inject("<script>")
        assert resp is not None and resp.status_code == 200
        assert seen["method"] == "POST" and inj.proof is None

    def test_form_injector_get_method_and_error_path(self, base_url):
        from scanner.crawler import Form
        from scanner.vulns._common import iter_injectors
        # GET-method form → exercises the GET branch of _form_inject.
        form = Form(action=f"{base_url}/find", method="get",
                    fields={"q": "x"}, source_url=f"{base_url}/find")
        eng = self._engine(base_url, httpx.MockTransport(lambda r: httpx.Response(200, text="ok")),
                           forms=[form])
        inj = next(i for i in iter_injectors(eng) if i.param == "q")
        assert inj.inject("term").status_code == 200
        # A transport error during the submit is swallowed → None.
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert inj.inject("term") is None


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
        attempt = httpx.Response(200, text="sign out link — you are now logged in as the admin user, "
                                           "here is your full account dashboard and settings page below")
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
        eng._client = httpx.Client(transport=transport or httpx.MockTransport(lambda r: httpx.Response(404)),
                                   follow_redirects=False, verify=False)
        return eng

    def test_spray_forms_returns_empty_when_crawl_raises(self):
        from scanner.vulns import bruteforce
        eng = self._engine()
        eng.get_crawl = MagicMock(side_effect=RuntimeError("no crawl"))
        assert bruteforce._spray_forms(eng) == []

    def test_spray_forms_skips_form_without_password_field(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce
        form = Form(action="http://bf.test/x", method="post",
                    fields={"username": "x", "email": "y"}, source_url="http://bf.test/x")
        assert bruteforce._spray_forms(self._engine(forms=[form])) == []

    def test_spray_forms_skips_form_with_only_password_field(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce
        form = Form(action="http://bf.test/x", method="post",
                    fields={"password": "y"}, source_url="http://bf.test/x")
        assert bruteforce._spray_forms(self._engine(forms=[form])) == []

    def test_spray_forms_skips_unstable_baseline(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce

        class _Jitter(httpx.BaseTransport):
            def __init__(self): self.n = 0
            def handle_request(self, req):
                self.n += 1
                return httpx.Response(200, text="token=" + "x" * self.n * 50)

        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
        assert bruteforce._spray_forms(self._engine(forms=[form], transport=_Jitter())) == []

    def test_spray_forms_swallows_baseline_http_error(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce
        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
        eng = self._engine(forms=[form])
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert bruteforce._spray_forms(eng) == []

    def test_spray_forms_swallows_attempt_http_error(self):
        from scanner.crawler import Form
        from scanner.vulns import bruteforce
        form = Form(action="http://bf.test/login", method="post",
                    fields={"username": "x", "password": "y"}, source_url="http://bf.test/login")
        eng = self._engine(forms=[form])
        base = httpx.Response(200, text="invalid credentials")
        # First two calls (baseline) succeed and match; every credential attempt raises.
        eng.request = MagicMock(side_effect=[base, httpx.Response(200, text="invalid credentials")]
                                + [httpx.ConnectError("x")] * 40)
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
        assert bruteforce.run(eng) == []  # exception swallowed, run still returns


# ---------------------------------------------------------------------------
# crossdomain_policy tests (CWE-942 — Flash/Silverlight cross-domain policy)
# ---------------------------------------------------------------------------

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
                    return httpx.Response(200, text=crossdomain,
                                          headers={"content-type": "text/xml"})
                if p == "/clientaccesspolicy.xml" and clientaccess is not None:
                    return httpx.Response(200, text=clientaccess,
                                          headers={"content-type": "text/xml"})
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
        xml = ('<?xml version="1.0"?><cross-domain-policy>'
               '<allow-access-from domain="*"/></cross-domain-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        hit = [f for f in findings if f.severity == Severity.MEDIUM]
        assert hit, "wildcard allow-access-from must be flagged"
        assert hit[0].raw["verified"] is True
        assert hit[0].cwe == "CWE-942"
        assert hit[0].raw["wildcard_domains"] == ["*"]
        assert hit[0].raw["proof_url"].endswith("/crossdomain.xml")

    def test_scoped_flash_policy_is_info_only(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<cross-domain-policy>'
               '<allow-access-from domain="assets.example.com"/>'
               '<allow-access-from domain="*.trusted.com"/></cross-domain-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert findings and all(f.severity == Severity.INFO for f in findings)
        assert "assets.example.com" in findings[0].raw["scoped_domains"]
        # "*.trusted.com" is a scoped wildcard subdomain, NOT the dangerous bare "*".
        assert "*" not in findings[0].raw["scoped_domains"]

    def test_site_control_all_is_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<cross-domain-policy>'
               '<site-control permitted-cross-domain-policies="all"/>'
               '<allow-access-from domain="only.example.com"/></cross-domain-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert any(f.raw.get("site_control") == "all" and f.severity == Severity.MEDIUM
                   for f in findings)

    def test_master_only_site_control_not_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<cross-domain-policy>'
               '<site-control permitted-cross-domain-policies="master-only"/>'
               '<allow-access-from domain="only.example.com"/></cross-domain-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert all(f.raw.get("site_control") != "all" for f in findings)
        assert findings and findings[0].severity == Severity.INFO

    def test_wildcard_request_headers_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<cross-domain-policy>'
               '<allow-access-from domain="only.example.com"/>'
               '<allow-http-request-headers-from domain="*" headers="*"/>'
               '</cross-domain-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=xml)))
        assert any(f.raw.get("wildcard_headers") and f.severity == Severity.MEDIUM
                   for f in findings)

    def test_wildcard_silverlight_policy_flagged(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<?xml version="1.0"?><access-policy><cross-domain-access><policy>'
               '<allow-from><domain uri="*"/></allow-from>'
               '<grant-to><resource path="/" include-subpaths="true"/></grant-to>'
               '</policy></cross-domain-access></access-policy>')
        findings = run(self._eng(base_url, self._serve(clientaccess=xml)))
        hit = [f for f in findings if f.severity == Severity.MEDIUM]
        assert hit and hit[0].raw["policy"] == "clientaccesspolicy.xml"
        assert hit[0].raw["verified"] is True and hit[0].cwe == "CWE-942"

    def test_scoped_silverlight_policy_is_info(self, base_url):
        from scanner.web.crossdomain_policy import run
        xml = ('<access-policy><cross-domain-access><policy><allow-from>'
               '<domain uri="https://trusted.example.com"/></allow-from>'
               '<grant-to><resource path="/"/></grant-to></policy>'
               '</cross-domain-access></access-policy>')
        findings = run(self._eng(base_url, self._serve(clientaccess=xml)))
        assert findings and all(f.severity == Severity.INFO for f in findings)

    def test_both_files_wildcard_yields_two_findings(self, base_url):
        from scanner.web.crossdomain_policy import run
        cd = '<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
        ca = ('<access-policy><cross-domain-access><policy><allow-from>'
              '<domain uri="*"/></allow-from></policy></cross-domain-access></access-policy>')
        findings = run(self._eng(base_url, self._serve(crossdomain=cd, clientaccess=ca)))
        policies = {f.raw.get("policy") for f in findings if f.severity == Severity.MEDIUM}
        assert policies == {"crossdomain.xml", "clientaccesspolicy.xml"}

    def test_network_error_is_swallowed(self, base_url):
        from scanner.web.crossdomain_policy import run

        class _Boom(httpx.BaseTransport):
            def handle_request(self, req):
                raise httpx.ConnectError("down")

        assert run(self._eng(base_url, _Boom())) == []


# ---------------------------------------------------------------------------
# email_exposure tests (harvested address surface)
# ---------------------------------------------------------------------------

class TestEmailExposure:
    def _eng(self, url, emails=None, pages=None):
        from scanner.crawler import CrawlResult
        eng = ScanEngine(url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(
            emails=set(emails or []), pages=pages or {}))
        return eng

    def test_no_emails_returns_single_info(self):
        from scanner.web.email_exposure import run
        findings = run(self._eng("https://example.com", emails=[],
                                 pages={"https://example.com/": "<html></html>"}))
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
        findings = run(self._eng("https://example.com",
                                 emails=["zed@gmail.com", "admin@example.com"]))
        # emails are sorted, so admin@example.com comes first
        assert findings[0].raw["email"] == "admin@example.com"
        assert {f.raw["on_domain"] for f in findings} == {True, False}

    def test_malformed_address_without_at(self):
        from scanner.web.email_exposure import run
        findings = run(self._eng("https://example.com", emails=["notanemail"]))
        assert findings[0].raw["domain"] == "" and findings[0].raw["on_domain"] is False


# ---------------------------------------------------------------------------
# cms_detect tests (fingerprint each supported platform)
# ---------------------------------------------------------------------------

class TestCmsDetect:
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
        monkeypatch.setattr(cve_mapping, "lookup",
                            lambda name, ver, eng: calls.setdefault("args", (name, ver)) or [])
        html = ('<html><head><meta name="generator" content="WordPress 6.4.2">'
                '</head><body>/wp-content/themes/x</body></html>')
        eng = self._eng(home_html=html, paths={"/wp-login.php": (200, "login"),
                                               "/readme.html": (200, "Version 6.4.2")})
        findings = cms_detect.run(eng)
        assert findings[0].raw["cms"] == "WordPress" and findings[0].raw["version"] == "6.4.2"
        assert "html:wp-paths" in findings[0].raw["signals"]
        assert calls["args"] == ("WordPress", "6.4.2")

    def test_wordpress_version_from_readme_when_generator_absent(self):
        from scanner.web.cms_detect import run
        html = '<html><body>powered by /wp-includes/js</body></html>'
        eng = self._eng(home_html=html, paths={"/readme.html": (200, "Version 5.9")})
        f = run(eng)[0]
        assert f.raw["cms"] == "WordPress" and f.raw["version"] == "5.9"
        assert "path:readme.html" in f.raw["signals"]

    def test_joomla_detected_with_manifest_version(self):
        from scanner.web.cms_detect import run
        html = '<html><head><meta name="generator" content="Joomla! - Open Source"></head></html>'
        manifest = "<extension><version>4.3.1</version></extension>"
        eng = self._eng(home_html=html, paths={"/administrator/": (200, "admin"),
                                               "/administrator/manifests/files/joomla.xml": (200, manifest)})
        f = run(eng)[0]
        assert f.raw["cms"] == "Joomla" and f.raw["version"] == "4.3.1"

    def test_drupal_detected_via_header_and_changelog(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>Drupal.settings = {}</body></html>',
                        home_headers={"x-generator": "Drupal 9 (https://drupal.org)",
                                      "x-drupal-cache": "HIT"})
        f = run(eng)[0]
        assert f.raw["cms"] == "Drupal" and f.raw["version"] == "9"
        assert "header:x-drupal-cache" in f.raw["signals"]

    def test_drupal_version_from_changelog(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>/sites/default/files</body></html>',
                        paths={"/CHANGELOG.txt": (200, "Drupal 7.95, 2023-06-07")})
        f = run(eng)[0]
        assert f.raw["cms"] == "Drupal" and f.raw["version"] == "7.95"

    def test_magento_detected_with_version(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>Mage.Cookies()</body></html>',
                        paths={"/magento_version": (200, "2.4.6")})
        f = run(eng)[0]
        assert f.raw["cms"] == "Magento" and f.raw["version"] == "2.4.6"

    def test_shopify_hosted_platform(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>cdn.shopify.com/s/files</body></html>',
                        home_headers={"x-shopify-stage": "production"})
        f = run(eng)[0]
        assert f.raw["cms"] == "Shopify" and "hosted platform" in f.recommendation

    def test_wix_hosted_platform(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>static.wixstatic.com/x</body></html>',
                        home_headers={"x-wix-request-id": "abc"})
        assert run(eng)[0].raw["cms"] == "Wix"

    def test_squarespace_via_generator(self):
        from scanner.web.cms_detect import run
        html = '<html><head><meta name="generator" content="Squarespace"></head></html>'
        assert run(self._eng(home_html=html))[0].raw["cms"] == "Squarespace"

    def test_ghost_with_version(self):
        from scanner.web.cms_detect import run
        html = ('<html><head><meta name="generator" content="Ghost 5.75"></head>'
                '<body>/ghost/api/content</body></html>')
        f = run(self._eng(home_html=html))[0]
        assert f.raw["cms"] == "Ghost" and f.raw["version"] == "5.75"

    def test_typo3_with_version(self):
        from scanner.web.cms_detect import run
        html = ('<html><head><meta name="generator" content="TYPO3 11.5 CMS"></head>'
                '<body>/typo3temp/assets</body></html>')
        f = run(self._eng(home_html=html))[0]
        assert f.raw["cms"] == "TYPO3" and f.raw["version"] == "11.5"

    def test_prestashop_via_powered_by(self):
        from scanner.web.cms_detect import run
        eng = self._eng(home_html='<html><body>/modules/ps_banner</body></html>',
                        home_headers={"x-powered-by": "PrestaShop 1.7.8"})
        f = run(eng)[0]
        assert f.raw["cms"] == "PrestaShop" and f.raw["version"] == "1.7.8"

    def test_detector_exception_is_skipped(self, monkeypatch):
        from scanner.web import cms_detect
        # Force the WordPress detector to raise; run() must swallow it and continue.
        monkeypatch.setitem(cms_detect._DETECTORS, "WordPress",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        eng = self._eng(home_html='<html><head><meta name="generator" content="Ghost"></head></html>')
        assert cms_detect.run(eng)[0].raw["cms"] == "Ghost"

    def test_cve_lookup_failure_is_swallowed(self, monkeypatch):
        from scanner.vulns import cve_mapping
        from scanner.web import cms_detect
        monkeypatch.setattr(cve_mapping, "lookup",
                            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("cve down")))
        html = '<html><head><meta name="generator" content="Ghost 5.1"></head></html>'
        f = cms_detect.run(self._eng(home_html=html))
        assert f and f[0].raw["cms"] == "Ghost"  # finding still returned despite CVE failure


# ---------------------------------------------------------------------------
# dns_check framework-taxonomy tagging (per-finding CWE)
# ---------------------------------------------------------------------------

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
            def __init__(self, t): self._t = t
            def to_text(self): return self._t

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
        assert f.owasp == "A05:2021 Security Misconfiguration"  # module default (not overridden)


class TestPackagingVersion:
    """Packaging / version single-sourcing (pyproject + --version)."""

    def test_version_is_single_sourced(self):
        import _version
        assert isinstance(_version.__version__, str)
        # Semantic-version shape: MAJOR.MINOR.PATCH
        parts = _version.__version__.split(".")
        assert len(parts) == 3 and all(p.isdigit() for p in parts)

    def test_root_package_reexports_version(self):
        import importlib

        import _version
        root = importlib.import_module("__init__")
        assert root.__version__ == _version.__version__

    def test_version_flag_registered(self):
        import main
        assert main.__version__  # imported and non-empty

    def test_version_flag_exits_zero_and_prints_version(self, capsys):
        import _version
        import main
        with pytest.raises(SystemExit) as exc:
            main.build_parser().parse_args(["--version"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert _version.__version__ in out

    def test_pyproject_declares_entry_point(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        assert 'hades = "main:cli"' in pyproject
        assert 'requires-python = ">=3.10"' in pyproject
        # Version is sourced dynamically from _version, not hard-coded twice.
        assert 'attr = "_version.__version__"' in pyproject

    def test_pyproject_core_deps_mirror_requirements(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        for pkg in ("httpx", "rich", "dnspython", "cryptography", "beautifulsoup4",
                    "lxml", "loguru", "mmh3", "markdown"):
            assert pkg in pyproject, f"{pkg} missing from pyproject dependencies"
