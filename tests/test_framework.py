"""test_framework — WebScan unit tests.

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


class TestFindingTaxonomy:
    def test_autopopulates_framework_tags(self):
        f = Finding(module="sqli_detect", title="SQL Injection in 'id'", description="", severity=Severity.CRITICAL)
        assert f.cwe == "CWE-89"
        assert f.owasp.startswith("A03:2021")
        assert "T1190" in f.mitre
        assert f.cvss == 9.8
        assert f.finding_id.startswith("SQLI-")

    def test_info_finding_has_no_cvss(self):
        f = Finding(module="basic_info", title="IP Address", description="", severity=Severity.INFO)
        assert f.cvss is None

    def test_finding_id_is_stable_per_module_and_title(self):
        a = Finding(module="x", title="same title", description="d1", severity=Severity.LOW)
        b = Finding(module="x", title="same title", description="d2", severity=Severity.HIGH)
        c = Finding(module="x", title="other title", description="d1", severity=Severity.LOW)
        assert a.finding_id == b.finding_id  # ID ignores description/severity
        assert a.finding_id != c.finding_id  # ID changes with the title

    def test_explicit_values_are_not_overridden(self):
        f = Finding(
            module="sqli_detect",
            title="t",
            description="",
            severity=Severity.HIGH,
            cwe="CWE-999",
            cvss=1.0,
            mitre=["T9999"],
            finding_id="CUSTOM-1",
        )
        assert f.cwe == "CWE-999"
        assert f.cvss == 1.0
        assert f.mitre == ["T9999"]
        assert f.finding_id == "CUSTOM-1"

    def test_mitre_derived_from_raw_attack(self):
        # db_security stores its per-category ATT&CK technique in raw["attack"].
        f = Finding(
            module="db_security",
            title="Redis unauth",
            description="",
            severity=Severity.CRITICAL,
            raw={"attack": "T1190 Exploit Public-Facing Application"},
        )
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
        f = Finding(
            module="sqli_detect",
            title="t",
            description="",
            severity=Severity.CRITICAL,
            raw={"proof_url": "https://t/?id=1'"},
        )
        assert f.poc.startswith("curl ")
        assert "id=1" in f.poc

    def test_redteam_tools_filled_by_module(self):
        f = Finding(module="dir_scan", title="Found /admin", description="", severity=Severity.MEDIUM)
        assert "gobuster" in f.redteam_tools and "feroxbuster" in f.redteam_tools

    def test_redteam_tools_skipped_for_info(self):
        f = Finding(module="sqli_detect", title="no SQLi", description="", severity=Severity.INFO)
        assert f.redteam_tools == []

    def test_redteam_tools_by_db_category(self):
        f = Finding(
            module="db_security",
            title="Redis unauth",
            description="",
            severity=Severity.CRITICAL,
            raw={"db_category": "unauth"},
        )
        assert "crackmapexec" in f.redteam_tools

    def test_redteam_tools_not_overridden(self):
        f = Finding(module="dir_scan", title="t", description="", severity=Severity.LOW, redteam_tools=["custom-tool"])
        assert f.redteam_tools == ["custom-tool"]


class TestVerificationStatus:
    def test_defaults_to_unverified(self):
        f = Finding(module="headers_check", title="Missing HSTS", description="", severity=Severity.LOW)
        assert f.verified is False
        assert f.verification == ""
        assert f.raw["verified"] is False

    def test_verified_from_raw(self):
        f = Finding(
            module="sqli_detect",
            title="t",
            description="",
            severity=Severity.CRITICAL,
            raw={"verified": True, "verification": "boolean split observed"},
        )
        assert f.verified is True
        assert f.verification == "boolean split observed"

    def test_verified_flag_gets_default_note(self):
        f = Finding(module="sqli_detect", title="t", description="", severity=Severity.CRITICAL, raw={"verified": True})
        assert f.verified is True
        assert "evidence" in f.verification  # default note points at the stored evidence

    def test_explicit_fields_sync_into_raw(self):
        f = Finding(
            module="xss_detect",
            title="t",
            description="",
            severity=Severity.HIGH,
            verified=True,
            verification="payload reflected unencoded",
        )
        assert f.raw["verified"] is True
        assert f.raw["verification"] == "payload reflected unencoded"

    def test_json_report_exposes_verification(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json

        f = Finding(
            module="sqli_detect",
            title="SQLi",
            description="",
            severity=Severity.CRITICAL,
            raw={"verified": True, "verification": "true/false pages differ"},
        )
        path = generate_json([f], "http://t", 10, output_path=str(tmp_path))
        data = json.loads(open(path, encoding="utf-8").read())
        finding = data["findings"][0]
        assert finding["verified"] is True
        assert finding["verification"] == "true/false pages differ"

    def test_html_report_renders_badge_only_when_verified(self, tmp_path):
        from scanner.output.report_html import generate_html

        verified = Finding(
            module="sqli_detect",
            title="SQLi",
            description="d",
            severity=Severity.CRITICAL,
            raw={"verified": True, "verification": "boolean split"},
        )
        unverified = Finding(module="headers_check", title="Missing HSTS", description="d", severity=Severity.LOW)
        html = open(generate_html([verified], "http://t", 10, output_path=str(tmp_path)), encoding="utf-8").read()
        assert '<span class="v-badge"' in html and "boolean split" in html
        html2 = open(generate_html([unverified], "http://t", 90, output_path=str(tmp_path)), encoding="utf-8").read()
        assert '<span class="v-badge"' not in html2  # CSS defines .v-badge; no span is rendered

    def test_console_shows_verified_marker(self):
        import io

        from rich.console import Console

        from scanner.output import console as con

        saved = con.console
        con.console = Console(file=io.StringIO(), width=160, force_terminal=False)
        try:
            f = Finding(
                module="sqli_detect",
                title="SQL Injection",
                description="desc",
                severity=Severity.CRITICAL,
                raw={"verified": True, "verification": "true/false differ"},
            )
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

        inj = Injector(
            label="URL parameter 'q'",
            param="q",
            inject=_inject,
            proof=lambda p: "https://t/?q=" + p,
            url="https://t/?q=1",
        )
        f = _test(inj)
        assert f is not None and f.verified is True
        assert "evaluated" in f.verification

    def test_command_injection_output_based_is_verified(self):
        from scanner.vulns._common import Injector
        from scanner.vulns.command_injection import _OUTPUT_PAYLOADS, _test

        payload = _OUTPUT_PAYLOADS[0]
        inj = Injector(
            label="URL parameter 'cmd'",
            param="cmd",
            inject=lambda p: _resp("uid=0(root) gid=0(root)" if p == payload else "x"),
            proof=lambda p: "https://t/?cmd=" + p,
            url="https://t/?cmd=1",
        )
        f = _test(MagicMock(), inj, allow_time=False)
        assert f is not None and f.verified is True
        assert "output" in f.verification

    def test_ssrf_inband_finding_is_verified(self):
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
        assert f is not None and f.verified is True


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
            except SyntaxError as exc:  # pragma: no cover - reported as an offender
                offenders.append(f"{p}: {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.FormattedValue):
                    seg = ast.get_source_segment(src, node.value)
                    if seg and "\\" in seg:
                        offenders.append(f"{p}:{node.value.lineno}: {seg[:60]}")
        assert not offenders, "backslash in f-string expression (breaks Python 3.10/3.11): " + "; ".join(offenders)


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
        assert find_config(None) == "hades.toml"  # ./hades.toml picked up
        (tmp_path / "hades.toml").unlink()
        assert find_config(None) is None

    def test_select_defaults_filters_unknown_and_normalises_hyphens(self):
        from scanner.config_file import select_defaults

        cfg = {"profile": "full", "ignore-file": ".hadesignore", "totally_unknown": 1}
        valid = {"profile", "ignore_file", "threads"}
        out = select_defaults(cfg, valid)
        assert out == {"profile": "full", "ignore_file": ".hadesignore"}  # unknown dropped, hyphen→_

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

        f = Finding(
            "hephaestus_tls",
            "TLS 1.0 Enabled",
            "d",
            Severity.MEDIUM,
            cwe="CWE-326",
            owasp="A02:2021 Cryptographic Failures",
            mitre=["T1557"],
            raw={"confidence": "high", "evidence": ["Protocol: TLS 1.0"], "references": ["https://example/ref"]},
        )
        out = generate_json([f], "http://t.test", 55, output_path=str(tmp_path))
        fj = json.load(open(out, encoding="utf-8"))["findings"][0]
        for k in (
            "severity",
            "confidence",
            "cwe",
            "owasp",
            "mitre_attack",
            "evidence",
            "references",
            "recommendation",
            "poc",
        ):
            assert k in fj, f"missing JSON key: {k}"
        assert fj["confidence"] == "high" and fj["evidence"] == ["Protocol: TLS 1.0"]

    def test_pdf_output_was_removed(self):
        import main

        assert not hasattr(main, "OUTPUT_FORMATS")
        with pytest.raises(SystemExit):  # --output flag no longer exists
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

        print_report_paths("reports/x.html", "reports/x.json", "logs/x.log")  # must not raise

    def test_cli_entrypoint_exists(self):
        import hades
        import main

        assert callable(main.cli) and hades.run is main.run


class TestVulnInfoSeparation:
    """Informational (INFO) findings are presented separately from real vulnerabilities."""

    @staticmethod
    def _vuln():
        return Finding(
            module="headers_check",
            title="Missing CSP",
            description="No CSP header",
            severity=Severity.HIGH,
            cwe="CWE-693",
            owasp="A05:2021 Misconfig",
            cvss=6.1,
        )

    @staticmethod
    def _info(title="Server: nginx", desc="banner"):
        return Finding(module="basic_info", title=title, description=desc, severity=Severity.INFO)

    # ── HTML ──────────────────────────────────────────────────────────────
    def test_html_splits_vulns_and_info(self, tmp_path):
        import re
        from pathlib import Path

        from scanner.output.report_html import generate_html

        out = generate_html(
            [self._vuln(), self._info("Server: IIS", "banner")],
            "http://d.test",
            55,
            output_path=str(tmp_path / "reports"),
        )
        h = Path(out).read_text(encoding="utf-8")
        assert ">Vulnerabilities<" in h and ">Information<" in h
        table = re.search(r'<table class="findings-table">.*?</table>', h, re.S).group(0)
        assert "Missing CSP" in table  # the vuln is in the severity table
        assert "Server: IIS" not in table  # the INFO item is NOT in the severity table
        assert 'class="info-item"' in h and "info-chip" in h
        assert "Server: IIS" in h.split(">Information<")[1]  # … it's in the Information section
        assert ">INFO<" not in table  # no INFO sev-badge row

    def test_html_no_info_section_when_no_info(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html

        h = Path(generate_html([self._vuln()], "http://d.test", 70, output_path=str(tmp_path / "reports"))).read_text(
            encoding="utf-8"
        )
        assert ">Information<" not in h and 'class="info-item"' not in h

    def test_html_no_vulnerabilities_note_when_info_only(self, tmp_path):
        from pathlib import Path

        from scanner.output.report_html import generate_html

        h = Path(generate_html([self._info()], "http://d.test", 100, output_path=str(tmp_path / "reports"))).read_text(
            encoding="utf-8"
        )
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


class TestCommonInjectionPlumbing:
    def _engine(self, base_url, transport, parametrised=None, forms=None):
        from scanner.crawler import CrawlResult

        eng = ScanEngine(base_url, rate_delay=0)
        eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=parametrised or [], forms=forms or []))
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

    def test_iter_injectors_dedupes_by_endpoint_and_name(self, base_url):
        from scanner.crawler import Form
        from scanner.vulns._common import iter_injectors

        form = Form(action=f"{base_url}/submit", method="post", fields={"id": "1", "comment": "x"}, source_url=base_url)
        eng = self._engine(
            base_url,
            httpx.MockTransport(lambda r: httpx.Response(200)),
            # /a lists 'id' twice (one input), /b and /a/12 run different code (so 'id' is tested on each),
            # /a/34 shares /a/{id}'s shape so it is folded in.
            parametrised=[f"{base_url}/a?id=1&id=1", f"{base_url}/b?id=9", f"{base_url}/a/12?id=1", f"{base_url}/a/34?id=1"],
            forms=[form],
        )
        injectors = iter_injectors(eng)
        names = [i.param for i in injectors]
        # 'id' is tested once per distinct endpoint (GET /a, GET /b, GET /a/{id}, POST /submit); 'comment' once.
        assert names.count("id") == 4 and names.count("comment") == 1
        titles = sorted(i.title for i in injectors if i.param == "id")
        assert titles == ["id in /a", "id in /a/{id}", "id in /b", "id in /submit"]

    def test_select_points_caps_one_name_across_endpoints(self):
        from scanner.vulns._common import MAX_ENDPOINTS_PER_NAME, select_points

        urls = [f"http://t/p{i}?lang=en" for i in range(MAX_ENDPOINTS_PER_NAME + 5)]
        points, skipped = select_points(urls)
        assert len(points) == MAX_ENDPOINTS_PER_NAME and skipped == 5

    def test_select_points_tests_framework_tokens_once(self):
        from scanner.vulns._common import select_points

        urls = ["http://t/a?csrf_token=x", "http://t/b?csrf_token=y", "http://t/c?q=1", "http://t/d?q=2"]
        names = [(p.name, p.endpoint) for p in select_points(urls)[0]]
        # the CSRF token is plumbing read on every page → tested once; 'q' is per-endpoint.
        assert names.count(("csrf_token", "/a")) == 1 and sum(n == "csrf_token" for n, _ in names) == 1
        assert sum(n == "q" for n, _ in names) == 2

    def test_iter_injectors_includes_target_url_query(self):
        from scanner.vulns._common import iter_injectors

        eng = self._engine("http://t/search?q=hi", httpx.MockTransport(lambda r: httpx.Response(200)))
        assert any(i.param == "q" for i in iter_injectors(eng))

    def test_url_injector_sends_payload_and_builds_proof(self, base_url):
        from scanner.vulns._common import iter_injectors

        eng = self._engine(
            base_url, httpx.MockTransport(lambda r: httpx.Response(200, text="ok")), parametrised=[f"{base_url}/p?id=1"]
        )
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

        form = Form(action=f"{base_url}/submit", method="post", fields={"comment": "x"}, source_url=f"{base_url}/form")
        eng = self._engine(base_url, httpx.MockTransport(_handler), forms=[form])
        inj = next(i for i in iter_injectors(eng) if i.param == "comment")
        resp = inj.inject("<script>")
        assert resp is not None and resp.status_code == 200
        assert seen["method"] == "POST" and inj.proof is None

    def test_form_injector_get_method_and_error_path(self, base_url):
        from scanner.crawler import Form
        from scanner.vulns._common import iter_injectors

        # GET-method form → exercises the GET branch of _form_inject.
        form = Form(action=f"{base_url}/find", method="get", fields={"q": "x"}, source_url=f"{base_url}/find")
        eng = self._engine(base_url, httpx.MockTransport(lambda r: httpx.Response(200, text="ok")), forms=[form])
        inj = next(i for i in iter_injectors(eng) if i.param == "q")
        assert inj.inject("term").status_code == 200
        # A transport error during the submit is swallowed → None.
        eng.request = MagicMock(side_effect=httpx.ConnectError("down"))
        assert inj.inject("term") is None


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
        assert 'hades = "main:run"' in pyproject
        assert 'requires-python = ">=3.10"' in pyproject
        # Version is sourced dynamically from _version, not hard-coded twice.
        assert 'attr = "_version.__version__"' in pyproject

    def test_pyproject_core_deps_mirror_requirements(self):
        from pathlib import Path

        root = Path(__file__).resolve().parent.parent
        pyproject = (root / "pyproject.toml").read_text(encoding="utf-8")
        for pkg in (
            "httpx",
            "rich",
            "dnspython",
            "cryptography",
            "beautifulsoup4",
            "lxml",
            "loguru",
            "mmh3",
            "markdown",
        ):
            assert pkg in pyproject, f"{pkg} missing from pyproject dependencies"


class TestReleaseProcess:
    """Release automation: CHANGELOG section extraction + tag/version consistency.

    These guard the release pipeline (``tools/extract_changelog.py`` +
    ``.github/workflows/release.yml``): a pushed ``vX.Y.Z`` tag becomes a GitHub Release
    whose body is the matching CHANGELOG section, so the notes must be extractable and the
    tag must agree with ``_version.py``.
    """

    _SAMPLE = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "### Added\n- work in progress\n\n"
        "## [1.2.0] - 2026-12-10\n\n"
        "### Added\n- a shiny feature\n\n"
        "### Fixed\n- a nasty bug\n\n"
        "## [1.1.0] - 2026-11-01\n\n"
        "### Added\n- older stuff\n"
    )

    def test_extract_named_version(self):
        from tools.extract_changelog import extract_section

        body = extract_section(self._SAMPLE, "1.2.0")
        assert body is not None
        assert "a shiny feature" in body
        assert "a nasty bug" in body
        # Must stop at the next version heading — the older section must not bleed in.
        assert "older stuff" not in body
        # And it must not bleed upward into Unreleased.
        assert "work in progress" not in body

    def test_extract_is_v_prefix_and_bracket_insensitive(self):
        from tools.extract_changelog import extract_section

        want = extract_section(self._SAMPLE, "1.2.0")
        assert extract_section(self._SAMPLE, "v1.2.0") == want
        assert extract_section(self._SAMPLE, "[1.2.0]") == want
        assert extract_section(self._SAMPLE, "V1.2.0") == want

    def test_extract_unreleased(self):
        from tools.extract_changelog import extract_section

        body = extract_section(self._SAMPLE, "Unreleased")
        assert body is not None and "work in progress" in body

    def test_extract_missing_returns_none(self):
        from tools.extract_changelog import extract_section

        assert extract_section(self._SAMPLE, "9.9.9") is None

    def test_extract_trims_surrounding_blank_lines(self):
        from tools.extract_changelog import extract_section

        body = extract_section(self._SAMPLE, "1.2.0")
        assert body == body.strip()

    def test_extract_stops_at_link_reference_block(self):
        # The last version section must not absorb the trailing Keep-a-Changelog link refs.
        from tools.extract_changelog import extract_section

        text = (
            "# Changelog\n\n"
            "## [1.0.0] - 2026-12-10\n\n"
            "### Added\n- the thing\n\n"
            "[Unreleased]: https://example.com/compare/v1.0.0...HEAD\n"
            "[1.0.0]: https://example.com/releases/tag/v1.0.0\n"
        )
        body = extract_section(text, "1.0.0")
        assert body == "### Added\n- the thing"
        assert "http" not in body

    def test_real_changelog_has_current_version_or_unreleased(self):
        # The live CHANGELOG must always carry notes for the current version, either under a
        # cut ``[X.Y.Z]`` section or still in ``[Unreleased]`` — otherwise a release would ship
        # with empty notes.
        import _version
        from tools.extract_changelog import CHANGELOG, extract_section

        text = CHANGELOG.read_text(encoding="utf-8")
        assert (
            extract_section(text, _version.__version__) is not None
            or extract_section(text, "Unreleased") is not None
        )

    def test_version_matches_cli_accepts_matching_tag(self):
        import _version
        from tools.extract_changelog import main

        assert main(["--version-matches", f"v{_version.__version__}"]) == 0

    def test_version_matches_cli_rejects_mismatched_tag(self):
        from tools.extract_changelog import main

        assert main(["--version-matches", "v0.0.1-nope"]) == 1

    def test_release_workflow_present_and_tag_gated(self):
        from pathlib import Path

        root = Path(__file__).resolve().parent.parent
        wf = root / ".github" / "workflows" / "release.yml"
        assert wf.exists(), "release workflow missing"
        text = wf.read_text(encoding="utf-8")
        # Triggered by SemVer tags and verifies the tag against _version.py before releasing.
        assert "tags:" in text
        assert "extract_changelog.py" in text
