"""test_output — WebScan unit tests.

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


class TestSarifExport:
    def _findings(self):
        return [
            Finding(
                "sqli_detect",
                "SQLi",
                "Boolean-based injection",
                Severity.CRITICAL,
                recommendation="Use parameterised queries.",
                raw={
                    "verified": True,
                    "evidence": ["GET /?id=1 -> 200"],
                    "proof_url": "http://t/?id=1",
                    "confidence": "high",
                },
            ),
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
        assert len(run["tool"]["driver"]["rules"]) == 3  # one rule per distinct finding

    def test_level_mapping(self):
        from scanner.output.report_sarif import build_sarif

        run = build_sarif(self._findings(), "http://t")["runs"][0]
        levels = [r["level"] for r in run["results"]]
        assert levels == ["error", "warning", "note"]  # critical→error, medium→warning, info→note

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
        json.loads(open(path, encoding="utf-8").read())

    def test_generate_returns_none_on_write_error(self, tmp_path):
        from scanner.output.report_sarif import generate_sarif

        blocker = tmp_path / "blocker"
        blocker.write_text("x")
        assert generate_sarif(self._findings(), "http://t", output_path=str(blocker / "sub")) is None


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
        spread = [_make_finding(Severity.CRITICAL, module=f"m{i}") for i in range(3)]

        same_score, _ = calculate_score(same_module)
        spread_score, _ = calculate_score(spread)
        assert same_score > spread_score

    def test_five_criticals_not_mechanically_zero(self):
        """Five criticals in one module no longer collapse the score to 0."""
        findings = [_make_finding(Severity.CRITICAL, module="noisy") for _ in range(5)]
        score, _ = calculate_score(findings)
        assert score > 0

    def test_low_confidence_penalised_less(self):
        high = calculate_score([_make_finding(Severity.HIGH, confidence="high")])[0]
        low = calculate_score([_make_finding(Severity.HIGH, confidence="low")])[0]
        assert low > high  # lower confidence ⇒ smaller penalty ⇒ higher score

    @pytest.mark.parametrize(
        "findings,expected_grade",
        [
            ([], "A"),
            ([_make_finding(Severity.CRITICAL, module="a")], "B"),  # 75
            ([_make_finding(Severity.CRITICAL, module="a"), _make_finding(Severity.LOW, module="b")], "C"),  # 73
            ([_make_finding(Severity.CRITICAL, module="a"), _make_finding(Severity.CRITICAL, module="b")], "D"),  # 50
            ([_make_finding(Severity.CRITICAL, module=f"m{i}") for i in range(3)], "F"),  # 25
        ],
    )
    def test_grade_boundaries(self, findings, expected_grade):
        _, grade = calculate_score(findings)
        assert grade == expected_grade

    def test_signatures_stable(self):
        from scanner.output.scorer import score_findings

        findings = [_make_finding(Severity.HIGH)]
        score, grade = calculate_score(findings)
        assert isinstance(score, int) and isinstance(grade, str)
        assert isinstance(score_findings(findings), int)


class TestPlaybookHtmlRendering:
    def test_local_md_playbook_rendered_to_html(self, tmp_path):
        import re
        from pathlib import Path

        from scanner.engine import Finding, Severity
        from scanner.output.report_html import generate_html

        skilldir = tmp_path / "skills" / "exploiting-sql-injection-vulnerabilities"
        skilldir.mkdir(parents=True)
        md = skilldir / "SKILL.md"
        md.write_text(
            "---\nname: x\ntags:\n  - sqli\n---\n# Exploit SQLi\n\n```bash\nsqlmap -u URL\n```\n", encoding="utf-8"
        )

        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [
            {
                "name": "exploiting-sql-injection-vulnerabilities",
                "description": "Weaponize SQL injection.",
                "href": md.as_uri(),
                "tags": ["sqli"],
                "mitre": ["T1190"],
            }
        ]

        out = generate_html([f], "http://demo.test", 40, output_path=str(tmp_path / "reports"))
        report = Path(out).read_text(encoding="utf-8")
        hrefs = re.findall(r'class="ref-pill ref-play" href="([^"]+)"', report)
        assert hrefs and hrefs[0].endswith(".html")  # badge now points to rendered HTML
        pb = tmp_path / "reports" / "playbooks" / "exploiting-sql-injection-vulnerabilities.html"
        assert pb.is_file()
        page = pb.read_text(encoding="utf-8")
        assert "<pre>" in page and "sqlmap -u URL" in page  # markdown actually rendered
        assert "name: x" not in page  # YAML frontmatter stripped

    def test_github_https_playbook_link_left_untouched(self, tmp_path):
        from scanner.engine import Finding, Severity
        from scanner.output.report_html import generate_html

        gh = "https://github.com/x/y/blob/main/skills/z/SKILL.md"
        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.HIGH)
        f.skill_refs = [{"name": "z", "description": "d", "href": gh, "tags": [], "mitre": []}]
        generate_html([f], "http://d.test", 30, output_path=str(tmp_path / "reports"))
        assert f.skill_refs[0]["href"] == gh  # GitHub renders Markdown already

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
        missing = tmp_path / "skills" / name / "SKILL.md"  # never created → unreadable
        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [{"name": name, "description": "d", "href": missing.as_uri(), "tags": [], "mitre": []}]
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
        md.write_text("# x\n", encoding="utf-8")  # exists locally, but markdown is missing

        real_import = builtins.__import__

        def fake_import(n, *a, **k):
            if n == "markdown":
                raise ImportError("simulated missing markdown")
            return real_import(n, *a, **k)

        monkeypatch.setattr(builtins, "__import__", fake_import)

        f = Finding(module="sqli_detect", title="SQLi", description="x", severity=Severity.CRITICAL)
        f.skill_refs = [{"name": name, "description": "d", "href": md.as_uri(), "tags": [], "mitre": []}]
        generate_html([f], "http://d.test", 40, output_path=str(tmp_path / "reports"))
        href = f.skill_refs[0]["href"]
        assert href == github_url(name)
        assert href.startswith("https://github.com/") and "/blob/" in href
        assert not href.startswith("file:")


class TestReportRefsCollapse:
    """Per-finding detail is collapsed into an expandable <details> so the report stays scannable."""

    def test_secondary_refs_collapsed_primary_visible(self):
        from scanner.output.report_html import _refs_html

        f = Finding(
            module="sqli_detect",
            title="SQLi: id",
            description="x",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021 Injection",
            cvss=9.8,
        )
        f.mitre = ["T1190"]
        f.redteam_tools = ["sqlmap"]
        f.skill_refs = [{"name": "exploiting-sql-injection-vulnerabilities", "href": "https://x/y", "mitre": []}]
        f.remediation_refs = [
            {"name": "implementing-web-application-logging-with-modsecurity", "href": "https://x/z", "mitre": []}
        ]
        f.poc = "sqlmap -u URL --batch"
        html = _refs_html(f, "#f85149")
        before = html.split("<details")[0]  # the always-visible part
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

        f = Finding(module="basic_info", title="IP Address", description="1.2.3.4", severity=Severity.INFO)
        html = _refs_html(f, "#58a6ff")
        assert "<details" not in html  # nothing to collapse
        assert '<div class="refs">' in html  # primary row (finding ID) still rendered

    def test_poc_not_duplicated_in_description_cell(self):
        from scanner.output.report_html import _findings_table_html

        f = Finding(module="sqli_detect", title="SQLi", description="param id", severity=Severity.CRITICAL)
        f.poc = "sqlmap -u URL --batch"
        table = _findings_table_html([f])
        # the PoC appears once (inside the details), not also in the description cell
        assert table.count("poc-block") == 1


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
        for k in ("scan_date", "target", "score", "grade", "findings_count", "coverage", "attack_path", "findings"):
            assert k in data, f"missing top-level key {k}"
        assert data["target"] == "http://t.test" and data["score"] == 61
        assert data["coverage"] == coverage  # passed through verbatim
        assert data["findings_count"]["high"] == 1
        assert data["findings_count"]["medium"] == 1
        assert data["findings_count"]["info"] == 1
        assert len(data["findings"]) == 3

    def test_returns_none_on_write_error(self, tmp_path, monkeypatch):
        # A write failure (OSError while serialising) must return None, never abort the scan.
        from scanner.output import report_json

        def _boom(*a, **k):
            raise OSError("disk full")

        monkeypatch.setattr(report_json.json, "dump", _boom)
        out = report_json.generate_json(
            [Finding("xxe_detect", "XXE", "d", Severity.HIGH)], "http://t.test", 50,
            output_path=str(tmp_path))
        assert out is None

    def test_components_block_embedded(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json

        findings = [
            Finding("js_libs", "Vulnerable jQuery", "d", Severity.MEDIUM,
                    raw={"library": "jQuery", "version": "3.4.1", "cve": "CVE-2020-11022"}),
            Finding("cms_detect", "WordPress", "d", Severity.INFO,
                    raw={"cms": "WordPress", "version": "6.4.1", "signals": []}),
        ]
        out = generate_json(findings, "http://t.test", 70, output_path=str(tmp_path))
        data = json.load(open(out, encoding="utf-8"))
        assert "components" in data
        bom = data["components"]
        assert bom["bom_format"] == "CycloneDX-lite" and bom["component_count"] == 2
        assert bom["vulnerable_count"] == 1
        jq = next(c for c in bom["components"] if c["name"] == "jQuery")
        assert jq["vulnerabilities"] == ["CVE-2020-11022"] and jq["purl"] == "pkg:npm/jquery@3.4.1"

    def test_verified_proof_serialised(self, tmp_path):
        import json

        from scanner.output.report_json import generate_json

        f = Finding(
            "sqli_detect",
            "SQLi",
            "d",
            Severity.CRITICAL,
            raw={"verified": True, "verification": "boolean split confirmed", "confidence": "high"},
        )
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
            self._assert(self._check_type(val, spec), f"type mismatch for {key}: {val!r} vs {spec.get('type')}")
            if (
                spec.get("type") == "array"
                and isinstance(val, list)
                and "items" in spec
                and isinstance(spec["items"], dict)
                and spec["items"].get("properties")
            ):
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
            Finding(
                "sqli_detect",
                "SQLi in id",
                "d",
                Severity.CRITICAL,
                raw={
                    "verified": True,
                    "verification": "boolean split",
                    "confidence": "high",
                    "retest": "still-present",
                    "first_seen": "2026-11-16T00:00:00+00:00",
                    "days_open": 12,
                },
            ),
            Finding("headers_check", "Missing HSTS", "d", Severity.LOW, raw={}),
        ]
        coverage = {"counts": {"ran": 10}, "surface": {"params": 2}}
        retest = {
            "baseline": False,
            "previous_date": "2026-11-16T00:00:00+00:00",
            "previous_score": 70,
            "previous_grade": "C",
            "new": [],
            "still_present": findings[:1],
            "fixed": [],
        }
        out = generate_json(findings, "http://t.test", 42, output_path=str(tmp_path), retest=retest, coverage=coverage)
        data = json.load(open(out, encoding="utf-8"))
        self._validate(data, get_schema())  # dependency-free structural check

    def test_against_jsonschema_if_available(self, tmp_path):
        import json

        jsonschema = pytest.importorskip("jsonschema")
        from scanner.output.report_json import generate_json
        from scanner.output.report_schema import get_schema

        f = Finding("xss_detect", "Reflected XSS in q", "d", Severity.HIGH, raw={"confidence": "high"})
        out = generate_json([f], "http://t.test", 55, output_path=str(tmp_path))
        data = json.load(open(out, encoding="utf-8"))
        jsonschema.validate(data, get_schema())  # full draft-2020-12 validation when present

    def test_schema_flag_registered(self):
        from main import build_parser

        ns = build_parser().parse_args(["--schema"])
        assert ns.schema is True


class TestReportMarkdown:
    def _findings(self):
        crit = Finding(
            "sqli_detect",
            "SQL Injection in id",
            "The id param is injectable.",
            Severity.CRITICAL,
            "Use parameterised queries.",
            {
                "evidence": ["payload: 1 OR 1=1", "error reflected"],
                "confidence": "high",
                "verified": True,
                "proof_url": "https://x/c?id=1",
            },
        )
        low = Finding(
            "headers_check",
            "Missing HSTS",
            "No Strict-Transport-Security header.",
            Severity.LOW,
            "Add HSTS.",
            {"confidence": "medium"},
        )
        info = Finding(
            "robots_txt", "robots.txt Found", "A robots.txt is present.", Severity.INFO, "", {"confidence": "high"}
        )
        return [low, crit, info]  # deliberately unordered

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

        md = build_markdown(self._findings(), "https://example.com", 62, retest={"baseline": True})
        assert "Retest diff" not in md

    def test_no_actionable_findings_message(self):
        from scanner.output.report_md import build_markdown

        info = Finding("robots_txt", "robots.txt Found", "present", Severity.INFO, "", {})
        md = build_markdown([info], "https://example.com", 100)
        assert "No actionable" in md

    def test_cvss_and_per_finding_retest_rows_rendered(self):
        # A representative CVSS score and a per-finding retest label each render their own row.
        from scanner.output.report_md import build_markdown

        f = Finding("ssrf_detect", "SSRF", "d", Severity.HIGH, "Fix.",
                    {"retest": "new"}, cvss=9.1, verified=True, verification="OOB callback")
        md = build_markdown([f], "https://example.com", 40)
        assert "| CVSS | 9.1 |" in md
        assert "| Retest | 🆕 new |" in md

    def test_generate_md_returns_none_on_write_error(self, tmp_path):
        from scanner.output.report_md import generate_md

        blocker = tmp_path / "blocker"
        blocker.write_text("x")
        out = generate_md(self._findings(), "https://example.com", 62, output_path=str(blocker / "sub"))
        assert out is None

    def test_pipe_in_value_is_escaped(self):
        from scanner.output.report_md import build_markdown

        f = Finding("xss_detect", "XSS in a|b param", "reflects a|b value", Severity.HIGH, "", {})
        md = build_markdown([f], "https://example.com", 70)
        assert "XSS in a\\|b param" in md  # the cell-breaking pipe is escaped

    def test_generate_md_writes_file(self, tmp_path):
        from scanner.output.report_md import generate_md

        p = generate_md(self._findings(), "https://example.com", 62, output_path=str(tmp_path))
        assert p and p.endswith(".md")
        content = open(p, encoding="utf-8").read()
        assert "# Hades Security Report" in content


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
        assert ("any", "barefp123") in kinds  # bare token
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

        assert should_fail(self._mixed(), "high") is True  # critical >= high
        fs = [Finding("headers", "Missing HSTS", "y", Severity.MEDIUM)]
        assert should_fail(fs, "high") is False  # nothing at/above high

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
        with pytest.raises(SystemExit):  # invalid severity rejected
            main.build_parser().parse_args(["--url", "http://t", "--fail-on", "bogus"])

    def test_run_scan_returns_gate_exit_code(self, monkeypatch, tmp_path):
        """run_scan returns EXIT_FAIL_ON when a finding meets the threshold, else 0."""
        from scanner import engine
        from scanner.output.gate import EXIT_FAIL_ON

        class _StubEngine:
            authenticated = False

            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def run_scan(self):
                return [Finding("sqli_detect", "SQLi in id", "x", Severity.CRITICAL)]

        # Neutralise everything with side effects so only the gate decision is under test.
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(engine, "ScanEngine", _StubEngine)
        for name in (
            "print_findings",
            "print_verification_links",
            "print_summary",
            "print_playbooks",
            "print_report_paths",
        ):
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
        crit = Finding(
            "sqli_detect",
            "SQL Injection in id",
            "injectable",
            Severity.CRITICAL,
            "Use parameterised queries.",
            {"confidence": "high", "verified": True, "proof_url": "https://x/c?id=1"},
            verified=True,
            verification="error signature",
        )
        med = Finding(
            "headers_check", "Missing HSTS", "no HSTS", Severity.MEDIUM, "Add HSTS.", {"confidence": "medium"}
        )
        info = Finding("robots_txt", "robots.txt Found", "present", Severity.INFO, "", {"confidence": "high"})
        return [med, info, crit]  # deliberately unordered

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

    def test_generate_csv_returns_none_on_write_error(self, tmp_path):
        # A regular file where a directory is expected → makedirs raises; reporting must not abort.
        from scanner.output.report_csv import generate_csv

        blocker = tmp_path / "blocker"
        blocker.write_text("x")
        assert generate_csv(self._findings(), "https://example.com",
                            output_path=str(blocker / "sub")) is None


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
            f = _make_finding(
                Severity.HIGH,
                module="sqli",
            )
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
        f = self._finding(
            Severity.CRITICAL,
            module="sqli_detect",
            title="SQLi",
            desc="boolean blind",
            url="https://ex.test/p?id=1",
            evidence=["len-diff 512"],
            verified=True,
            confidence="high",
            retest="new",
            exploitation=[{"step": 1, "description": "dump", "command": "sqlmap -u x"}],
            status_code=200,
        )
        f.verified = True
        f.verification = "response divergence confirmed"
        f.cwe = "CWE-89"
        f.skill_refs = [{"name": "exploiting-sql-injection"}]
        f.remediation_refs = [{"name": "parameterise-queries"}]
        f.redteam_tools = ["sqlmap"]
        info = self._finding(Severity.INFO, module="wellknown", title="security.txt present", desc="contact present")
        con.print_findings([f, info], "https://ex.test")
        out = rec.export_text()
        assert "SQLi" in out and "verified" in out
        assert "NEW" in out
        assert "Information & Recon" in out and "security.txt present" in out

    def test_print_verification_links(self, monkeypatch):
        import scanner.output.console as con

        rec = self._recorder(monkeypatch)
        f = self._finding(
            Severity.HIGH, module="sensitive_files", title="exposed .env", url="https://ex.test/.env", status_code=200
        )
        con.print_verification_links([f], "https://ex.test")
        out = rec.export_text()
        assert "Verification Links" in out and "https://ex.test/.env" in out

    def test_print_verification_links_noop_when_none(self, monkeypatch):
        import scanner.output.console as con

        rec = self._recorder(monkeypatch)
        con.print_verification_links([self._finding(Severity.LOW, module="cookie_analysis")], "https://ex.test")
        assert rec.export_text().strip() == ""

    def test_print_playbooks(self, monkeypatch):
        import scanner.intel.skills_kb as kb
        import scanner.output.console as con

        monkeypatch.setattr(
            kb,
            "distinct_skills",
            lambda findings: [{"name": "exploiting-xss", "mitre": ["T1059", "T1189"], "description": "XSS playbook"}],
        )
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
        still = [
            self._finding(
                Severity.MEDIUM, module="cors_check", title="old cors", days_open=12, first_seen="2026-11-20T00:00:00"
            )
        ]
        fixed = [{"severity": "low", "module": "headers_check", "title": "fixed hdr", "id": "HDR-1"}]
        diff = {
            "new": new,
            "still_present": still,
            "fixed": fixed,
            "previous_score": 70,
            "previous_date": "2026-12-01T08:00:00",
        }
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
        cov = {
            "counts": {"ran": 40, "skipped": 2, "errored": 1, "timed_out": 0, "not_run": 3},
            "surface": {
                "crawled": True,
                "pages": 10,
                "parametrised_urls": 4,
                "forms": 2,
                "params": 7,
                "probed_by": ["sqli_detect", "xss_detect"],
            },
            "module_rows": [
                {"name": "ssrf_detect", "status": "errored"},
                {"name": "xxe_detect", "status": "timed_out"},
            ],
        }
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
        con.print_report_paths(
            str(tmp_path / "r.html"),
            str(tmp_path / "r.json"),
            log_path=str(tmp_path / "run.log"),
            sarif_path=str(tmp_path / "r.sarif"),
            md_path=str(tmp_path / "r.md"),
            csv_path=str(tmp_path / "r.csv"),
        )
        out = rec.export_text()
        assert "Reports saved" in out and "r.html" in out and "r.sarif" in out and "r.csv" in out

    def test_print_report_paths_noop(self, monkeypatch):
        import scanner.output.console as con

        rec = self._recorder(monkeypatch)
        con.print_report_paths(None, None)
        assert rec.export_text().strip() == ""


class TestComponentInventory:
    """SBOM-lite component aggregation (scanner.output.components.build_components)."""

    def _f(self, module, raw):
        return Finding(module, "t", "d", Severity.INFO, raw=raw)

    def test_aggregates_across_modules(self):
        from scanner.output.components import build_components

        fs = [
            self._f("tech_stack", {"technology": "nginx", "version": "1.18.0",
                                   "category": "Web Server", "source": "header"}),
            self._f("cms_detect", {"cms": "WordPress", "version": "6.4.1", "signals": []}),
            self._f("js_libs", {"library": "jQuery", "version": "3.4.1",
                                "cve": "CVE-2020-11022 / CVE-2020-11023"}),
            self._f("php2shell_detect", {"php_version": "8.1.2", "cve": "CVE-2026-109618"}),
        ]
        bom = build_components(fs)
        assert bom["bom_format"] == "CycloneDX-lite" and bom["component_count"] == 4
        names = {c["name"]: c for c in bom["components"]}
        assert names["nginx"]["type"] == "application" and names["nginx"]["version"] == "1.18.0"
        assert names["WordPress"]["type"] == "application"
        assert names["jQuery"]["type"] == "library"
        assert names["PHP"]["version"] == "8.1.2"

    def test_js_lib_cves_attached_and_counted(self):
        from scanner.output.components import build_components

        bom = build_components([
            self._f("js_libs", {"library": "jQuery", "version": "3.4.1",
                                "cve": "CVE-2020-11022 / CVE-2020-11023"}),
            self._f("js_libs", {"library": "Lodash", "version": "4.18.0"}),  # no cve
        ])
        assert bom["vulnerable_count"] == 1
        jq = next(c for c in bom["components"] if c["name"] == "jQuery")
        assert jq["vulnerabilities"] == ["CVE-2020-11022", "CVE-2020-11023"]
        lo = next(c for c in bom["components"] if c["name"] == "Lodash")
        assert lo["vulnerabilities"] == []

    def test_purl_generated_for_known_packages(self):
        from scanner.output.components import build_components

        bom = build_components([
            self._f("js_libs", {"library": "jQuery", "version": "3.4.1"}),
            self._f("tech_stack", {"technology": "Varnish", "version": "6.0",
                                   "category": "Web Server"}),
        ])
        jq = next(c for c in bom["components"] if c["name"] == "jQuery")
        assert jq["purl"] == "pkg:npm/jquery@3.4.1"
        varnish = next(c for c in bom["components"] if c["name"] == "Varnish")
        assert "purl" not in varnish  # unknown package → no fabricated coordinate

    def test_dedup_merges_sources(self):
        from scanner.output.components import build_components

        bom = build_components([
            self._f("tech_stack", {"technology": "jQuery", "version": "3.4.1",
                                   "category": "JS Library"}),
            self._f("js_libs", {"library": "jQuery", "version": "3.4.1",
                                "cve": "CVE-2020-11022"}),
        ])
        assert bom["component_count"] == 1
        jq = bom["components"][0]
        assert jq["sources"] == ["js_libs", "tech_stack"]
        assert jq["vulnerabilities"] == ["CVE-2020-11022"]

    def test_versionless_dropped_when_versioned_present(self):
        from scanner.output.components import build_components

        bom = build_components([
            self._f("tech_stack", {"technology": "React", "version": "", "category": "JS Framework"}),
            self._f("tech_stack", {"technology": "React", "version": "18.2.0",
                                   "category": "JS Framework"}),
        ])
        assert bom["component_count"] == 1
        assert bom["components"][0]["version"] == "18.2.0"
        assert bom["components"][0]["type"] == "framework"

    def test_versionless_kept_when_no_versioned_sibling(self):
        from scanner.output.components import build_components

        bom = build_components([
            self._f("tech_stack", {"technology": "Cloudflare", "version": "", "category": "CDN"}),
        ])
        assert bom["component_count"] == 1 and bom["components"][0]["version"] == ""

    def test_non_component_findings_ignored(self):
        from scanner.output.components import build_components

        bom = build_components([
            Finding("sqli_detect", "SQLi", "d", Severity.HIGH, raw={"evidence": []}),
            Finding("headers_check", "HSTS", "d", Severity.MEDIUM),
        ])
        assert bom["component_count"] == 0 and bom["components"] == []

    def test_empty_findings(self):
        from scanner.output.components import build_components

        bom = build_components([])
        assert bom["component_count"] == 0 and bom["vulnerable_count"] == 0
        assert bom["spec_version"] == "1.5"


class TestComponentsHtml:
    """The HTML 'Components' panel (scanner.output.report_html._components_section_html)."""

    def test_panel_lists_components_and_cve(self):
        from scanner.output.report_html import _components_section_html

        fs = [
            Finding("js_libs", "Vulnerable jQuery", "d", Severity.MEDIUM,
                    raw={"library": "jQuery", "version": "3.4.1", "cve": "CVE-2020-11022"}),
            Finding("tech_stack", "nginx", "d", Severity.INFO,
                    raw={"technology": "nginx", "version": "1.18.0", "category": "Web Server"}),
        ]
        html = _components_section_html(fs)
        assert "Components" in html and "jQuery" in html and "nginx" in html
        assert "CVE-2020-11022" in html
        assert "pkg:npm/jquery@3.4.1" in html
        assert "2</b> component(s)" in html and "1</b> with a known-vulnerable" in html

    def test_panel_empty_without_components(self):
        from scanner.output.report_html import _components_section_html

        fs = [Finding("headers_check", "HSTS", "d", Severity.MEDIUM)]
        assert _components_section_html(fs) == ""

    def test_generate_html_includes_panel(self, tmp_path):
        from scanner.output.report_html import generate_html

        fs = [Finding("cms_detect", "WordPress", "d", Severity.INFO,
                      raw={"cms": "WordPress", "version": "6.4.1", "signals": []})]
        out = generate_html(fs, "http://d.test", 80, output_path=str(tmp_path / "reports"))
        body = open(out, encoding="utf-8").read()
        assert ">Components<" in body and "WordPress" in body and "6.4.1" in body


class TestHistoryEdges:
    def test_entry_fingerprint_fp_fallback(self):
        # An entry with no module/title falls back to its stored "fp".
        from scanner.output.history import _entry_fingerprint

        assert _entry_fingerprint({"fp": "deadbeef0001"}) == "deadbeef0001"
        assert _entry_fingerprint({}) == ""

    def test_first_seen_map_uses_recorded_timestamp(self):
        from scanner.output.history import _first_seen_map, fingerprint

        f = Finding("sqli_detect", "SQLi in id", "d", Severity.CRITICAL)
        prev = {"findings": [
            {},  # no module/title/fp → skipped (continue)
            {"module": "sqli_detect", "title": "SQLi in id",
             "first_seen": "2026-12-01T00:00:00+00:00"},
        ]}
        mapping = _first_seen_map(prev)
        assert len(mapping) == 1 and mapping[fingerprint(f)] == "2026-12-01T00:00:00+00:00"

    def test_load_history_unreadable_json_returns_empty(self, tmp_path):
        from scanner.output.history import history_path, load_history

        p = history_path("http://x.test", base=str(tmp_path))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("{not valid json", encoding="utf-8")
        assert load_history("http://x.test", base=str(tmp_path)) == {}

    def test_save_run_write_failure_returns_none(self, tmp_path):
        from scanner.output.history import save_run

        # base is a *file*, so mkdir on its parent dir raises OSError and save returns None.
        clash = tmp_path / "clash"
        clash.write_text("x", encoding="utf-8")
        f = Finding("headers_check", "Missing HSTS", "d", Severity.MEDIUM)
        assert save_run([f], "http://x.test", 80, "B", base=str(clash)) is None

    def test_tag_findings_skips_non_dict_raw(self):
        from scanner.output.history import tag_findings

        f = Finding("headers_check", "Missing HSTS", "d", Severity.MEDIUM)
        f.raw = ["not", "a", "dict"]  # defensive branch: raw is not a dict
        tag_findings([f], {"findings": [], "scan_date": "2026-12-01T00:00:00+00:00"})
        assert f.raw == ["not", "a", "dict"]  # untouched
