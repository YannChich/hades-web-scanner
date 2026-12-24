"""The HTML report shows text written by the scanned site: none of it may become markup."""
from __future__ import annotations

from pathlib import Path

import pytest
from bs4 import BeautifulSoup

from scanner.engine import Finding, Severity
from scanner.output.report_html import generate_html

HOSTILE = "\"'><script>alert(1)</script><img src=x onerror=alert(1)>"


def _finding(module: str, severity: Severity, **raw) -> Finding:
    raw = {"evidence": [HOSTILE], "days_open": 3, "first_seen": HOSTILE, "retest": HOSTILE,
           "exploitation": [{"step": 1, "description": HOSTILE, "command": HOSTILE}], **raw}
    return Finding(module, f"Title {HOSTILE}", HOSTILE, severity, HOSTILE, raw)


def _report(tmp_path, findings, **kwargs) -> BeautifulSoup:
    path = generate_html(findings, f"https://t.test/{HOSTILE}", 50, str(tmp_path), **kwargs)
    return BeautifulSoup(Path(path).read_text(encoding="utf-8"), "html.parser")


@pytest.mark.parametrize("module, raw", [
    ("xss_detect", {}),
    ("js_recon", {"endpoints": [HOSTILE]}),
    ("tech_stack", {"technology": HOSTILE, "version": HOSTILE}),
    ("js_libs", {"library": HOSTILE, "version": HOSTILE}),
    ("db_security", {"db_category": "exposure", "engine": "Redis", "host": HOSTILE, "port": 6379}),
    ("db_security", {"db_category": "score", "score": 40, "grade": HOSTILE}),
])
def test_site_text_stays_text(tmp_path, module, raw):
    findings = [_finding(module, severity, **raw) for severity in Severity]
    entry = {"severity": "high", "module": HOSTILE, "title": HOSTILE, "id": HOSTILE}
    page = _report(
        tmp_path, findings,
        retest={"new": findings, "still_present": findings, "fixed": [entry], "previous_date": HOSTILE},
        coverage={"counts": {"ran": 1}, "surface": {"crawled": True, "probed_by": [HOSTILE]},
                  "module_rows": [{"name": HOSTILE, "status": "errored", "category": HOSTILE}]})
    assert not page.find_all(["script", "img"])
    assert not [tag for tag in page.find_all(True) if any(name.startswith("on") for name in tag.attrs)]
    assert HOSTILE in page.get_text()


def test_evidence_is_shown_for_information_findings(tmp_path):
    page = _report(tmp_path, [_finding("js_recon", Severity.INFO, evidence=["GET /api/x ← app.js"])])
    assert "GET /api/x ← app.js" in page.select_one(".info-grid").get_text()
