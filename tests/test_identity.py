"""A finding keeps its identity when only a count in its title changes (scanner/identity.py)."""
from __future__ import annotations

import hashlib

import pytest

from scanner.engine import Finding, Severity
from scanner.identity import stable_title
from scanner.output import history


@pytest.mark.parametrize("before, after", [
    ("Archived URLs Discovered (112)", "Archived URLs Discovered (113)"),
    ("Long Redirect Chain (4 hops)", "Long Redirect Chain (5 hops)"),
    ("Redirect Chain: 1 hop(s)", "Redirect Chain: 2 hop(s)"),
    ("Subdomains Discovered: 9", "Subdomains Discovered: 10"),
    ("DB Exposure Score: 40/100 (C)", "DB Exposure Score: 55/100 (B)"),
    ("CVE Mapping Summary: 3 CVE(s) across 2 component(s)", "CVE Mapping Summary: 4 CVE(s) across 1 component(s)"),
    ("Rate-Limited on 3 Links (HTTP 429)", "Rate-Limited on 8 Links (HTTP 429)"),
    ("Listed on 1 Blocklist(s): t.test", "Listed on 2 Blocklist(s): t.test"),
])
def test_counts_are_ignored(before, after):
    assert before != stable_title(before) == stable_title(after)


@pytest.mark.parametrize("title", [
    "Open Port 443/tcp (https)", "Weak Certificate Key Size: 1024-bit RSA", "Restricted Link [403]: https://t/2",
    "Java4Shell (CVE-2026-1): potentially vulnerable JVM 17", "Favicon Hash: 1234567", "",
    "Port Scan: No Common Ports Open (10.0.0.1)", "Vulnerable JavaScript Library: jQuery 1.12.4",
    "Broken Internal Link [404]: https://t/items/12", "403/401 Access-Control Bypass: /admin",
])
def test_numbers_that_name_the_finding_are_kept(title):
    assert stable_title(title) == title


def _f(title: str) -> Finding:
    return Finding("wayback", title, "", Severity.INFO)


def test_retest_does_not_report_a_changed_count_as_new(tmp_path):
    history.save_run([_f("Archived URLs Discovered (112)")], "https://t.test", 90, "A", base=str(tmp_path))
    result = history.diff([_f("Archived URLs Discovered (113)")], history.last_run("https://t.test", str(tmp_path)))
    assert (len(result["new"]), len(result["still_present"]), result["fixed"]) == (0, 1, [])
    assert _f("Archived URLs Discovered (112)").finding_id == _f("Archived URLs Discovered (113)").finding_id


def test_snapshots_from_before_still_match():
    """Their stored fingerprint covered the count; the recorded title is what counts now."""
    title = "Archived URLs Discovered (112)"
    old = hashlib.sha1(f"wayback|{title.lower()}".encode(), usedforsecurity=False).hexdigest()[:12]
    entry = {"fp": old, "module": "wayback", "title": title, "first_seen": "2026-12-01T00:00:00+00:00"}
    finding = _f(title)
    assert history.diff([finding], {"findings": [entry]})["still_present"] == [finding]
    history.tag_findings([finding], {"findings": [entry]})
    assert finding.raw["first_seen"] == entry["first_seen"]
