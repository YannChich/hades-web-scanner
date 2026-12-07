"""Shared pytest fixtures for the WebScan test suite."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import httpx  # noqa: E402
import pytest  # noqa: E402
from _support import MockTransport, ScanEngine  # noqa: E402,F401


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

    index = {
        "skills": [
            {"name": p.name, "description": f"Test skill {p.name}", "path": f"skills/{p.name}"}
            for p in sorted((repo / "skills").iterdir())
        ]
    }
    (repo / "index.json").write_text(_json.dumps(index), encoding="utf-8")

    monkeypatch.setenv("HADES_SKILLS_PATH", str(repo))
    for fn in (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail, skills_kb._skill_meta):
        fn.cache_clear()
    yield repo
    for fn in (skills_kb.find_skills_repo, skills_kb._load_index, skills_kb._skill_detail, skills_kb._skill_meta):
        fn.cache_clear()
