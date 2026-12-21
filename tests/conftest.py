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


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    """Tests never touch the network: refuse any connection or DNS lookup beyond the loopback.

    The refusal fails the test even when the code under test swallows the ``OSError``, so a missing
    mock shows up instead of silently depending on (and contacting) a real host.
    """
    import ipaddress
    import socket

    # A proxy inherited from the developer's shell would hide the real destination (and sit on
    # loopback, unnoticed).
    for var in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
        monkeypatch.delenv(var.upper(), raising=False)

    attempts: list[str] = []

    def _is_local(host) -> bool:
        if host in (None, "", "localhost", b"localhost"):
            return True
        try:
            return ipaddress.ip_address(host.decode() if isinstance(host, bytes) else host).is_loopback
        except ValueError:
            return False

    def _guard(name, host_of):
        real = getattr(socket, name) if name in ("getaddrinfo", "gethostbyname") else getattr(socket.socket, name)

        def wrapper(*args, **kwargs):
            host = host_of(args)
            if not _is_local(host):
                attempts.append(f"{name}({host!r})")
                raise OSError(f"network access is disabled in tests: {name}({host!r})")
            return real(*args, **kwargs)

        return wrapper

    for name in ("getaddrinfo", "gethostbyname"):
        monkeypatch.setattr(socket, name, _guard(name, lambda a: a[0]))
    for name in ("connect", "connect_ex", "sendto"):
        # AF_UNIX addresses are plain strings/bytes; AF_INET(6) ones are (host, port, …) tuples.
        monkeypatch.setattr(
            socket.socket, name,
            _guard(name, lambda a: a[-1][0] if isinstance(a[-1], tuple) else None))
    yield
    if attempts:
        pytest.fail("test tried to reach the network: " + ", ".join(sorted(set(attempts))))
