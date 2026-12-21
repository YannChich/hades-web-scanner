"""Per-hop request rules: scope on redirects (scanner/request_guard.py).

The transport is faked at the lowest level (``httpx.HTTPTransport.handle_request``) so the engine's
*real* clients, event hooks and redirect handling are what is being exercised.
"""

from __future__ import annotations

import httpx
import pytest
from _support import ScanEngine

from scanner.scope import OutOfScopeError, ScopeRules


@pytest.fixture
def wire(monkeypatch):
    """Fake network: ``routes`` maps URL → redirect target (None = plain 200); returns sent requests."""

    sent: list[httpx.Request] = []

    def _install(routes: dict[str, str | None] | None = None) -> list[httpx.Request]:
        table = routes or {}

        def handle(self, request: httpx.Request) -> httpx.Response:
            sent.append(request)
            location = table.get(str(request.url))
            if location:
                return httpx.Response(302, headers={"Location": location}, content=b"moved")
            return httpx.Response(200, content=b"ok")

        monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
        return sent

    return _install


def _engine(url: str = "https://target.com", **kwargs) -> ScanEngine:
    return ScanEngine(url, rate_delay=0, **kwargs)


class TestScopeOnRedirects:
    def test_redirect_out_of_scope_is_not_followed(self, wire):
        sent = wire({"https://target.com/out": "https://evil.com/x"})
        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        with _engine(scope=rules) as eng:
            resp = eng.get("/out")
        assert [r.url.host for r in sent] == ["target.com"]
        # The module still sees the redirect itself, as if redirects were disabled.
        assert resp.status_code == 302
        assert resp.headers["location"] == "https://evil.com/x"
        assert resp.text == "moved"
        assert rules.blocked == 1

    def test_redirect_to_denied_path_is_not_followed(self, wire):
        sent = wire({"https://target.com/bye": "https://target.com/logout"})
        rules = ScopeRules.build("https://target.com", deny=["target.com/logout"])
        with _engine(scope=rules) as eng:
            assert eng.get("/bye").status_code == 302
        assert [r.url.path for r in sent] == ["/bye"]

    def test_blocked_at_the_second_hop_returns_that_hop(self, wire):
        wire({"https://target.com/a": "https://target.com/b", "https://target.com/b": "https://evil.com/"})
        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        with _engine(scope=rules) as eng:
            resp = eng.get("/a")
        assert str(resp.url) == "https://target.com/b"
        assert [str(h.url) for h in resp.history] == ["https://target.com/a"]

    def test_in_scope_redirect_is_still_followed(self, wire):
        wire({"https://target.com/in": "https://sub.target.com/x"})
        rules = ScopeRules.build("https://target.com", allow=["*.target.com"])
        with _engine(scope=rules) as eng:
            resp = eng.get("/in")
        assert resp.status_code == 200 and str(resp.url) == "https://sub.target.com/x"
        assert rules.blocked == 0

    def test_anonymous_requests_obey_the_same_rule(self, wire):
        sent = wire({"https://target.com/out": "https://evil.com/x"})
        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        with _engine(scope=rules) as eng:
            assert eng.request_anonymous("GET", "https://target.com/out").status_code == 302
        assert [r.url.host for r in sent] == ["target.com"]

    def test_first_hop_out_of_scope_still_raises(self, wire):
        sent = wire()
        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        with _engine(scope=rules) as eng, pytest.raises(OutOfScopeError):
            eng.request("GET", "https://evil.com/")
        assert sent == [] and rules.blocked == 1

    def test_denied_target_aborts_the_scan_cleanly(self, wire):
        sent = wire()
        rules = ScopeRules.build("https://target.com", deny=["target.com"])
        with _engine(profile="quick", scope=rules) as eng:
            assert eng.run_scan() == []
        assert sent == []
