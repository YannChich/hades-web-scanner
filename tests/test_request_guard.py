"""Per-hop request rules: scope + operator-credential containment (scanner/request_guard.py).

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


class TestCredentialContainment:
    """--cookies / --auth-token go to the target only, and survive the target's own redirects."""

    CREDS = {"cookies": "sid=SECRET", "auth_token": "TOK"}

    @staticmethod
    def _seen(req: httpx.Request) -> tuple[str | None, str | None]:
        return req.headers.get("cookie"), req.headers.get("authorization")

    def test_target_receives_the_session(self, wire):
        sent = wire()
        with _engine(**self.CREDS) as eng:
            eng.get("/x")
        assert self._seen(sent[0]) == ("sid=SECRET", "Bearer TOK")

    @pytest.mark.parametrize(
        "url",
        [
            "https://web.archive.org/cdx?url=target.com",
            "https://bucket.s3.amazonaws.com/",
            "https://dangling.target.com/",  # may be taken over by someone else
            "https://nottarget.com/",
            "http://target.com/",  # HTTPS target: never leak over cleartext
        ],
    )
    def test_third_parties_never_receive_it(self, wire, url):
        sent = wire()
        with _engine(**self.CREDS) as eng:
            eng.request("GET", url)
        assert self._seen(sent[0]) == (None, None)

    def test_session_survives_a_same_host_redirect(self, wire):
        sent = wire({"https://target.com/": "https://target.com/dashboard"})
        with _engine(**self.CREDS) as eng:
            eng.request("GET", "https://target.com/")
        assert [self._seen(r) for r in sent] == [("sid=SECRET", "Bearer TOK")] * 2

    def test_session_survives_www_canonicalisation(self, wire):
        sent = wire({"https://target.com/": "https://www.target.com/"})
        with _engine(**self.CREDS) as eng:
            eng.request("GET", "https://target.com/")
        assert self._seen(sent[1]) == ("sid=SECRET", "Bearer TOK")

    def test_session_not_replayed_on_a_redirect_to_a_third_party(self, wire):
        sent = wire({"https://target.com/out": "https://evil.com/"})
        with _engine(**self.CREDS) as eng:
            eng.get("/out")
        assert self._seen(sent[1]) == (None, None)

    def test_module_supplied_credentials_win_for_the_whole_chain(self, wire):
        """A tampered-session test must not be handed the valid session back after a redirect."""
        sent = wire({"https://target.com/a": "https://target.com/b"})
        with _engine(**self.CREDS) as eng:
            eng.get("/a", headers={"Cookie": "sid=TAMPERED", "Authorization": "Bearer FORGED"})
        assert [self._seen(r) for r in sent] == [("sid=TAMPERED", "Bearer FORGED")] * 2

    def test_rotated_jar_cookie_is_not_overwritten(self, monkeypatch):
        """Without --cookies the jar owns the session: a rotation during the redirect must stick."""
        sent = []

        def handle(self, request):
            sent.append(request)
            if request.url.path == "/login":
                return httpx.Response(302, headers={"Location": "/home", "Set-Cookie": "sid=NEW; Path=/"})
            return httpx.Response(200)

        monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
        with _engine() as eng:
            eng._client.cookies.set("sid", "OLD", domain="target.com", path="/")
            eng.get("/login")
        assert [r.headers.get("cookie") for r in sent] == ["sid=OLD", "sid=NEW"]

    def test_anonymous_client_stays_anonymous(self, wire):
        sent = wire({"https://target.com/a": "https://target.com/b"})
        with _engine(**self.CREDS) as eng:
            eng.request_anonymous("GET", "https://target.com/a")
        assert [self._seen(r) for r in sent] == [(None, None)] * 2


class TestInterceptingProxy:
    """--proxy must work through Burp/ZAP, which re-sign HTTPS with their own untrusted CA."""

    def test_proxied_clients_do_not_verify_certificates(self, wire):
        import ssl

        wire()
        with _engine(proxy="http://127.0.0.1:8080") as eng:
            eng.request_anonymous("GET", "https://target.com/")  # builds the lazy anonymous client
            for client in (eng._client, eng._anon_client):
                transport = client._transport_for_url(httpx.URL("https://target.com/"))
                assert transport is not client._transport  # really goes through the proxy
                assert transport._pool._ssl_context.verify_mode == ssl.CERT_NONE
