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


class TestBrowserFilter:
    """The headless-browser passes follow the same rules as the HTTP client (scanner/browser.py)."""

    class _CDP:
        def __init__(self):
            self.sent, self.handler = [], None

        def on(self, event, handler):
            assert event == "Fetch.requestPaused"
            self.handler = handler

        def send(self, command, params):
            self.sent.append((command, params))

    def _paused(self, url, headers=None, **engine_kwargs):
        """Run one paused browser request through the filter; return (command, headers | None)."""
        from types import SimpleNamespace

        from scanner import browser

        cdp = self._CDP()
        context = SimpleNamespace(new_cdp_session=lambda page: cdp)
        with _engine(**engine_kwargs) as eng:
            browser._filter_page(context, object(), eng, eng._scope, eng.auth_token or "")
            cdp.handler({"requestId": "1", "request": {"url": url, "headers": headers or {}}})
        assert cdp.sent[0][0] == "Fetch.enable"
        command, params = cdp.sent[1]
        sent = {h["name"]: h["value"] for h in params["headers"]} if "headers" in params else None
        return command, sent

    def test_token_added_on_the_target_only(self):
        assert self._paused("https://target.com/x", auth_token="TOK") == (
            "Fetch.continueRequest",
            {"Authorization": "Bearer TOK"},
        )
        assert self._paused("https://cdn.example.net/x.js", auth_token="TOK") == ("Fetch.continueRequest", None)

    def test_token_inherited_from_a_redirect_is_removed(self):
        inherited = {"Accept": "*/*", "Authorization": "Bearer TOK"}
        assert self._paused("https://evil.com/", inherited, auth_token="TOK") == (
            "Fetch.continueRequest",
            {"Accept": "*/*"},
        )

    def test_out_of_scope_request_is_blocked(self):
        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        assert self._paused("https://evil.com/", scope=rules)[0] == "Fetch.failRequest"
        assert rules.blocked == 1

    def test_real_chromium_end_to_end(self):
        """Against two throwaway localhost servers; skipped where Chromium isn't installed."""
        sync_api = pytest.importorskip("playwright.sync_api")
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from scanner import browser

        if not browser.chromium_available():
            pytest.skip("Chromium not installed")
        seen: list[tuple[str, str, str | None]] = []

        def serve(name: str) -> ThreadingHTTPServer:
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802 — http.server API
                    seen.append((name, self.path, self.headers.get("Authorization")))
                    if self.path == "/in":
                        self.send_response(302)
                        self.send_header("Location", "/dash")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    body = f'<img src="http://localhost:{third.server_port}/pixel">'.encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        third = serve("third")
        target = serve("target")
        url = f"http://127.0.0.1:{target.server_port}"
        try:
            with _engine(url, auth_token="TOK") as eng, sync_api.sync_playwright() as p:
                chromium, context = browser.launch_context(p, eng)
                context.new_page().goto(url + "/in", wait_until="load")
                chromium.close()
        finally:
            target.shutdown()
            third.shutdown()
        assert ("target", "/in", "Bearer TOK") in seen
        assert ("target", "/dash", "Bearer TOK") in seen  # kept across the target's redirect
        assert ("third", "/pixel", None) in seen  # never handed to the third party

    def test_popups_are_forbidden_only_when_the_pass_is_filtered(self):
        from types import SimpleNamespace

        from scanner import browser

        rules = ScopeRules.build("https://target.com", allow=["target.com"])
        launched: list[list[str]] = []
        context = SimpleNamespace(new_page=lambda: None, add_cookies=lambda cookies: None)

        def launch(**kwargs):
            launched.append(kwargs["args"])
            return SimpleNamespace(new_context=lambda **kw: context, close=lambda: None)

        fake = SimpleNamespace(chromium=SimpleNamespace(launch=launch))
        for kwargs in ({}, {"auth_token": "TOK"}, {"scope": rules}):
            with _engine(**kwargs) as eng:
                browser.launch_context(fake, eng)[0].close()
        assert [browser._NO_POPUPS_ARG in args for args in launched] == [False, True, True]

    def test_real_chromium_popups_cannot_leave_the_scope(self):
        """window.open, target=_blank links and forms, direct or through a redirect, against localhost."""
        sync_api = pytest.importorskip("playwright.sync_api")
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from scanner import browser

        if not browser.chromium_available():
            pytest.skip("Chromium not installed")
        seen: list[tuple[str, str]] = []

        def serve(name: str) -> ThreadingHTTPServer:
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802 — http.server API
                    seen.append((name, self.path))
                    outside = f"http://localhost:{third.server_port}"
                    body = (
                        f'<a id="link" target="_blank" href="{outside}/link">x</a>'
                        f'<form target="_blank" action="{outside}/form"><button id="form">x</button></form>'
                        f'<script>window.open("{outside}/open"); window.open("/hop");</script>'
                    ).encode()
                    self.send_response(302 if self.path == "/hop" else 200)
                    if self.path == "/hop":
                        self.send_header("Location", outside + "/after-hop")
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        third = serve("third")
        target = serve("target")
        url = f"http://127.0.0.1:{target.server_port}"
        rules = ScopeRules.build(url, allow=["127.0.0.1"])
        try:
            with _engine(url, scope=rules) as eng, sync_api.sync_playwright() as p:
                chromium, context = browser.launch_context(p, eng)
                page = context.new_page()
                page.goto(url + "/", wait_until="load")
                page.click("#link")
                page.click("#form")
                page.wait_for_timeout(500)
                pages = len(context.pages)
                chromium.close()
        finally:
            target.shutdown()
            third.shutdown()
        assert ("target", "/") in seen
        assert not [path for name, path in seen if name == "third"]
        assert pages == 1
