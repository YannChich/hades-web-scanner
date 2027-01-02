"""test_browser — offline coverage for scanner/browser.py.

The real-Chromium path is exercised by test_scope_proxy.py; these tests drive the
context-construction, per-hop request filter and self-healing-install logic with fakes so
the scope/token-containment plumbing can't rot unnoticed (no real browser launched).
"""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import httpx
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner import browser  # noqa: E402

# ---------------------------------------------------------------------------
# Fake Playwright object graph
# ---------------------------------------------------------------------------

class _FakeCDP:
    def __init__(self) -> None:
        self.handler = None
        self.sent: list[tuple[str, dict]] = []
        self.fail_send = False

    def on(self, event, cb):
        self.handler = cb

    def send(self, command, params):
        if self.fail_send:
            raise RuntimeError("page closed mid-request")
        self.sent.append((command, params))


class _FakePage:
    pass


class _FakeContext:
    def __init__(self) -> None:
        self.kwargs: dict | None = None
        self.cookies: list[dict] = []
        self.cdp = _FakeCDP()
        self.new_page = self._new_page  # instance attr so launch_context can wrap it

    def _new_page(self):
        return _FakePage()

    def add_cookies(self, cookies):
        self.cookies.extend(cookies)

    def new_cdp_session(self, page):
        return self.cdp


class _FakeBrowser:
    def __init__(self) -> None:
        self.context = _FakeContext()
        self.closed = False

    def new_context(self, **kw):
        self.context.kwargs = kw
        return self.context

    def close(self):
        self.closed = True


class _FakeChromium:
    def __init__(self, browser_obj, raise_launch=False) -> None:
        self._b = browser_obj
        self._raise = raise_launch
        self.launch_kwargs: dict | None = None

    def launch(self, **kw):
        self.launch_kwargs = kw
        if self._raise:
            raise RuntimeError("chromium launch failed")
        return self._b


class _FakeP:
    def __init__(self, chromium) -> None:
        self.chromium = chromium


def _engine(*, scope=None, token="", proxy=None, cookies="", ua="HadesUA",
            first_party=lambda u: True, ua_raises=False):
    client = SimpleNamespace()
    if ua_raises:
        client.headers = SimpleNamespace(get=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("no UA")))
    else:
        client.headers = {"User-Agent": ua}
    return SimpleNamespace(_scope=scope, auth_token=token, proxy=proxy, cookies=cookies,
                           url="http://target.test/", _client=client,
                           _guard=SimpleNamespace(is_first_party=first_party))


# ---------------------------------------------------------------------------
# launch_context
# ---------------------------------------------------------------------------

class TestLaunchContext:
    def test_unfiltered_context(self):
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))
        browser_obj, context = browser.launch_context(p, _engine())
        assert browser_obj is br
        # No scope and no token → no popup-blocking arg, workers allowed, new_page not wrapped.
        assert browser._NO_POPUPS_ARG not in p.chromium.launch_kwargs["args"]
        assert context.kwargs["service_workers"] == "allow"
        assert context.new_page == context._new_page  # unwrapped

    def test_upstream_proxy_passed_through(self):
        p = _FakeP(_FakeChromium(_FakeBrowser()))
        browser.launch_context(p, _engine(proxy="http://corp-proxy:8080"))
        assert p.chromium.launch_kwargs["proxy"] == {"server": "http://corp-proxy:8080"}

    def test_filtered_adds_token_on_first_party(self):
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))
        eng = _engine(token="SECRET", cookies="sid=abc; theme=dark")
        _, context = browser.launch_context(p, eng)
        # filtered → popup arg present, workers blocked, cookies seeded.
        assert browser._NO_POPUPS_ARG in p.chromium.launch_kwargs["args"]
        assert context.kwargs["service_workers"] == "block"
        assert {c["name"] for c in context.cookies} == {"sid", "theme"}

        # Opening a page wires the per-hop Fetch filter.
        context.new_page()
        cdp = context.cdp
        assert cdp.handler is not None
        # A first-party request gets the Bearer token added.
        cdp.handler({"requestId": "1", "request": {
            "url": "http://target.test/api", "headers": {}}})
        cmd, params = cdp.sent[-1]
        assert cmd == "Fetch.continueRequest"
        assert any(h["name"] == "Authorization" and h["value"] == "Bearer SECRET"
                   for h in params["headers"])

    def test_filter_strips_token_on_third_party(self):
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))
        eng = _engine(token="SECRET", first_party=lambda u: False)
        _, context = browser.launch_context(p, eng)
        context.new_page()
        # An inherited Authorization header must be dropped when leaving first-party hosts.
        context.cdp.handler({"requestId": "2", "request": {
            "url": "http://evil.test/collect", "headers": {"Authorization": "Bearer SECRET"}}})
        cmd, params = context.cdp.sent[-1]
        assert cmd == "Fetch.continueRequest"
        assert not any(h["name"] == "Authorization" for h in params.get("headers", []))

    def test_filter_blocks_out_of_scope(self):
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))

        class _Scope:
            blocked = 0

            def check(self, url):
                raise httpx.RequestError("out of scope")

        eng = _engine(scope=_Scope())
        _, context = browser.launch_context(p, eng)
        context.new_page()
        context.cdp.handler({"requestId": "3", "request": {
            "url": "http://off.test/x", "headers": {}}})
        cmd, params = context.cdp.sent[-1]
        assert cmd == "Fetch.failRequest" and params["errorReason"] == "BlockedByClient"

    def test_filter_send_failure_is_swallowed(self):
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))
        eng = _engine(token="SECRET")
        _, context = browser.launch_context(p, eng)
        context.new_page()  # Fetch.enable setup send happens here, before the failure is armed
        context.cdp.fail_send = True  # page closed while a request was paused
        context.cdp.handler({"requestId": "4", "request": {
            "url": "http://target.test/", "headers": {}}})  # must not raise

    def test_ua_read_failure_is_tolerated(self):
        p = _FakeP(_FakeChromium(_FakeBrowser()))
        _, context = browser.launch_context(p, _engine(ua_raises=True, token="X"))
        assert context.kwargs["user_agent"] is None  # empty UA → None, no crash

    def test_bad_cookie_string_does_not_break(self, monkeypatch):
        br = _FakeBrowser()

        def _boom(cookies):
            raise RuntimeError("bad cookies")

        monkeypatch.setattr(br.context, "add_cookies", _boom)
        p = _FakeP(_FakeChromium(br))
        # token makes it filtered; add_cookies raising must be swallowed.
        browser.launch_context(p, _engine(token="X", cookies="weird"))

    def test_scope_proxy_chained_and_stopped_on_close(self, monkeypatch):
        stopped = {"n": 0}

        class _FakeScopeProxy:
            def __init__(self, scope, upstream):
                self.url = "http://127.0.0.1:0"

            def stop(self):
                stopped["n"] += 1

        monkeypatch.setattr(browser, "can_chain", lambda upstream: True)
        monkeypatch.setattr(browser, "ScopeProxy", _FakeScopeProxy)
        br = _FakeBrowser()
        p = _FakeP(_FakeChromium(br))
        browser_obj, _ = browser.launch_context(p, _engine(scope=SimpleNamespace(check=lambda u: None)))
        assert p.chromium.launch_kwargs["proxy"]["server"] == "http://127.0.0.1:0"
        browser_obj.close()  # wrapped close must stop the scope proxy
        assert stopped["n"] == 1

    def test_scope_without_chainable_proxy_warns(self, monkeypatch):
        monkeypatch.setattr(browser, "can_chain", lambda upstream: False)
        p = _FakeP(_FakeChromium(_FakeBrowser()))
        # scope present but proxy not chainable → no scope proxy, no crash.
        _, context = browser.launch_context(p, _engine(scope=SimpleNamespace(check=lambda u: None)))
        assert "proxy" not in p.chromium.launch_kwargs

    def test_launch_failure_stops_scope_proxy_and_reraises(self, monkeypatch):
        stopped = {"n": 0}

        class _FakeScopeProxy:
            def __init__(self, scope, upstream):
                self.url = "http://127.0.0.1:0"

            def stop(self):
                stopped["n"] += 1

        monkeypatch.setattr(browser, "can_chain", lambda upstream: True)
        monkeypatch.setattr(browser, "ScopeProxy", _FakeScopeProxy)
        p = _FakeP(_FakeChromium(_FakeBrowser(), raise_launch=True))
        with pytest.raises(RuntimeError, match="launch failed"):
            browser.launch_context(p, _engine(scope=SimpleNamespace(check=lambda u: None)))
        assert stopped["n"] == 1  # the scope proxy was cleaned up before re-raising


# ---------------------------------------------------------------------------
# cookie parsing + availability / self-healing install
# ---------------------------------------------------------------------------

class TestBrowserHelpers:
    def test_parse_cookie_header(self):
        cookies = browser._parse_cookie_header("a=1; b = 2 ; ; novalue; =noname", "http://t/")
        by_name = {c["name"]: c["value"] for c in cookies}
        assert by_name == {"a": "1", "b": "2"}
        assert all(c["url"] == "http://t/" for c in cookies)

    def test_browser_path_returns_executable_path(self):
        # Real Playwright is installed in this env: _browser_path returns its Chromium path (or None
        # if unusable). Either way the success branch runs without launching a browser.
        path = browser._browser_path()
        assert path is None or isinstance(path, str)

    def test_browser_path_none_when_playwright_errors(self, monkeypatch):
        import playwright.sync_api as psa

        def _boom():
            raise RuntimeError("playwright broken")

        monkeypatch.setattr(psa, "sync_playwright", _boom)
        assert browser._browser_path() is None

    def test_ensure_chromium_false_without_playwright(self, monkeypatch):
        monkeypatch.setattr(browser, "_browser_path", lambda: None)
        assert browser.ensure_chromium() is False

    def test_ensure_chromium_true_when_present(self, monkeypatch, tmp_path):
        chrome = tmp_path / "chrome"
        chrome.write_text("binary")
        monkeypatch.setattr(browser, "_browser_path", lambda: str(chrome))
        assert browser.ensure_chromium() is True

    def test_ensure_chromium_install_failure_returns_false(self, monkeypatch, tmp_path):
        missing = str(tmp_path / "does-not-exist")
        monkeypatch.setattr(browser, "_browser_path", lambda: missing)
        monkeypatch.setattr(browser, "_install_attempted", False)

        def _boom(*a, **k):
            raise OSError("no subprocess")

        monkeypatch.setattr(browser.subprocess, "run", _boom)
        assert browser.ensure_chromium() is False

    def test_chromium_available_reflects_path(self, monkeypatch, tmp_path):
        chrome = tmp_path / "chrome"
        chrome.write_text("binary")
        monkeypatch.setattr(browser, "_browser_path", lambda: str(chrome))
        assert browser.chromium_available() is True
        monkeypatch.setattr(browser, "_browser_path", lambda: str(tmp_path / "nope"))
        assert browser.chromium_available() is False
