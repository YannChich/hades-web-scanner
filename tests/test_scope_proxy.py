"""The loopback proxy behind scoped browser passes (scanner/scope_proxy.py). Localhost sockets only."""
import base64
import socket
import socketserver
import threading
from contextlib import contextmanager

import pytest

from scanner.engine import ScanEngine
from scanner.scope import ScopeRules
from scanner.scope_proxy import ScopeProxy, can_chain

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"


@contextmanager
def _origin(reply: bytes = OK):
    """A one-shot-per-connection server; yields (port, list of raw requests received)."""
    received: list[bytes] = []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            received.append(self.request.recv(65536))
            self.request.sendall(reply)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    try:
        yield server.server_address[1], received
    finally:
        server.shutdown()
        server.server_close()


def _through(proxy: ScopeProxy, *messages: bytes) -> bytes:
    """Send *messages* through the proxy, waiting for a reply between them; return all that came back."""
    port = int(proxy.url.rsplit(":", 1)[1])
    out = b""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        for i, message in enumerate(messages):
            sock.sendall(message)
            if i < len(messages) - 1:
                out += sock.recv(65536)
        while chunk := sock.recv(65536):
            out += chunk
    return out


@contextmanager
def _proxy(allow=None, deny=None, upstream=None):
    rules = ScopeRules.build("http://127.0.0.1:1", allow=allow, deny=deny)
    proxy = ScopeProxy(rules, upstream)
    try:
        yield proxy, rules
    finally:
        proxy.stop()


class TestHostInScope:
    def test_host_rules(self):
        rules = ScopeRules.build("https://target.com", allow=["*.target.com", "other.com:8443"], deny=["dev.target.com"])
        assert rules.host_in_scope("target.com:443")
        assert rules.host_in_scope("api.target.com:443")
        assert rules.host_in_scope("other.com:8443")
        assert not rules.host_in_scope("other.com:443")
        assert not rules.host_in_scope("dev.target.com:443")
        assert not rules.host_in_scope("evil.com:443")
        assert not rules.host_in_scope("")

    def test_a_path_rule_does_not_decide_for_the_whole_host(self):
        rules = ScopeRules.build("https://target.com", allow=["app.com/api"], deny=["target.com/admin"])
        assert rules.host_in_scope("app.com:443")
        assert rules.host_in_scope("target.com:443")

    def test_ipv6(self):
        rules = ScopeRules.build("https://target.com", deny=["[2001:db8::1]"])
        assert not rules.host_in_scope("[2001:db8::1]:443")
        assert rules.host_in_scope("[2001:db8::2]:443")


class TestScopeProxy:
    def test_http_request_is_forwarded_in_origin_form(self):
        with _origin() as (port, received), _proxy(allow=["127.0.0.1"]) as (proxy, rules):
            reply = _through(proxy, (f"GET http://127.0.0.1:{port}/a?b=1 HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                                     "Proxy-Connection: keep-alive\r\n\r\n").encode())
        assert reply == OK
        assert received == [b"GET /a?b=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"]
        assert rules.blocked == 0

    def test_request_body_is_forwarded(self):
        with _origin() as (port, received), _proxy(allow=["127.0.0.1"]) as (proxy, _):
            _through(proxy, f"POST http://127.0.0.1:{port}/ HTTP/1.1\r\nContent-Length: 3\r\n\r\nx=1".encode())
        assert received[0].endswith(b"\r\n\r\nx=1")

    @pytest.mark.parametrize("line", ["GET http://localhost:{port}/ HTTP/1.1", "CONNECT localhost:{port} HTTP/1.1",
                                      "GET http://127.0.0.1:{port}/admin/x HTTP/1.1"])
    def test_out_of_scope_is_refused_without_connecting(self, line):
        with _origin() as (port, received), _proxy(allow=["127.0.0.1"], deny=["127.0.0.1/admin"]) as (proxy, rules):
            reply = _through(proxy, line.format(port=port).encode() + b"\r\n\r\n")
        assert reply.startswith(b"HTTP/1.1 403")
        assert received == []
        assert rules.blocked == 1

    def test_connect_opens_a_raw_tunnel(self):
        with _origin(reply=b"raw-reply") as (port, received), _proxy(allow=["127.0.0.1"]) as (proxy, _):
            reply = _through(proxy, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode(), b"\x16\x03raw")
        assert reply == b"HTTP/1.1 200 Connection Established\r\n\r\nraw-reply"
        assert received == [b"\x16\x03raw"]

    def test_unreachable_host_gives_502(self):
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        with _proxy(allow=["127.0.0.1"]) as (proxy, _):
            assert _through(proxy, f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n".encode()).startswith(b"HTTP/1.1 502")

    def test_garbage_is_dropped(self):
        with _proxy(allow=["127.0.0.1"]) as (proxy, _):
            assert _through(proxy, b"hello\r\n\r\n") == b""

    def test_upstream_proxy_is_chained_with_its_credentials(self):
        with _origin() as (port, received):
            with _proxy(allow=["target.test"], upstream=f"http://us%40er:pw@127.0.0.1:{port}") as (proxy, _):
                _through(proxy, b"GET http://target.test/x HTTP/1.1\r\nHost: target.test\r\n\r\n")
                _through(proxy, b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
                refused = _through(proxy, b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
        login = b"Proxy-Authorization: Basic " + base64.b64encode(b"us@er:pw")
        assert [r.split(b"\r\n")[0] for r in received] == [b"GET http://target.test/x HTTP/1.1",
                                                           b"CONNECT target.test:443 HTTP/1.1"]
        assert all(login in r for r in received)
        assert b"Connection: close" not in received[1]
        assert refused.startswith(b"HTTP/1.1 403")

    def test_only_plain_http_proxies_can_be_chained(self):
        assert can_chain(None) and can_chain("http://127.0.0.1:8080")
        assert not can_chain("socks5://127.0.0.1:1080") and not can_chain("https://proxy.test")


class TestScopedBrowser:
    def test_connections_outside_the_page_stay_in_scope(self):
        """WebSockets, shared and service workers never reach the page filter; checked in real Chromium."""
        sync_api = pytest.importorskip("playwright.sync_api")
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        from scanner import browser

        if not browser.chromium_available():
            pytest.skip("Chromium not installed")
        seen: list[tuple[str, str]] = []

        def serve(name: str) -> ThreadingHTTPServer:
            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802 — http.server API
                    seen.append((name, self.path))
                    outside = f"localhost:{third.server_port}"
                    pages = {
                        "/": f"<script>new WebSocket('ws://' + location.host + '/own-ws');"
                             f"new WebSocket('ws://{outside}/ws'); new Worker('/worker.js');"
                             "new SharedWorker('/shared.js'); navigator.serviceWorker.register('/service.js');"
                             "</script>",
                        "/worker.js": f"new WebSocket('ws://{outside}/worker-ws')",
                        "/shared.js": f"fetch('http://{outside}/shared', {{mode: 'no-cors'}})",
                        "/service.js": f"fetch('http://{outside}/service', {{mode: 'no-cors'}})",
                    }
                    body = pages.get(self.path, "ok").encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/javascript" if ".js" in self.path else "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server

        third, target = serve("third"), serve("target")
        url = f"http://127.0.0.1:{target.server_port}"
        rules = ScopeRules.build(url, allow=["127.0.0.1"])
        try:
            with ScanEngine(url, rate_delay=0, scope=rules) as eng, sync_api.sync_playwright() as p:
                chromium, context = browser.launch_context(p, eng)
                page = context.new_page()
                page.goto(url + "/", wait_until="load")
                page.wait_for_timeout(1000)
                chromium.close()
        finally:
            target.shutdown()
            third.shutdown()
        assert {("target", "/"), ("target", "/own-ws"), ("target", "/worker.js"), ("target", "/shared.js")} <= set(seen)
        assert not [path for name, path in seen if name == "third"]
        assert rules.blocked >= 3
