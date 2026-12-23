"""websocket_detect: endpoint discovery in scripts, and handshakes against a real loopback server."""
from __future__ import annotations

import base64
import hashlib
import re
import socketserver
import struct
import threading
from unittest.mock import MagicMock

import pytest
from _support import ScanEngine, Severity

from scanner.crawler import CrawlResult
from scanner.scripts import Script
from scanner.web import websocket_detect
from scanner.web.websocket_detect import _collect_endpoints, _next_frame


def _frame(opcode: int, payload: bytes) -> bytes:
    size = bytes([len(payload)]) if len(payload) < 126 else b"\x7e" + struct.pack(">H", len(payload))
    return bytes([0x80 | opcode]) + size + payload


class _Handler(socketserver.BaseRequestHandler):
    """Just enough of RFC 6455: a handshake (with an optional Origin check), then ping → pong."""

    def handle(self):
        data = b""
        while b"\r\n\r\n" not in data:
            data += self.request.recv(1024)
        headers = {k.lower(): v for k, v in re.findall(r"(?m)^([\w-]+): (.*?)\r?$", data.decode())}
        server = self.server
        server.origins.append(headers["origin"])
        if server.only_origin and headers["origin"] != server.only_origin:
            self.request.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return
        digest = hashlib.sha1((headers["sec-websocket-key"] + websocket_detect._WS_GUID).encode()).digest()
        accept = base64.b64encode(digest)
        self.request.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n" + server.greeting)
        ping = self.request.recv(1024)
        if not ping:
            return
        server.received.append(ping[0] & 0x0F)
        mask, body = ping[2:6], ping[6:]
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
        self.request.sendall(server.reply(payload))


@pytest.fixture
def ws_server():
    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = daemon_threads = True
        only_origin = ""
        greeting = b""
        reply = staticmethod(lambda payload: _frame(0xA, payload))

    with Server(("127.0.0.1", 0), _Handler) as server:
        server.origins, server.received = [], []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        yield server
        server.shutdown()


def _scan(server, *, exploit=False):
    base = f"http://127.0.0.1:{server.server_address[1]}"
    eng = ScanEngine(base, rate_delay=0, exploit=exploit)
    eng.get_crawl = MagicMock(return_value=CrawlResult(pages={f"{base}/": '<script src="/app.js"></script>'}))
    eng.get_scripts = MagicMock(return_value={
        f"{base}/app.js": Script(f"{base}/app.js", 'new WebSocket("ws://"+location.host+"/live")', f"{base}/")})
    return websocket_detect.run(eng)[-1]


class TestAgainstARealServer:
    def test_unchecked_origin_stops_at_the_handshake_by_default(self, ws_server):
        finding = _scan(ws_server)
        assert finding.severity is Severity.MEDIUM and "Indicator" in finding.title
        assert ws_server.origins[0].endswith(".invalid") and ws_server.received == []

    @pytest.mark.parametrize("greeting", [
        b"", _frame(0x1, b'{"type":"welcome"}'), _frame(0x9, b"server ping") + _frame(0x1, b"x" * 300)])
    def test_exploit_confirms_with_a_ping_only(self, ws_server, greeting):
        ws_server.greeting = greeting
        finding = _scan(ws_server, exploit=True)
        assert finding.severity is Severity.HIGH and finding.raw["active_confirmed"]
        assert ws_server.received == [0x9]

    @pytest.mark.parametrize("reply", [
        lambda payload: _frame(0xA, b"something else"), lambda payload: _frame(0x8, b"") + _frame(0xA, payload),
        lambda payload: b"\x8a", lambda payload: b""])
    def test_no_matching_pong_stays_an_indicator(self, ws_server, reply):
        ws_server.reply = reply
        finding = _scan(ws_server, exploit=True)
        assert finding.severity is Severity.MEDIUM and not finding.raw["active_confirmed"]

    def test_checked_origin_is_recognised(self, ws_server):
        ws_server.only_origin = f"http://127.0.0.1:{ws_server.server_address[1]}"
        finding = _scan(ws_server)
        assert finding.severity is Severity.INFO and "Origin Validated" in finding.title
        assert len(ws_server.origins) == 2


class TestDiscovery:
    @pytest.mark.parametrize("code", [
        "new WebSocket(`wss://${location.host}/live`)",
        "new WebSocket(`wss://${window.location.host}/live`)",
        'new WebSocket("wss://" + window.location.host + "/live")',
        'var u=(location.protocol==="https:"?"wss:":"ws:")+"//"+location.host+"/live";',
        'new WebSocket("/live")', "new WebSocket('live')", '"wss://t/live"',
    ])
    def test_usual_ways_to_write_an_address(self, code):
        assert _collect_endpoints([("https://t/", code)]) == {"wss://t/live": "https://t/"}

    @pytest.mark.parametrize("code", [
        "`wss://${host}/x`", 'new WebSocket("https://t/x")', "new WebSocket(url)", 'new WebSocket("${path}")',
        'location.host+"/not-a-socket"', '"ws://"+host',
    ])
    def test_unknown_address_is_left_out(self, code):
        assert _collect_endpoints([("https://t/", code)]) == {}

    def test_page_that_is_not_http(self):
        assert _collect_endpoints([("file:///a.html", 'new WebSocket("/live")'), ("https://t/", "")]) == {}


@pytest.mark.parametrize("data, expected", [
    (_frame(0x1, b"hi") + b"rest", (0x1, b"hi", b"rest")),
    (_frame(0x1, b"x" * 300), (0x1, b"x" * 300, b"")),
    (b"\x81\x7f" + struct.pack(">Q", 3) + b"abc", (0x1, b"abc", b"")),
    (b"", None), (b"\x81", None), (b"\x81\x05ab", None), (b"\x81\x7e\x01", None),
])
def test_next_frame(data, expected):
    assert _next_frame(data) == expected
