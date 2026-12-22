"""
scope_proxy — loopback proxy that keeps a scoped browser pass on the authorised hosts.

``browser._filter_page`` checks every request a *page* makes, but Chromium also opens connections that
are never shown to the page's DevTools session: WebSockets, shared workers, preconnects. During a scoped
scan the browser is therefore pointed at this proxy, which refuses any connection the scope forbids,
whatever part of the browser asked for it.

An HTTPS (or WebSocket) connection only reveals its host and port, so that is what is checked for them;
the path rules stay enforced by the page filter. Nothing is decrypted, stored or modified beyond the
headers a proxy must rewrite. An ``http://`` upstream proxy (``--proxy``, e.g. Burp) is chained.
"""
from __future__ import annotations

import base64
import socket
import socketserver
import threading
from typing import TYPE_CHECKING
from urllib.parse import unquote, urlsplit

from loguru import logger

if TYPE_CHECKING:
    from scanner.scope import ScopeRules

_CONNECT_TIMEOUT = 10.0
_MAX_HEAD = 256 * 1024          # request line + headers; far above what browsers send
_HOP_HEADERS = {b"connection", b"proxy-connection", b"proxy-authorization"}


def can_chain(upstream: str | None) -> bool:
    """True when the proxy can sit in front of *upstream* (none, or a plain ``http://`` proxy)."""
    return not upstream or urlsplit(upstream).scheme == "http"


def _response(status: str) -> bytes:
    return f"HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()


def _close(sock: socket.socket) -> None:
    """Close *sock* for good, waking up a thread blocked reading from it."""
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()


def _pump(source: socket.socket, sink: socket.socket) -> None:
    """Copy *source* to *sink* until either end stops, then close both."""
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        _close(source)
        _close(sink)


class _Handler(socketserver.BaseRequestHandler):
    server: _Server

    def handle(self) -> None:
        client: socket.socket = self.request
        try:
            head, rest = self._read_head(client)
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ")
        except (OSError, ValueError):               # hung up, oversized or not HTTP
            return
        tunnel = method.upper() == "CONNECT"
        if not self._allowed(target, tunnel):
            logger.debug(f"scope_proxy: refused {method} {target}")
            client.sendall(_response("403 Forbidden"))
            return
        try:
            remote = self._connect(target, tunnel)
        except (OSError, ValueError) as exc:
            logger.debug(f"scope_proxy: {target} unreachable: {exc}")
            client.sendall(_response("502 Bad Gateway"))
            return

        chained = self.server.upstream is not None
        try:
            if tunnel and not chained:
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                remote.sendall(rest)
            else:
                # A chained proxy answers the CONNECT itself, and wants the absolute URL.
                remote.sendall(self._rewrite(head, method, target, version, tunnel) + rest)
        except OSError:
            _close(remote)
            return
        threading.Thread(target=_pump, args=(client, remote), daemon=True).start()
        _pump(remote, client)

    @staticmethod
    def _read_head(client: socket.socket) -> tuple[bytes, bytes]:
        """Return (request line + headers, bytes already received after them)."""
        client.settimeout(_CONNECT_TIMEOUT)
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = client.recv(65536)
            if not chunk or len(data) > _MAX_HEAD:
                raise ValueError("incomplete request")
            data += chunk
        client.settimeout(None)
        head, _, rest = data.partition(b"\r\n\r\n")
        return head, rest

    def _allowed(self, target: str, tunnel: bool) -> bool:
        scope = self.server.scope
        allowed = scope.host_in_scope(target) if tunnel else scope.in_scope(target)
        if not allowed:
            scope.blocked += 1
        return allowed

    def _connect(self, target: str, tunnel: bool) -> socket.socket:
        parts = self.server.upstream or urlsplit(f"//{target}" if tunnel else target)
        if not parts.hostname:
            raise ValueError("no host")
        remote = socket.create_connection((parts.hostname, parts.port or 80), timeout=_CONNECT_TIMEOUT)
        remote.settimeout(None)
        return remote

    def _rewrite(self, head: bytes, method: str, target: str, version: str, tunnel: bool) -> bytes:
        """The request as the next hop expects it: one request per connection, no proxy headers."""
        headers = [line for line in head.split(b"\r\n")[1:]
                   if line.partition(b":")[0].strip().lower() not in _HOP_HEADERS]
        upstream = self.server.upstream
        if upstream is None:
            parts = urlsplit(target)
            target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        elif upstream.username:
            login = f"{unquote(upstream.username)}:{unquote(upstream.password or '')}"
            headers.append(b"Proxy-Authorization: Basic " + base64.b64encode(login.encode()))
        if not tunnel:
            # Reusing the connection would let the next request, to another host, skip the check.
            headers.append(b"Connection: close")
        return b"\r\n".join([f"{method} {target} {version}".encode("latin-1"), *headers]) + b"\r\n\r\n"


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, scope: ScopeRules, upstream: str | None) -> None:
        self.scope = scope
        self.upstream = urlsplit(upstream) if upstream else None
        super().__init__(("127.0.0.1", 0), _Handler)


class ScopeProxy:
    """A running scope-enforcing proxy. Give :attr:`url` to the browser, then :meth:`stop` it."""

    def __init__(self, scope: ScopeRules, upstream: str | None = None) -> None:
        self._server = _Server(scope, upstream)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, args=(0.1,), daemon=True).start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
