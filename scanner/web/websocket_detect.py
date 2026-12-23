"""
websocket_detect — discover WebSocket endpoints and flag a cross-site WebSocket hijacking indicator.

WebSockets (``ws://`` / ``wss://``) open a long-lived, full-duplex channel between the browser and the
server. Crucially, the browser's **Same-Origin Policy does not apply** to the WebSocket handshake the
way it does to ``fetch``/XHR: any page the victim visits can open a WebSocket back to a target site,
and — unless the server checks the handshake's ``Origin`` header — the connection is created **with
the victim's cookies attached**. That is *Cross-Site WebSocket Hijacking* (CSWSH, CWE-346): the
attacker's page can now read and send messages on the victim's authenticated socket. The one and only
server-side defence is to validate the ``Origin`` header on the handshake (plus a per-connection CSRF
token); an app that accepts a handshake from an arbitrary foreign origin is exposed.

This module has two stages, both detection-first:

1. **Discovery (always, passive).** Search the crawled pages and the site's own scripts for ``ws://`` /
   ``wss://`` references, ``new WebSocket("…")`` constructors and addresses built from
   ``location.host``, and report the endpoints as attack surface (INFO) — useful recon on its own, and
   the input for stage 2.

2. **CSWSH indicator (active, gated).** Outside safe/passive mode, send the *handshake only* with a
   deliberately foreign ``Origin`` and no application data. If the server completes the upgrade
   (``101 Switching Protocols`` with a valid ``Sec-WebSocket-Accept``) it is **not** validating the
   Origin → a CSWSH indicator (MEDIUM, CWE-346). A foreign handshake that is refused while the same
   one from the site's own Origin is accepted is reported as INFO "origin validated". By default Hades never sends a WebSocket frame — it stops at the
   handshake.

3. **Active confirmation (``--exploit`` only).** After a cross-origin handshake is accepted, Hades
   opens a raw socket, repeats the foreign-Origin handshake and sends a single RFC 6455 **ping
   control frame**; a matching **pong** upgrades the indicator to a confirmed CSWSH (HIGH, verified).
   A ping carries no application data — it only asks the peer to pong — so the confirmation proves
   the cross-origin channel is *live and usable* without ever transmitting an application
   (text/binary) message. The step is gated behind ``--exploit`` and skipped behind a proxy; it never
   exchanges application messages, keeping Hades a detection/verification tool rather than an attack
   framework.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
import socket
import ssl
import time
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.domains import same_site
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "websocket_detect"

# RFC 6455 handshake GUID — the server concatenates it with the client key and SHA-1s the result to
# produce Sec-WebSocket-Accept. We recompute it to confirm a 101 is a *real* WebSocket upgrade and not
# a coincidental 101 from some other protocol.
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_MAX_ENDPOINTS = 20          # cap the handshake probes per scan (politeness / budget)
_HANDSHAKE_TIMEOUT = 8.0

# Active-confirmation (--exploit) socket budget. The handshake + a single ping/pong is a sub-second
# exchange on a healthy server; these bound the raw TCP/TLS setup and how long we wait for the pong.
_ACTIVE_CONNECT_TIMEOUT = 6.0
_ACTIVE_READ_TIMEOUT = 6.0
_WS_PING_OPCODE = 0x9
_WS_PONG_OPCODE = 0xA
_WS_CLOSE_OPCODE = 0x8
_ACTIVE_MAX_BYTES = 256_000     # give up on a socket that streams this much without a pong

# ``ws://host/path`` or ``wss://host/path`` wherever it appears in markup or script text. Trailing
# quote/space/paren/angle-bracket terminate the URL so we don't swallow surrounding code.
_WS_URL_RE = re.compile(r"""\bwss?://[^\s"'`<>()\\]+""", re.IGNORECASE)

# ``new WebSocket("…")`` / ``new WebSocket('…')`` — captures a relative or root-relative path too
# (e.g. ``new WebSocket("/live")``), which the bare-URL regex above cannot see.
_WS_CTOR_RE = re.compile(
    r"""new\s+WebSocket\s*\(\s*['"]([^'"]+)['"]""", re.IGNORECASE)

# An address built from the page's own host, the usual form in application code:
#   `wss://${location.host}/live`     "ws://" + window.location.host + "/live"
#   (location.protocol === "https:" ? "wss:" : "ws:") + "//" + location.host + "/live"
_WS_OWN_HOST_RE = re.compile(
    r"""\bwss?:[^\n;]{0,80}?\blocation\.host\b\s*(?:\}|\+\s*["'`])(/[^\s"'`<>()\\$]*)""", re.IGNORECASE)


def _foreign_origin() -> str:
    """A clearly-attacker-controlled origin that no sane allowlist would include."""
    return f"https://hades-cswsh-{secrets.token_hex(4)}.invalid"


def _ws_to_http(ws_url: str) -> str:
    """Map the ws(s) scheme to http(s) so httpx can issue the upgrade GET."""
    if ws_url.lower().startswith("wss://"):
        return "https://" + ws_url[6:]
    if ws_url.lower().startswith("ws://"):
        return "http://" + ws_url[5:]
    return ws_url


def _expected_accept(key: str) -> str:
    """The Sec-WebSocket-Accept value a correct server must return for *key* (RFC 6455)."""
    digest = hashlib.sha1((key + _WS_GUID).encode(), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode()


def _on_page_host(page_url: str, path: str) -> str:
    """The ws(s) URL of *path* on the page's own host, or '' for a page that isn't http(s)."""
    parsed = urlparse(urljoin(page_url, path))
    scheme = {"https": "wss", "http": "ws"}.get(parsed.scheme)
    return parsed._replace(scheme=scheme, fragment="").geturl() if scheme and parsed.netloc else ""


def _collect_endpoints(texts: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Return {absolute ws(s) url -> page that uses it} from (page URL, HTML or JavaScript) pairs."""
    found: dict[str, str] = {}
    for page_url, text in texts:
        if not text:
            continue
        # 1) bare ws:// / wss:// URLs anywhere in the text, unless part of them is computed
        for url in _WS_URL_RE.findall(text):
            if not re.search(r"[{}$]", url):
                found.setdefault(url.rstrip(".,;"), page_url)
        # 2) addresses built from location.host
        paths = _WS_OWN_HOST_RE.findall(text)
        # 3) new WebSocket("…") with a path (a full ws URL was seen above, any other scheme is invalid)
        paths += [raw.strip() for raw in _WS_CTOR_RE.findall(text)
                  if raw.strip() and not re.match(r"[a-z][a-z0-9+.-]*:|[{+$]", raw.strip(), re.IGNORECASE)]
        for path in paths:
            url = _on_page_host(page_url, path)
            if url:
                found.setdefault(url, page_url)
    return found


def _handshake(engine: ScanEngine, ws_url: str, origin: str) -> tuple[httpx.Response, str] | None:
    """Send the WebSocket *handshake only* with a foreign Origin. Never sends a frame.

    Returns ``(response, client_key)`` so the caller can verify Sec-WebSocket-Accept, or None on any
    transport error (treated as 'no signal' — detection-first, never a false positive).
    """
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    headers = {
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Key": key,
        "Sec-WebSocket-Version": "13",
        "Origin": origin,
    }
    try:
        # follow_redirects off: a 3xx away from the endpoint is not a handshake acceptance.
        resp = engine.request("GET", _ws_to_http(ws_url), headers=headers,
                              timeout=_HANDSHAKE_TIMEOUT, follow_redirects=False)
    except Exception as exc:  # noqa: BLE001 — a failed probe is simply no signal
        logger.debug(f"websocket_detect: handshake to {ws_url} failed: {exc}")
        return None
    return resp, key


def _is_ws_upgrade(resp: httpx.Response, key: str) -> bool:
    """True when *resp* is a genuine, correctly-keyed WebSocket upgrade (101 + valid Accept)."""
    if resp.status_code != 101:
        return False
    upgrade = resp.headers.get("upgrade", "").lower()
    if "websocket" not in upgrade:
        return False
    accept = resp.headers.get("sec-websocket-accept", "")
    # A correctly-keyed Accept proves a real RFC 6455 server (not a coincidental 101). If the header
    # is absent we still treat a 101+Upgrade: websocket as an upgrade (some servers omit it), but a
    # *present* and *wrong* Accept means it is not our handshake → not an acceptance.
    return not accept or accept == _expected_accept(key)


# --------------------------------------------------------------------------------------------------
# Active CSWSH confirmation (gated behind --exploit).
#
# A completed handshake already proves the server does not validate the Origin. The gated active step
# goes one proof deeper: it opens a raw socket, performs the same foreign-Origin handshake, then sends
# a single RFC 6455 **ping control frame** and confirms a matching **pong**. A ping carries no
# application data — it only asks the peer to pong — so Hades confirms the cross-origin channel is
# *live and usable* without ever sending an application message (which would make it an attack
# framework rather than a detection/verification scanner). Any error is 'no signal' (never a false
# positive) and the socket is closed immediately.
# --------------------------------------------------------------------------------------------------

@dataclass
class _WsTarget:
    host: str
    port: int
    tls: bool
    path: str


def _ws_target(ws_url: str) -> _WsTarget | None:
    """Resolve a ``ws(s)://`` URL to a raw-socket target, or None if it is not a ws(s) URL."""
    parsed = urlparse(ws_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("ws", "wss"):
        return None
    host = parsed.hostname
    if not host:
        return None
    tls = scheme == "wss"
    port = parsed.port or (443 if tls else 80)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return _WsTarget(host=host, port=port, tls=tls, path=path)


def _build_handshake(target: _WsTarget, key: str, origin: str) -> bytes:
    """The raw HTTP/1.1 WebSocket upgrade request bytes, carrying the foreign *origin*."""
    host_hdr = target.host if target.port in (80, 443) else f"{target.host}:{target.port}"
    return (
        f"GET {target.path} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"User-Agent: Hades/websocket_detect (authorised CSWSH confirmation)\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"Origin: {origin}\r\n"
        f"\r\n"
    ).encode()


def _build_ping_frame(payload: bytes) -> bytes:
    """Build a masked client PING control frame (RFC 6455 §5.5.2).

    Client→server frames MUST be masked. A ping carries only a short benign nonce so the matching
    pong can be recognised; no application data is ever sent.
    """
    if len(payload) > 125:
        raise ValueError("control frame payload must be <= 125 bytes")
    fin_opcode = 0x80 | _WS_PING_OPCODE          # FIN + ping opcode
    mask_len = 0x80 | len(payload)               # MASK bit + 7-bit length
    mask_key = secrets.token_bytes(4)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes([fin_opcode, mask_len]) + mask_key + masked


def _next_frame(data: bytes) -> tuple[int, bytes, bytes] | None:
    """Split the first (unmasked) server frame off *data*: (opcode, payload, rest), or None when it is
    incomplete."""
    if len(data) < 2:
        return None
    length, start = data[1] & 0x7F, 2
    if length > 125:                             # extended length: 2 bytes after 126, 8 after 127
        start = 4 if length == 126 else 10
        if len(data) < start:
            return None
        length = int.from_bytes(data[2:start], "big")
    if len(data) < start + length:
        return None
    return data[0] & 0x0F, data[start:start + length], data[start + length:]


def _await_pong(sock: socket.socket, data: bytes, nonce: bytes) -> bool:
    """True when the server answers our ping with a pong echoing *nonce* (RFC 6455 §5.5.3).

    Many servers send a greeting or their own ping as soon as the socket opens, so other frames are
    skipped, within a time and size budget. *data* is what was received along with the handshake.
    """
    deadline = time.monotonic() + _ACTIVE_READ_TIMEOUT
    received = len(data)
    while True:
        while (frame := _next_frame(data)) is not None:
            opcode, payload, data = frame
            if opcode == _WS_PONG_OPCODE and payload == nonce:
                return True
            if opcode == _WS_CLOSE_OPCODE:
                return False
        if received > _ACTIVE_MAX_BYTES or time.monotonic() > deadline:
            return False
        chunk = sock.recv(4096)
        if not chunk:
            return False
        data += chunk
        received += len(chunk)


def _active_cswsh_confirm(target: _WsTarget, origin: str) -> bool:
    """Handshake over a raw socket with a foreign *origin*, send ONE ping, confirm a matching pong.

    Returns True only on a verified ping/pong round-trip. Isolated as the single I/O seam so the
    orchestration can be unit-tested without a real socket. Never sends a WebSocket application
    (text/binary) frame.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((target.host, target.port), timeout=_ACTIVE_CONNECT_TIMEOUT)
        if target.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=target.host)
        sock.settimeout(_ACTIVE_READ_TIMEOUT)

        key = base64.b64encode(secrets.token_bytes(16)).decode()
        sock.sendall(_build_handshake(target, key, origin))

        # Read the handshake response headers (up to the blank line).
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
        header_blob, _, early_frames = buf.partition(b"\r\n\r\n")
        header_text = header_blob.decode("latin-1", "replace")
        first_line = header_text.split("\r\n", 1)[0]
        if " 101 " not in f" {first_line} ":
            return False
        accept = ""
        for line in header_text.split("\r\n")[1:]:
            name, sep, value = line.partition(":")
            if sep and name.strip().lower() == "sec-websocket-accept":
                accept = value.strip()
                break
        if accept and accept != _expected_accept(key):
            return False

        # Live-channel proof: one benign ping, confirm the pong echo.
        nonce = secrets.token_bytes(8)
        sock.sendall(_build_ping_frame(nonce))
        return _await_pong(sock, early_frames, nonce)
    except (OSError, ssl.SSLError) as exc:
        logger.debug(f"websocket_detect: active CSWSH confirm to {target.host}:{target.port} failed: {exc}")
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def run(engine: ScanEngine) -> list[Finding]:
    texts = list(engine.get_crawl().pages.items())
    texts += [(script.page, script.text) for script in engine.get_scripts().values()]
    endpoints = _collect_endpoints(texts)

    if not endpoints:
        return [Finding(
            MODULE, "WebSocket: No Endpoints Discovered",
            "No ws:// or wss:// endpoints were referenced in the crawled HTML/JS, so there was no "
            "WebSocket attack surface to assess for cross-site hijacking.",
            Severity.INFO, "", {"endpoints": 0, "confidence": "high"})]

    endpoint_list = list(endpoints.items())[:_MAX_ENDPOINTS]
    findings: list[Finding] = []

    # Stage 1 — always report the discovered surface (recon).
    disc_examples = [ev.note(f"{url}  (on {page})") for url, page in endpoint_list]
    findings.append(Finding(
        MODULE,
        f"WebSocket Endpoint(s) Discovered ({len(endpoints)})",
        (f"Hades found {len(endpoints)} WebSocket endpoint(s) referenced in the crawled content. "
         "WebSocket handshakes are not covered by the browser's Same-Origin Policy, so each endpoint "
         "is a potential cross-site WebSocket hijacking (CSWSH) surface unless the server validates "
         "the handshake Origin. This is recon only."),
        Severity.INFO,
        "Ensure every WebSocket endpoint validates the handshake 'Origin' header against an allowlist "
        "and carries a per-connection CSRF token; treat the socket as authenticated only after an "
        "explicit app-level check.",
        {"endpoints": len(endpoints), "examples": [u for u, _ in endpoint_list],
         "confidence": "high", "evidence": disc_examples}))

    # Stage 2 — CSWSH indicator (active, gated out of safe/passive mode).
    if engine.is_safe_mode():
        logger.info(f"websocket_detect: {len(endpoints)} endpoint(s); CSWSH probe skipped (safe mode)")
        return findings

    # Only the target's own endpoints are probed. A chat or analytics widget's socket belongs to its
    # vendor: it is outside the authorisation, and public by design, so it would be a false positive.
    target_host = urlparse(engine.url).hostname or ""
    origin = _foreign_origin()
    accepted: list[str] = []
    validated: list[str] = []
    for ws_url, page_url in endpoint_list:
        if not same_site(urlparse(ws_url).hostname or "", target_host):
            logger.debug(f"websocket_detect: {ws_url} is third-party — listed, not probed")
            continue
        result = _handshake(engine, ws_url, origin)
        if result is None:
            continue
        resp, key = result
        if _is_ws_upgrade(resp, key):
            accepted.append(ws_url)
            continue
        # A refusal only says something about the Origin if the site's own one is accepted: the
        # endpoint may just as well want a session, a sub-protocol, or not exist any more.
        page = urlparse(page_url)
        control = _handshake(engine, ws_url, f"{page.scheme}://{page.netloc}")
        if control is not None and _is_ws_upgrade(*control):
            validated.append(ws_url)

    if accepted:
        ex = accepted[:_MAX_ENDPOINTS]

        # Stage 3 — gated active confirmation (--exploit only). After a cross-origin handshake is
        # accepted, prove the channel is *live and usable* with a single benign ping/pong round-trip
        # over a raw socket. Detection stays handshake-only by default; this never sends an
        # application message. Skipped in safe mode (already returned above) and behind a proxy (the
        # raw socket would bypass it, so the result wouldn't reflect the proxied path).
        confirmed: list[str] = []
        if getattr(engine, "exploit", False) and not getattr(engine, "proxy", None):
            for ws_url in ex:
                target = _ws_target(ws_url)
                if target is None:
                    continue
                if _active_cswsh_confirm(target, origin):
                    confirmed.append(ws_url)

        evidence = [ev.note(f"foreign Origin: {origin}"),
                    ev.note("server returned 101 Switching Protocols for a cross-origin handshake")]
        evidence += [ev.note(f"accepted cross-origin: {u}") for u in ex]

        if confirmed:
            evidence += [ev.note(f"active ping/pong confirmed on: {u}") for u in confirmed]
            severity = Severity.HIGH
            title = "Cross-Site WebSocket Hijacking (CSWSH) Confirmed"
            detail = (
                f"{len(confirmed)} WebSocket endpoint(s) not only completed a handshake with a "
                f"deliberately foreign Origin ('{origin}') but also answered a benign WebSocket ping "
                "with a matching pong over that cross-origin connection. This confirms a live, usable "
                "cross-origin WebSocket channel: a malicious page the victim visits could open an "
                "authenticated socket in the victim's browser and exchange messages on it "
                "(CSWSH, CWE-346). Hades sent only a protocol-level ping control frame — never an "
                "application (text/binary) message.")
            verification = (
                f"active ping/pong round-trip confirmed on {len(confirmed)} cross-origin socket(s)")
        else:
            severity = Severity.MEDIUM
            title = "Cross-Site WebSocket Hijacking (CSWSH) Indicator"
            detail = (
                f"{len(accepted)} WebSocket endpoint(s) completed the handshake when presented with a "
                f"deliberately foreign Origin ('{origin}'). The server is therefore not validating the "
                "handshake Origin, so a malicious page the victim visits could open an authenticated "
                "WebSocket in the victim's browser and read/send messages on it (CSWSH, CWE-346). Hades "
                "stopped at the handshake and never sent a WebSocket frame.")
            verification = "handshake completed (101) with a foreign Origin"

        findings.append(Finding(
            MODULE,
            title,
            detail,
            severity,
            "Validate the 'Origin' header on every WebSocket handshake against a strict allowlist and "
            "reject unknown origins; add a per-connection CSRF token tied to the user session, and do "
            "not treat the socket as authenticated on cookies alone.",
            {"accepted": ex, "count": len(accepted), "origin": origin,
             "confirmed": confirmed, "active_confirmed": bool(confirmed),
             "confidence": "high", "verified": True,
             "verification": verification,
             "evidence": evidence}))

    if validated and not accepted:
        findings.append(Finding(
            MODULE,
            "WebSocket Handshake Origin Validated",
            (f"{len(validated)} WebSocket endpoint(s) accepted a handshake from the site's own Origin and "
             "refused the same one from a foreign Origin, which is the correct defence against "
             "cross-site WebSocket hijacking. Informational."),
            Severity.INFO,
            "Keep validating the handshake Origin against an allowlist and pair it with a "
            "per-connection CSRF token.",
            {"validated": validated[:_MAX_ENDPOINTS], "count": len(validated), "confidence": "high"}))

    logger.info(f"websocket_detect: {len(endpoints)} endpoint(s), "
                f"{len(accepted)} CSWSH-exposed, {len(validated)} origin-validated")
    return findings
