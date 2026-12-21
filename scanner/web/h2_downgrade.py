"""
h2_downgrade — does an HTTP/2 front-end reject the header that HTTP/2-downgrade smuggling relies on?

Request smuggling through an HTTP/2 front-end (H2.TE) needs the front-end to accept a
``transfer-encoding`` header and pass it to an HTTP/1.1 back-end. HTTP/2 has its own framing, so RFC
9113 §8.2.2 requires a server to treat any request carrying that header as malformed. This check
asks only that question: is the malformed request refused, or served as if nothing were wrong? It is
a **posture check of a precondition**, not a smuggling test, and it is reported as such.

**Why the probe is harmless.** Its body is ``0\\r\\n\\r\\n`` with ``content-length: 5``: read by
length it is 5 bytes; read as chunked it is a complete, empty chunked message of the same 5 bytes.
Every interpretation ends on the same byte, so whatever the servers do with the header, no byte is
left over to be taken for another request. Hades never sends the mismatched lengths that would cause
a real desync.

It is only run under ``--exploit`` (it sends a deliberately malformed request), never in safe mode
or through a proxy, and uses one short-lived connection per request.
"""
from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from loguru import logger

from config import USER_AGENT
from scanner import evidence as ev

if TYPE_CHECKING:
    from scanner.engine import Finding, ScanEngine

_TIMEOUT = 8.0
_BODY = b"0\r\n\r\n"           # 5 bytes, and also a complete empty chunked message (see above)
_ROUNDS = 2                    # both rounds must agree, so a one-off error can't decide the result

_REFUSED = "refused"           # stream reset / connection closed: the RFC-compliant answer


@dataclass(frozen=True)
class _Target:
    host: str
    port: int
    authority: str
    path: str


def _target(url: str) -> _Target | None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return None
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    return _Target(parts.hostname, parts.port or 443, parts.netloc.rpartition("@")[2], path)


def _headers(target: _Target, with_te: bool) -> list[tuple[str, str]]:
    headers = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", target.authority),
        (":path", target.path),
        ("user-agent", USER_AGENT),
        ("content-type", "text/plain"),
        ("content-length", str(len(_BODY))),
    ]
    return [*headers, ("transfer-encoding", "chunked")] if with_te else headers


def _connect(target: _Target) -> ssl.SSLSocket | None:
    """TLS connection with HTTP/2 negotiated, or None when the server didn't pick ``h2``."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # like the engine: the target may be self-signed
    ctx.set_alpn_protocols(["h2"])
    raw = socket.create_connection((target.host, target.port), timeout=_TIMEOUT)
    try:
        sock = ctx.wrap_socket(raw, server_hostname=target.host)
    except OSError:
        raw.close()
        raise
    if sock.selected_alpn_protocol() != "h2":
        sock.close()
        return None
    return sock


def _send(target: _Target, with_te: bool) -> int | str | None:
    """Send one request on its own connection.

    Returns the HTTP status, :data:`_REFUSED` when the server rejected the request at protocol level,
    or None when nothing can be concluded (timeout, connection failure).
    """
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions

    # Validation off for what we send: the library would otherwise refuse to emit the header under test.
    conn = h2.connection.H2Connection(h2.config.H2Configuration(
        client_side=True, header_encoding="utf-8",
        validate_outbound_headers=False, normalize_outbound_headers=False))
    sent = False
    try:
        sock = _connect(target)
        if sock is None:
            return None
        with sock:
            conn.initiate_connection()
            stream = conn.get_next_available_stream_id()
            conn.send_headers(stream, _headers(target, with_te))
            conn.send_data(stream, _BODY, end_stream=True)
            sock.sendall(conn.data_to_send())
            sent = True
            while True:
                data = sock.recv(65535)
                if not data:
                    return _REFUSED
                for event in conn.receive_data(data):
                    if isinstance(event, h2.events.ResponseReceived):
                        return int(dict(event.headers)[":status"])
                    if isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                        return _REFUSED
                sock.sendall(conn.data_to_send())
    except TimeoutError:
        return None
    except ConnectionError:
        return _REFUSED if sent else None
    except (OSError, ValueError, KeyError, h2.exceptions.H2Error) as exc:
        logger.debug(f"h2_downgrade: probe of {target.host}:{target.port} failed: {exc}")
        return None


def _verdict(baseline: list[int | str | None], probe: list[int | str | None]) -> str:
    """``tolerated`` / ``rejected`` / ``inconclusive`` from the answers of each round."""
    if len(set(baseline)) != 1 or not isinstance(baseline[0], int):
        return "inconclusive"                # no stable answer to a *valid* request to compare with
    if all(p == _REFUSED or p in (400, 501) for p in probe) and baseline[0] not in (400, 501):
        return "rejected"
    # A server error or a WAF block isn't "served as if nothing were wrong".
    return "tolerated" if probe == baseline and baseline[0] < 500 and baseline[0] not in (400, 403, 429) \
        else "inconclusive"


def check(engine: ScanEngine, make_finding: Callable[..., Finding]) -> list[Finding]:
    """Run the posture check against an HTTP/2 target; the caller has checked that h2 is negotiated.

    *make_finding* is the calling module's ``Finding`` factory (title, description, severity,
    recommendation, raw, **taxonomy).
    """
    from scanner.engine import Severity  # local import avoids a cycle

    target = _target(engine.url)
    if target is None or not engine.exploit or engine.is_safe_mode() or engine.proxy:
        return []

    baseline: list[int | str | None] = []
    probe: list[int | str | None] = []
    for _ in range(_ROUNDS):
        for answers, with_te in ((baseline, False), (probe, True)):
            engine._rate_limiter.acquire()
            answers.append(_send(target, with_te))

    verdict = _verdict(baseline, probe)
    logger.info(f"h2_downgrade: {target.host} {verdict} (baseline={baseline}, probe={probe})")
    raw = {
        "h2_te_posture": verdict,
        "baseline": [str(b) for b in baseline],
        "probe": [str(p) for p in probe],
        "confidence": "low" if verdict == "tolerated" else "medium",
        "evidence": [
            ev.note(f"valid HTTP/2 POST → {baseline[0]}"),
            ev.note(f"same request + 'transfer-encoding: chunked' → {probe[0]}"),
            ev.note("self-consistent body: no bytes could be left over on the back-end connection"),
        ],
    }
    if verdict == "tolerated":
        return [make_finding(
            "HTTP/2 Front-End Tolerates Transfer-Encoding (H2.TE Precondition)",
            f"{engine.url} answered an HTTP/2 request carrying 'transfer-encoding: chunked' exactly like "
            f"a valid one (status {baseline[0]}). RFC 9113 §8.2.2 requires such a request to be refused as "
            "malformed. If the front-end also forwards the header to an HTTP/1.1 back-end, the two may "
            "disagree on where a request ends (H2.TE request smuggling, CWE-444). It may equally strip "
            "the header, which is harmless: Hades cannot tell from outside and did not attempt a desync.",
            Severity.LOW,
            "Make the front-end reject connection-specific headers over HTTP/2, or confirm that it strips "
            "them before forwarding, and prefer HTTP/2 to the back-end. Check the vendor's advisories, "
            "then confirm manually in an authorised test window.",
            raw, cwe="CWE-444")]
    if verdict == "rejected":
        return [make_finding(
            "HTTP/2 Front-End Rejects Transfer-Encoding",
            f"{engine.url} refused an HTTP/2 request carrying 'transfer-encoding', as RFC 9113 §8.2.2 "
            "requires. The usual precondition for H2.TE request smuggling is absent.",
            Severity.INFO, "", raw, cwe="CWE-444")]
    return []
