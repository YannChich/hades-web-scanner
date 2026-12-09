"""
smuggle_detect — HTTP request-smuggling (desync) *indicator* via a conservative timing probe.

HTTP request smuggling happens when two servers on the request path — typically a front-end proxy/load
balancer and the back-end application server — disagree about where one HTTP request ends and the next
begins. The classic cause is a request that carries **both** a ``Content-Length`` and a
``Transfer-Encoding: chunked`` header: if the front-end honours one and the back-end honours the other,
an attacker can smuggle a prefix of a second request past the front-end, poisoning the next victim's
response. That is CWE-444 (Inconsistent Interpretation of HTTP Requests).

This module is **detection-first and timing-only**. It never splits a request and never poisons a
shared queue — the one and only thing it does is measure *how long the server takes to answer* a
deliberately-ambiguous request on its **own, freshly-opened, immediately-closed** socket:

- **CL.TE probe** — front-end uses ``Content-Length``, back-end uses ``Transfer-Encoding``. The body is
  crafted so the front-end forwards an *incomplete* chunked message; a back-end that reads it as chunked
  then **waits for the rest of the chunk that never comes** → the connection hangs until our read
  timeout. A server that is consistent answers (or rejects) promptly.
- **TE.CL probe** — the mirror image: the front-end reads the body as chunked and stops at the
  terminating ``0`` chunk, but the back-end's ``Content-Length`` says one more byte is coming, so it
  **waits** → the same timing hang.

A desync is flagged only when the hang is **reproducible** (every probe attempt hangs) *and* a
well-formed control request stays fast on the same socket path — so a merely slow or unresponsive
target can never raise a false positive. Because each probe runs on an isolated ``Connection: close``
socket that Hades closes immediately, **no smuggled prefix is ever left on a connection another user
could reuse** — this is a verification check, not an attack. Active request-splitting confirmation
(actually smuggling a second request) is intentionally *not* implemented: it would make Hades an
attack framework rather than a detection/verification scanner. Under ``--exploit`` Hades only runs a
**stricter, still timing-only** confirmation round (more repetitions interleaved with fast controls)
to upgrade an indicator to ``verified`` — it still never splits a request.

The whole probe is gated out of safe/passive mode, and skipped when a proxy is configured (the raw
timing socket needs a direct connection to be meaningful).
"""
from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlparse

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "smuggle_detect"

# Socket timing budget. The read timeout is how long we wait for the *first response byte* before we
# call the request hung; the connect timeout bounds the TCP/TLS setup. A genuine desync hang sits at
# the read timeout; a consistent server answers in a fraction of a second.
_CONNECT_TIMEOUT = 8.0
_BASELINE_READ_TIMEOUT = 8.0
_PROBE_READ_TIMEOUT = 10.0

# A probe counts as a "hang" only when it is BOTH much slower than the well-formed baseline
# (relative guard — rules out a uniformly slow target) AND close to the read timeout (absolute guard —
# it really stalled rather than merely took a while).
_DELAY_THRESHOLD = 5.0                       # seconds slower than baseline
_HANG_FRACTION = 0.8                         # fraction of the read timeout a hang must reach

# Repetitions per variant — the hang must reproduce across *all* of them to be reported (kills flukes).
_REPS_DEFAULT = 2
_REPS_EXPLOIT = 4                            # stricter confirmation round under --exploit (still timing-only)


@dataclass
class _Target:
    host: str
    port: int
    tls: bool
    path: str


def _target(engine: ScanEngine) -> _Target | None:
    """Resolve the engine's URL to a raw-socket target, or None if it is not an http(s) URL."""
    parsed = urlparse(getattr(engine, "url", "") or "")
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    host = parsed.hostname
    if not host:
        return None
    tls = scheme == "https"
    port = parsed.port or (443 if tls else 80)
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return _Target(host=host, port=port, tls=tls, path=path)


def _build_request(target: _Target, variant: str) -> bytes:
    """Build the raw HTTP/1.1 request bytes for a timing probe.

    ``baseline`` is a well-formed, correctly-terminated chunked request (empty body) that any server
    answers promptly. ``clte`` and ``tecl`` are the two ambiguous CL/TE desync timing payloads — each
    sent on an isolated ``Connection: close`` socket so nothing is ever smuggled onto a reused
    connection.
    """
    host_hdr = target.host if target.port in (80, 443) else f"{target.host}:{target.port}"
    start = (
        f"POST {target.path} HTTP/1.1\r\n"
        f"Host: {host_hdr}\r\n"
        f"User-Agent: Hades/smuggle_detect (authorised timing probe)\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n"
    )
    if variant == "baseline":
        # Well-formed chunked body, properly terminated with the 0-length chunk → fast, valid request.
        return (start + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n").encode()
    if variant == "clte":
        # Content-Length forwards only the first 4 bytes ("1\r\nA"); a back-end reading it as chunked
        # sees an unfinished chunk and waits for the rest → hang.
        body = "1\r\nA\r\n0\r\n\r\n"
        return (start + f"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n{body}").encode()
    if variant == "tecl":
        # A chunked front-end stops at the "0" terminating chunk (5 bytes); a back-end honouring
        # Content-Length: 6 waits for one more byte that never arrives → hang.
        body = "0\r\n\r\nX"
        return (start + f"Transfer-Encoding: chunked\r\nContent-Length: 6\r\n\r\n{body}").encode()
    raise ValueError(f"unknown variant: {variant!r}")


def _send_raw(target: _Target, payload: bytes, read_timeout: float) -> float | None:
    """Open a fresh socket, send *payload*, and time how long until the first response byte.

    Returns the elapsed seconds (capped at *read_timeout* when the server never answers → a hang), or
    ``None`` on any connection/TLS error (treated as 'no signal', never a false positive). The socket
    is always closed immediately, so nothing is left on a connection another request could reuse.

    Isolated here as the single I/O seam so the timing logic can be unit-tested without real sockets.
    """
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((target.host, target.port), timeout=_CONNECT_TIMEOUT)
        if target.tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=target.host)
        sock.sendall(payload)
        sock.settimeout(read_timeout)
        start = time.monotonic()
        try:
            sock.recv(1)
        except TimeoutError:                         # socket.timeout is an alias since 3.10
            return read_timeout                      # never answered → a hang, capped at the timeout
        return time.monotonic() - start
    except OSError as exc:
        logger.debug(f"smuggle_detect: raw probe to {target.host}:{target.port} failed: {exc}")
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _is_hang(elapsed: float | None, baseline: float, read_timeout: float) -> bool:
    """A single measurement counts as a hang when it is both much slower than the baseline and close to
    the read timeout (so a uniformly slow target can't trip it)."""
    if elapsed is None:
        return False
    return elapsed >= baseline + _DELAY_THRESHOLD and elapsed >= read_timeout * _HANG_FRACTION


def _evaluate(baseline: float, probe_times: list[float | None], read_timeout: float) -> bool:
    """A variant signals a desync only when *every* repetition hung (reproducible, no flukes)."""
    if not probe_times:
        return False
    return all(_is_hang(t, baseline, read_timeout) for t in probe_times)


# The raw-socket sender is referenced indirectly so tests can monkeypatch
# ``scanner.vulns.smuggle_detect._send_raw`` on the module and have run() pick it up.
def _probe(target: _Target, variant: str, read_timeout: float) -> float | None:
    return _send_raw(target, _build_request(target, variant), read_timeout)


def _measure_baseline(target: _Target) -> float | None:
    """Fastest of two well-formed requests — the yardstick the probes are compared against. None when
    the target doesn't answer a *valid* request either (then we can't tell a hang from a dead host)."""
    samples = [_probe(target, "baseline", _BASELINE_READ_TIMEOUT) for _ in range(2)]
    ok = [s for s in samples if s is not None]
    if not ok:
        return None
    return min(ok)


_VARIANTS = (("clte", "CL.TE"), ("tecl", "TE.CL"))


def run(engine: ScanEngine) -> list[Finding]:
    target = _target(engine)
    if target is None:
        return []

    # Gate 1 — safe/passive mode never sends the active timing probe.
    try:
        safe = engine.is_safe_mode()
    except AttributeError:
        safe = False
    if safe:
        logger.info("smuggle_detect: skipped (safe/passive mode)")
        return [Finding(
            MODULE, "HTTP Request Smuggling: Timing Probe Skipped (Safe Mode)",
            "The request-smuggling timing probe is an active check and is skipped in safe/passive "
            "mode. Run a full/active profile to assess CL.TE / TE.CL desync.",
            Severity.INFO, "", {"skipped": "safe_mode", "confidence": "high"})]

    # Gate 2 — a configured proxy breaks the raw-socket timing (the hang would be the proxy's, not the
    # target's), so the probe is meaningless; skip rather than risk a false signal.
    if getattr(engine, "proxy", None):
        logger.info("smuggle_detect: skipped (proxy configured)")
        return [Finding(
            MODULE, "HTTP Request Smuggling: Timing Probe Skipped (Proxy)",
            "A proxy is configured, so the raw-socket timing probe would measure the proxy rather than "
            "the target's front-end/back-end pair. The smuggling check was skipped.",
            Severity.INFO, "", {"skipped": "proxy", "confidence": "high"})]

    baseline = _measure_baseline(target)
    if baseline is None:
        logger.info("smuggle_detect: target did not answer the baseline request; skipped")
        return [Finding(
            MODULE, "HTTP Request Smuggling: No Baseline Response",
            f"{target.host}:{target.port} did not answer a well-formed request, so a timing desync "
            "could not be distinguished from an unresponsive host. Nothing was reported.",
            Severity.INFO, "", {"skipped": "no_baseline", "confidence": "high"})]

    # A target that is merely very slow (even a valid request nears the timeout) can't be probed by
    # timing without false positives — bail out rather than guess.
    if baseline >= _BASELINE_READ_TIMEOUT * _HANG_FRACTION:
        logger.info(f"smuggle_detect: baseline too slow ({baseline:.1f}s); skipped")
        return [Finding(
            MODULE, "HTTP Request Smuggling: Baseline Too Slow to Probe",
            f"Even a well-formed request to {target.host}:{target.port} took ~{baseline:.1f}s, which is "
            "too slow to tell a desync hang apart from ordinary latency. The timing probe was skipped.",
            Severity.INFO, "",
            {"skipped": "slow_baseline", "baseline": round(baseline, 2), "confidence": "high"})]

    reps = _REPS_EXPLOIT if getattr(engine, "exploit", False) else _REPS_DEFAULT
    findings: list[Finding] = []
    signalled: list[tuple[str, str, list[float | None]]] = []

    for variant, label in _VARIANTS:
        probe_times = [_probe(target, variant, _PROBE_READ_TIMEOUT) for _ in range(reps)]
        if _evaluate(baseline, probe_times, _PROBE_READ_TIMEOUT):
            # Under --exploit, require a fast well-formed control *between* the probes to stay fast, so
            # a target that started hanging on everything can't be mistaken for a desync.
            if getattr(engine, "exploit", False):
                control = _probe(target, "baseline", _BASELINE_READ_TIMEOUT)
                if _is_hang(control, baseline, _BASELINE_READ_TIMEOUT):
                    logger.info(f"smuggle_detect: {label} hang but control also hung — treating as "
                                "unreliable, not reported")
                    continue
            signalled.append((variant, label, probe_times))

    if not signalled:
        return [Finding(
            MODULE, "HTTP Request Smuggling: No Desync Signal",
            (f"Neither the CL.TE nor the TE.CL timing probe produced a reproducible delay against "
             f"{target.host}:{target.port} (baseline ~{baseline:.2f}s). No request-smuggling desync "
             "was indicated. This is a timing heuristic, not a guarantee of absence."),
            Severity.INFO,
            "Keep the front-end and back-end HTTP parsers consistent; reject requests that carry both "
            "Content-Length and Transfer-Encoding, and prefer HTTP/2 end-to-end where possible.",
            {"baseline": round(baseline, 2), "variants_tested": [v for _, v in _VARIANTS],
             "confidence": "medium"})]

    exploit = getattr(engine, "exploit", False)
    for _variant, label, probe_times in signalled:
        hang = max(t for t in probe_times if t is not None)
        evidence_lines = [
            ev.note(f"variant: {label} (ambiguous Content-Length + Transfer-Encoding)"),
            ev.note(f"well-formed baseline: ~{baseline:.2f}s to first byte"),
            ev.note(f"ambiguous request hung ~{hang:.1f}s on all {len(probe_times)} attempts "
                    "(timing-only; connection closed, nothing smuggled)"),
        ]
        raw: dict = {
            "variant": label,
            "baseline_seconds": round(baseline, 2),
            "hang_seconds": round(hang, 1),
            "attempts": len(probe_times),
            "evidence": evidence_lines,
            "confidence": "high" if exploit else "medium",
        }
        if exploit:
            raw["verified"] = True
            raw["verification"] = (f"reproducible {label} timing desync across {len(probe_times)} "
                                   "attempts; well-formed control stayed fast (timing-only — no "
                                   "request splitting performed)")
        findings.append(Finding(
            MODULE,
            f"HTTP Request Smuggling Indicator ({label})",
            (f"A deliberately-ambiguous request (both Content-Length and Transfer-Encoding) caused "
             f"{target.host}:{target.port} to hang ~{hang:.1f}s on every attempt, while a well-formed "
             f"request answered in ~{baseline:.2f}s. That timing differential is the classic signature "
             f"of a {label} desync — the front-end and back-end disagree on where the request body "
             "ends (CWE-444), which can let an attacker smuggle a request prefix and poison another "
             "user's response. Hades detected this by timing alone on an isolated, immediately-closed "
             "connection; it never split a request or poisoned a queue."),
            Severity.HIGH,
            "Make every server on the request path parse message length identically: reject any request "
            "that contains both Content-Length and Transfer-Encoding, disable back-end connection reuse "
            "for ambiguous requests, and prefer HTTP/2 end-to-end (which removes the ambiguity). Verify "
            "with a dedicated tool (e.g. the HTTP Request Smuggler Burp extension) on an authorised test "
            "window before remediating.",
            raw))

    logger.info(f"smuggle_detect: {len(signalled)} desync indicator(s) "
                f"({', '.join(lbl for _, lbl, _ in signalled)}); baseline ~{baseline:.2f}s")
    return findings
