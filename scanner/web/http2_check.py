"""
http2_check — passive HTTP-protocol-version posture (ALPN negotiation).

Modern HTTP/2 (and HTTP/3) changes the shape of a target's request-handling pipeline, and several
high-impact classes — notably **HTTP/2 → HTTP/1.1 request smuggling** (downgrade / H2.CL / H2.TE) —
depend on *which* protocol the front-end and back-end actually speak. Before Hades can reason about
any of that, it needs one basic, passive fact: **does the target negotiate HTTP/2 over TLS (ALPN
``h2``), or is it HTTP/1.1 only?**

This module answers exactly that and nothing more. It opens a single HTTP/2-capable connection and
reports the negotiated protocol version:

* HTTP/2 negotiated (ALPN ``h2``) → INFO, and records a ``smuggling_scaffold`` marker for the
  dedicated H2-downgrade request-smuggling *indicator*. Under ``--exploit`` that indicator is the
  benign posture check in :mod:`scanner.web.h2_downgrade`.
* HTTP/2 **not** negotiated (HTTP/1.1 only / downgrade-only posture) → INFO.

It also rounds out the protocol-version picture with a purely passive **HTTP/3 posture** read: the
server's ``Alt-Svc`` response header advertises alternative services, and an ``h3``/``h3-29`` entry
there means the target offers HTTP/3 over QUIC. Hades parses that header (already returned by the
probe, or one extra benign GET when the ``h2`` extra is absent) and emits an INFO finding when HTTP/3
is advertised. **No QUIC/UDP handshake is ever attempted** — the finding reflects only what the server
itself advertised over the TLS/HTTP response it already sent.

By default it is pure, read-only recon — a benign GET of the target's own URL — so it is not gated
behind ``--exploit``. It never sends a smuggling payload. HTTP/2 support in ``httpx`` needs the optional
``h2`` package (``pip install httpx[http2]`` / Hades' ``[full]`` extra); when it is absent the module
degrades gracefully to an INFO "skipped" finding for the HTTP/2 part, exactly like the other
optional-extra modules — while the HTTP/3 ``Alt-Svc`` read still runs over a plain request.
"""
from __future__ import annotations

from functools import partial
from urllib.parse import urlparse

import httpx
from loguru import logger

from config import USER_AGENT
from scanner.engine import Finding, ScanEngine, Severity
from scanner.web import h2_downgrade

MODULE = "http2_check"

# Connect timeout for the single probe (seconds) — kept short; this is passive recon.
_PROBE_TIMEOUT = 10.0


def _info(title: str, description: str, recommendation: str = "", raw: dict | None = None) -> Finding:
    return Finding(MODULE, title, description, Severity.INFO, recommendation,
                   {"confidence": "high", **(raw or {})})


def _http2_client(engine: ScanEngine) -> httpx.Client:
    """Build a short-lived HTTP/2-capable client honouring the engine's proxy/TLS settings.

    Raises ``ImportError`` when the optional ``h2`` package is not installed — the caller turns that
    into a graceful INFO skip.
    """
    proxy = getattr(engine, "proxy", None)
    # Redirects are not followed: the question is what *this* host negotiates, and another host may be
    # out of scope.
    return httpx.Client(http2=True, verify=False, follow_redirects=False, timeout=_PROBE_TIMEOUT,
                        proxy=proxy, headers={"User-Agent": USER_AGENT})


def _negotiate(engine: ScanEngine) -> tuple[str | None, str | None, str | None]:
    """Return ``(http_version, skip_reason, alt_svc)``.

    Exactly one of ``http_version`` / ``skip_reason`` is non-None. ``http_version`` is httpx's
    negotiated version string (e.g. ``"HTTP/2"`` / ``"HTTP/1.1"``); ``skip_reason`` is set instead when
    the probe could not run (``not_installed`` / an error string). ``alt_svc`` carries the probe
    response's ``Alt-Svc`` header value when one was returned (used for the HTTP/3 posture read), else
    None.
    """
    try:
        client = _http2_client(engine)
    except ImportError:
        return None, "not_installed", None
    # Respect an engagement scope if one is configured (mirrors engine.request's first step).
    scope = getattr(engine, "_scope", None)
    if scope is not None:
        try:
            scope.check(engine.url)
        except Exception as exc:  # noqa: BLE001 — out-of-scope → skip, don't crash the scan
            return None, f"out_of_scope:{exc}", None
    try:
        with client:
            resp = client.get(engine.url)
        return (resp.http_version or ""), None, resp.headers.get("alt-svc")
    except httpx.HTTPError as exc:
        return None, f"error:{exc}", None


def _parse_alt_svc(value: str | None) -> list[str]:
    """Extract advertised HTTP/3 protocol ids (``h3``, ``h3-29`` …) from an ``Alt-Svc`` header.

    ``Alt-Svc`` is a comma-separated list of ``protocol-id="host:port"; params`` entries. We read only
    the protocol-id token of each entry and keep those denoting HTTP/3 (any ``h3`` variant). The
    special ``clear`` value (which withdraws all advertisements) yields nothing. De-duplicated,
    order-preserving.
    """
    if not value:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in value.split(","):
        part = part.strip()
        if not part or part.lower() == "clear":
            continue
        proto = part.split("=", 1)[0].strip().strip('"')
        low = proto.lower()
        if low.startswith("h3") and low not in seen:
            seen.add(low)
            out.append(proto)
    return out


def _read_alt_svc_header(engine: ScanEngine) -> str | None:
    """One passive GET to read the target's ``Alt-Svc`` header via the rate-limited engine client.

    Used as a fallback for the HTTP/3 posture when the HTTP/2 probe could not return a response (the
    optional ``h2`` extra is absent). Scope/proxy/pacing are all honoured by ``engine.request``. Any
    transport error is swallowed — HTTP/3 detection is best-effort and must never break the scan.
    """
    try:
        resp = engine.request("GET", engine.url)
    except Exception as exc:  # noqa: BLE001 — unreachable target → no HTTP/3 read, don't crash
        logger.debug(f"http2_check: Alt-Svc read failed ({exc})")
        return None
    return resp.headers.get("alt-svc")


def _http3_finding(engine: ScanEngine, alt_svc: str | None, h3_ids: list[str]) -> Finding:
    return _info(
        "HTTP/3 Advertised (Alt-Svc h3)",
        (f"{engine.url} advertises HTTP/3 via its Alt-Svc response header (protocol id(s): "
         f"{', '.join(h3_ids)}). HTTP/3 runs over QUIC/UDP and gives the target an additional, "
         "independent request-handling path alongside HTTP/1.1 and HTTP/2. Hades notes its "
         "availability passively by reading the header the server already returned — it performs no "
         "QUIC/UDP handshake."),
        "No action by itself — HTTP/3 is a performance/transport feature and is normally desirable. "
        "If it is unexpected, confirm it is intentionally enabled on the edge/CDN: each additional "
        "protocol path must be configured consistently (e.g. uniform request parsing) so it does not "
        "become a divergent, smuggling-prone surface.",
        {"http3_advertised": True, "alt_svc": alt_svc, "h3_ids": h3_ids, "transport": "QUIC/UDP"})


def run(engine: ScanEngine) -> list[Finding]:
    host = urlparse(engine.url).hostname
    if not host:
        return [_info("HTTP/2 Check Skipped — No Hostname",
                      f"Could not extract a hostname from {engine.url}.")]

    version, skip, alt_svc = _negotiate(engine)

    findings: list[Finding] = []
    if skip == "not_installed":
        findings.append(_info(
            "HTTP/2 Check Skipped — h2 Not Installed",
            "HTTP/2 negotiation needs the optional 'h2' package. Install it with "
            "`pip install httpx[http2]` (or Hades' [full] extra) and re-run.",
            raw={"skipped": "not_installed"}))
        # The h2 probe never ran, so no Alt-Svc was captured — do one passive GET so the HTTP/3
        # posture read still works without the optional extra.
        if alt_svc is None:
            alt_svc = _read_alt_svc_header(engine)
    elif skip is not None:
        logger.debug(f"http2_check: probe skipped ({skip})")
        findings.append(_info(
            "HTTP/2 Check Skipped — Probe Failed",
            f"Could not complete an HTTP/2 probe of {engine.url}: {skip}.",
            raw={"skipped": skip}))
    else:
        scheme = urlparse(engine.url).scheme
        if version == "HTTP/2":
            logger.info(f"http2_check: {host} negotiated HTTP/2 (ALPN h2)")
            findings.append(_info(
                "HTTP/2 Negotiated (ALPN h2)",
                (f"{engine.url} negotiated HTTP/2 over TLS (ALPN 'h2'). HTTP/2 front-ends that proxy to "
                 "an HTTP/1.1 back-end are the precondition for HTTP/2-downgrade request smuggling "
                 "(H2.CL / H2.TE); Hades notes the protocol here as groundwork — it sends no smuggling "
                 "payload."),
                "No action by itself — HTTP/2 is expected and desirable. Ensure any HTTP/2 front-end "
                "rewrites requests to the back-end strictly (canonical Content-Length, rejected "
                "Transfer-Encoding) so an H2-downgrade cannot desync the connection.",
                {"http_version": version, "alpn": "h2", "smuggling_scaffold": True}))
            findings.extend(h2_downgrade.check(engine, partial(Finding, MODULE)))
        else:
            logger.info(f"http2_check: {host} did not negotiate HTTP/2 (got {version or 'unknown'})")
            findings.append(_info(
                "HTTP/2 Not Negotiated (HTTP/1.1 only)",
                (f"{engine.url} did not negotiate HTTP/2 (connection served as {version or 'HTTP/1.1'})"
                 + ("" if scheme == "https" else "; note HTTP/2 is normally negotiated over TLS, so a "
                    "cleartext http:// target rarely offers it") + ". This is a downgrade-only / "
                 "HTTP/1.1 posture: not a vulnerability, but it rules out HTTP/2-specific attack "
                 "classes and can indicate an older front-end."),
                "If HTTP/2 is desired for performance, enable it on the front-end/load balancer with "
                "ALPN. No security action is required.",
                {"http_version": version or "HTTP/1.1", "alpn": None, "smuggling_scaffold": False}))

    # HTTP/3 posture — passive Alt-Svc advertisement read (no QUIC handshake).
    h3_ids = _parse_alt_svc(alt_svc)
    if h3_ids:
        logger.info(f"http2_check: {host} advertises HTTP/3 (Alt-Svc {', '.join(h3_ids)})")
        findings.append(_http3_finding(engine, alt_svc, h3_ids))

    return findings
