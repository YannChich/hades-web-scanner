"""
http2_check — passive HTTP-protocol-version posture (ALPN negotiation).

Modern HTTP/2 (and HTTP/3) changes the shape of a target's request-handling pipeline, and several
high-impact classes — notably **HTTP/2 → HTTP/1.1 request smuggling** (downgrade / H2.CL / H2.TE) —
depend on *which* protocol the front-end and back-end actually speak. Before Hades can reason about
any of that, it needs one basic, passive fact: **does the target negotiate HTTP/2 over TLS (ALPN
``h2``), or is it HTTP/1.1 only?**

This module answers exactly that and nothing more. It opens a single HTTP/2-capable connection and
reports the negotiated protocol version:

* HTTP/2 negotiated (ALPN ``h2``) → INFO, and records a ``smuggling_scaffold`` marker for a later,
  dedicated H2-downgrade request-smuggling *indicator* (not implemented here — this is only the
  protocol-detection groundwork).
* HTTP/2 **not** negotiated (HTTP/1.1 only / downgrade-only posture) → INFO.

It is pure, read-only recon — one benign GET of the target's own URL — so it is not gated behind
``--exploit`` and never sends a smuggling payload. HTTP/2 support in ``httpx`` needs the optional
``h2`` package (``pip install httpx[http2]`` / Hades' ``[full]`` extra); when it is absent the module
degrades gracefully to an INFO "skipped" finding, exactly like the other optional-extra modules.
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx
from loguru import logger

from scanner.engine import Finding, ScanEngine, Severity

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
    ua = httpx.Client().headers.get("user-agent", "hades")
    return httpx.Client(http2=True, verify=False, follow_redirects=True, timeout=_PROBE_TIMEOUT,
                        proxy=proxy, headers={"User-Agent": ua})


def _negotiate(engine: ScanEngine) -> tuple[str | None, str | None]:
    """Return ``(http_version, skip_reason)``. Exactly one is non-None.

    ``http_version`` is httpx's negotiated version string (e.g. ``"HTTP/2"`` / ``"HTTP/1.1"``);
    ``skip_reason`` is set instead when the probe could not run (``not_installed`` / an error string).
    """
    try:
        client = _http2_client(engine)
    except ImportError:
        return None, "not_installed"
    # Respect an engagement scope if one is configured (mirrors engine.request's first step).
    scope = getattr(engine, "_scope", None)
    if scope is not None:
        try:
            scope.check(engine.url)
        except Exception as exc:  # noqa: BLE001 — out-of-scope → skip, don't crash the scan
            return None, f"out_of_scope:{exc}"
    try:
        with client:
            resp = client.get(engine.url)
        return (resp.http_version or ""), None
    except httpx.HTTPError as exc:
        return None, f"error:{exc}"


def run(engine: ScanEngine) -> list[Finding]:
    host = urlparse(engine.url).hostname
    if not host:
        return [_info("HTTP/2 Check Skipped — No Hostname",
                      f"Could not extract a hostname from {engine.url}.")]

    version, skip = _negotiate(engine)

    if skip == "not_installed":
        return [_info("HTTP/2 Check Skipped — h2 Not Installed",
                      "HTTP/2 negotiation needs the optional 'h2' package. Install it with "
                      "`pip install httpx[http2]` (or Hades' [full] extra) and re-run.",
                      raw={"skipped": "not_installed"})]
    if skip is not None:
        logger.debug(f"http2_check: probe skipped ({skip})")
        return [_info("HTTP/2 Check Skipped — Probe Failed",
                      f"Could not complete an HTTP/2 probe of {engine.url}: {skip}.",
                      raw={"skipped": skip})]

    scheme = urlparse(engine.url).scheme
    if version == "HTTP/2":
        logger.info(f"http2_check: {host} negotiated HTTP/2 (ALPN h2)")
        return [_info(
            "HTTP/2 Negotiated (ALPN h2)",
            (f"{engine.url} negotiated HTTP/2 over TLS (ALPN 'h2'). HTTP/2 front-ends that proxy to an "
             "HTTP/1.1 back-end are the precondition for HTTP/2-downgrade request smuggling (H2.CL / "
             "H2.TE); Hades notes the protocol here as groundwork — it sends no smuggling payload."),
            "No action by itself — HTTP/2 is expected and desirable. Ensure any HTTP/2 front-end "
            "rewrites requests to the back-end strictly (canonical Content-Length, rejected Transfer-"
            "Encoding) so an H2-downgrade cannot desync the connection.",
            {"http_version": version, "alpn": "h2", "smuggling_scaffold": True}),
        ]

    logger.info(f"http2_check: {host} did not negotiate HTTP/2 (got {version or 'unknown'})")
    return [_info(
        "HTTP/2 Not Negotiated (HTTP/1.1 only)",
        (f"{engine.url} did not negotiate HTTP/2 (connection served as {version or 'HTTP/1.1'})"
         + ("" if scheme == "https" else "; note HTTP/2 is normally negotiated over TLS, so a cleartext "
            "http:// target rarely offers it") + ". This is a downgrade-only / HTTP/1.1 posture: not a "
         "vulnerability, but it rules out HTTP/2-specific attack classes and can indicate an older "
         "front-end."),
        "If HTTP/2 is desired for performance, enable it on the front-end/load balancer with ALPN. No "
        "security action is required.",
        {"http_version": version or "HTTP/1.1", "alpn": None, "smuggling_scaffold": False}),
    ]
