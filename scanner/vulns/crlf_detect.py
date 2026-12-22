"""
crlf_detect — detect CRLF injection / HTTP response-splitting *indicators* (CWE-113).

When a web application copies an unsanitised request value into a **response header** (a redirect
``Location``, a ``Set-Cookie``, a custom header built from user input…), an attacker who can smuggle a
carriage-return + line-feed (``\\r\\n``) into that value can terminate the current header and inject
headers — or a whole second response — of their own. That is *HTTP response splitting* (CWE-113): the
building block for cache poisoning, reflected XSS via an injected body, session fixation via an
injected ``Set-Cookie`` and header-based redirect hijacking.

Hades tests this by injecting a unique sentinel header through each discovered URL parameter: the raw
CR/LF characters are placed in the parameter value (the HTTP client percent-encodes them to
``%0D%0A`` on the wire) followed by a bogus ``X-Hades-CRLF:`` header line and a ``Set-Cookie:`` line.
If the server decodes the sequence and the sentinel header (or cookie) comes back as a **distinct,
parsed response header**, that is concrete proof the value crossed a header boundary — not a mere
body reflection, so there are no false positives from a page that simply echoes its input.

The sentinel header and cookie are inert (they set nothing of value and name a random token), so the
probe is safe. This module is **detection only** — it confirms the split and reports it; it never
weaponises it into a cache-poisoning or XSS payload. Active probing is skipped in safe mode.
"""
from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx
from loguru import logger

from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import (
    REQUEST_ERRORS,
    Injector,
    evidence,
    is_safe_mode,
    iter_injectors,
)

MODULE = "crlf_detect"

# The sentinel header/cookie Hades tries to smuggle in. Random per-run so a reflection can only come
# from our own injection, never from a header the application legitimately emits.
_HEADER_NAME = "X-Hades-CRLF"
_COOKIE_NAME = "hades_crlf"


def _sentinel() -> str:
    return secrets.token_hex(6)


def _payloads(sentinel: str) -> list[tuple[str, str]]:
    """(label, payload) pairs. The payload carries REAL CR/LF characters — the HTTP client encodes
    them to %0D%0A when it builds the query string, which is exactly what a vulnerable server decodes
    back into a header boundary. A leading benign token keeps the original value plausible."""
    tok = "hades"
    return [
        ("header",        f"{tok}\r\n{_HEADER_NAME}: {sentinel}"),
        # A bare LF (no CR): some servers / proxies split on LF alone — worth a second shot.
        ("header (LF)",   f"{tok}\n{_HEADER_NAME}: {sentinel}"),
        ("set-cookie",    f"{tok}\r\nSet-Cookie: {_COOKIE_NAME}={sentinel}"),
    ]


def _injected_where(resp: httpx.Response, sentinel: str) -> str | None:
    """Return a short description of where the sentinel surfaced as a *parsed header*, else None.

    Reading ``resp.headers`` (not the body) is the whole point: httpx only exposes a key here if the
    origin emitted a real, separate header line, which is the proof a CR/LF crossed the boundary.
    """
    hv = resp.headers.get(_HEADER_NAME)
    if hv and sentinel in hv:
        return f"injected '{_HEADER_NAME}' header returned with the sentinel value"
    # A Set-Cookie we smuggled in parses into the cookie jar.
    for cookie in resp.headers.get_list("set-cookie"):
        if _COOKIE_NAME in cookie and sentinel in cookie:
            return f"injected 'Set-Cookie: {_COOKIE_NAME}' returned in the response"
    return None


def _finding(inj: Injector, label: str, payload: str, where: str,
             proof_lines: list[str], proof_url: str | None) -> Finding:
    return Finding(
        module=MODULE,
        title=f"HTTP Response Splitting (CRLF Injection): {inj.param}",
        description=(
            f"Parameter '{inj.param}' allows CRLF injection into the response headers ({label} vector): "
            f"a unique sentinel was smuggled through the value and {where}. Because the sentinel came "
            "back as a distinct, parsed response header — not merely echoed in the body — the "
            "carriage-return/line-feed crossed the header boundary (CWE-113). An attacker can inject "
            "arbitrary headers and, on many stacks, a second response body — enabling web-cache "
            "poisoning, header-based open redirects, session fixation via a forged Set-Cookie and "
            "reflected XSS through an injected body. Hades confirmed the split only; it did not "
            "weaponise it."),
        severity=Severity.HIGH,
        recommendation=(
            "Never place user-controlled data into a response header without stripping or rejecting "
            "CR (\\r / %0D) and LF (\\n / %0A). Prefer the framework's header API (which forbids control "
            "characters) over manual string concatenation; for redirects, map user input to a fixed "
            "server-side destination rather than reflecting it into Location. Most modern HTTP servers "
            "reject header values containing control characters — ensure that protection is not "
            "disabled."),
        raw={"location": inj.label, "parameter": inj.param, "vector": label, "payload": payload,
             "proof_url": proof_url, "confidence": "high", "verified": True,
             "verification": f"sentinel surfaced as a parsed response header — {where}",
             "evidence": proof_lines},
    )


def _test(engine: ScanEngine, inj: Injector) -> Finding | None:
    # CRLF into headers is only meaningfully testable where we can build the exact URL and read the
    # raw response headers — URL parameters (inj.proof present), redirects NOT followed.
    if inj.proof is None:
        return None
    for label, template in _payloads("PLACEHOLDER"):
        sentinel = _sentinel()
        payload = template.replace("PLACEHOLDER", sentinel)
        url = inj.proof(payload)
        try:
            resp = engine.request("GET", url, follow_redirects=False)
        except REQUEST_ERRORS as exc:
            # A malformed base URL or a payload that reshapes the path raises InvalidURL (outside the
            # HTTPError tree) — skip this one probe, never the whole module.
            logger.debug(f"crlf_detect: {url} → {exc}")
            continue
        where = _injected_where(resp, sentinel)
        if where:
            proof_lines = evidence(inj, payload, resp, indicator=where)
            return _finding(inj, label, payload, where, proof_lines, url)
    return None


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        return [Finding(MODULE, "CRLF Injection Scan Skipped (Safe Mode)",
                        "Active CRLF / response-splitting probing was skipped because safe mode is "
                        "enabled (it sends crafted requests).",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    injectors = [i for i in iter_injectors(engine) if i.proof is not None]
    if not injectors:
        return [Finding(MODULE, "CRLF Injection: No Injectable Parameters Found",
                        "No URL parameters were discovered to test for header injection.",
                        Severity.INFO, "", {"confidence": "high"})]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_test, engine, inj): inj for inj in injectors}
        for future in as_completed(futures):
            result = future.result()
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "CRLF Injection: None Detected",
                        f"Tested {len(injectors)} parameter(s) with CR/LF header-injection payloads; "
                        "none surfaced as a parsed response header. No response-splitting indicator "
                        "found.",
                        Severity.INFO, "", {"params_tested": len(injectors), "confidence": "high"})]
    logger.info(f"crlf_detect: {len(findings)} response-splitting indicator(s)")
    return findings
