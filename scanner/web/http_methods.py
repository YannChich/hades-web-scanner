"""
http_methods — audits which HTTP methods are enabled, and VERIFIES the dangerous ones.

The naive approach ("the Allow header lists PUT, so PUT is dangerous") produces false
positives: an Allow header is declarative, and treating "any status that isn't 405" as
"method enabled" counts 200/403/redirects as exploitable. This module instead actively
proves the risk where it can do so safely:

  • PUT   → uploads a unique harmless file to a NEW random path, then GETs it back. Only a
            successful round-trip is a confirmed arbitrary-file-upload (Critical). Otherwise
            it is merely advertised (Low). The test file is deleted afterwards.
  • TRACE → sends a tagged TRACE and checks the response echoes it (confirmed XST, Medium).
  • DELETE → never tested (it would be destructive); reported as advertised-only (Medium,
            verify manually).
  • CONNECT/PATCH → advertised-only (Medium/Low).
  • WebDAV → an explicit `DAV:` compliance header (Medium) or WebDAV verbs in Allow (Low),
    read passively from the OPTIONS response; no WebDAV write is ever attempted. Behind
    `--exploit` only, a DAV-header advertisement is confirmed *live* with ONE read-only
    PROPFIND (Depth: 0) — a 207 Multi-Status upgrades it to High/verified. Never a write,
    never a recursive Depth: infinity listing.

Active write tests run only outside the 'passive' profile and outside safe mode, so the
module stays read-only when it is supposed to.
"""
from __future__ import annotations

import re
import uuid

import httpx
from loguru import logger

from scanner.engine import Finding, ScanEngine, Severity

MODULE = "http_methods"


def _parse_allow(headers: httpx.Headers) -> set[str]:
    raw = headers.get("allow", "") or headers.get("public", "")
    return {m.strip().upper() for m in raw.split(",") if m.strip()}


# WebDAV (RFC 4918) methods. Their presence — or an explicit `DAV:` compliance-class response header —
# means a WebDAV surface is exposed: a much larger attack surface (file write via PUT/MKCOL/COPY/MOVE,
# locking, property enumeration) that is frequently left unauthenticated or over-permissioned.
_WEBDAV_METHODS: frozenset[str] = frozenset({
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
    "VERSION-CONTROL", "REPORT", "CHECKOUT", "CHECKIN", "UNCHECKOUT",
    "MKWORKSPACE", "UPDATE", "LABEL", "MERGE", "BASELINE-CONTROL", "MKACTIVITY",
    "ORDERPATCH", "ACL", "SEARCH", "BIND", "UNBIND", "REBIND", "MKREDIRECTREF",
})


def _check_webdav(options: httpx.Response, advertised: set[str]) -> Finding | None:
    """Flag an exposed WebDAV surface from the already-fetched OPTIONS response.

    Detection-only and low-FP: an explicit ``DAV:`` response header (RFC 4918 §10.1) is an
    unambiguous WebDAV advertisement, and WebDAV verbs in the ``Allow`` header corroborate it. No
    extra request and no write is attempted — PUT upload stays behind `_verify_put` and its gates.
    """
    dav_header = options.headers.get("dav", "").strip()
    dav_methods = sorted(advertised & _WEBDAV_METHODS)
    if not dav_header and not dav_methods:
        return None

    evidence: list[str] = []
    if dav_header:
        evidence.append(f"response header 'DAV': {dav_header[:120]}")
    if dav_methods:
        evidence.append(f"WebDAV methods in Allow: {', '.join(dav_methods)}")

    # An explicit DAV compliance header is a confident, server-confirmed advertisement → MEDIUM.
    # WebDAV verbs advertised in Allow with no DAV header are weaker evidence (often declarative) → LOW.
    if dav_header:
        classes = f" (compliance class {dav_header})" if dav_header else ""
        return Finding(
            MODULE, "WebDAV Enabled",
            f"The server advertises WebDAV{classes} via the 'DAV' response header"
            + (f" and the Allow header lists WebDAV verbs ({', '.join(dav_methods)})." if dav_methods
               else ".")
            + " WebDAV adds file-management verbs (upload, copy, move, lock, property enumeration) that "
            "are frequently exposed unauthenticated or over-permissioned, markedly enlarging the "
            "attack surface.",
            Severity.MEDIUM,
            "Disable WebDAV unless it is required; if it is, enforce authentication and restrict it to "
            "the specific paths and users that need it.",
            {"webdav": True, "dav_header": dav_header, "methods": dav_methods,
             "confidence": "high", "evidence": evidence})
    return Finding(
        MODULE, "WebDAV Methods Advertised",
        f"The Allow header lists WebDAV method(s) ({', '.join(dav_methods)}) but the server sent no "
        "'DAV' compliance header. WebDAV may be partially enabled or the advertisement may be "
        "declarative; it is worth confirming whether these verbs are actually handled.",
        Severity.LOW,
        "Confirm whether WebDAV is intentionally enabled; if not, remove these methods. If it is, "
        "require authentication and limit the writable paths.",
        {"webdav": True, "dav_header": "", "methods": dav_methods,
         "confidence": "medium", "evidence": evidence})


# ---------------------------------------------------------------------------
# Active verification
# ---------------------------------------------------------------------------

def _verify_put(engine: ScanEngine) -> tuple[str, str]:
    """
    Attempt a safe upload to a NEW random path and read it back.
    Returns (verdict, detail): 'confirmed' | 'processed' | 'rejected' | 'error'.
    """
    marker = uuid.uuid4().hex
    path = f"/hades_put_{marker}.txt"
    body = f"hades-put-test-{marker}"
    target = engine.url.rstrip("/") + path
    try:
        put = engine.request("PUT", target, content=body)
    except httpx.HTTPError as exc:
        logger.debug(f"http_methods: PUT probe error: {exc}")
        return "error", ""

    if put.status_code in (401, 403, 405, 501):
        return "rejected", f"PUT returned {put.status_code}"

    # Try to retrieve the uploaded file to confirm the write landed.
    try:
        got = engine.request("GET", target)
        if got.status_code == 200 and marker in got.text:
            try:
                engine.request("DELETE", target)   # best-effort cleanup
            except httpx.HTTPError:
                pass
            return "confirmed", f"uploaded and retrieved {path}"
    except httpx.HTTPError:
        pass

    if put.status_code in (200, 201, 204):
        return "processed", f"PUT returned {put.status_code} but the file was not retrievable"
    return "rejected", f"PUT returned {put.status_code}"


def _method_rejected_on_probe(engine: ScanEngine, method: str) -> bool | None:
    """Probe *method* against a NEW random, non-existent path and report whether the server rejects it.

    This is non-destructive: the path does not exist, so a DELETE/PATCH cannot remove or alter any real
    resource. A ``405 Method Not Allowed`` / ``501 Not Implemented`` means the method is genuinely not
    handled — the ``Allow`` header merely advertised it declaratively — so the finding can be downgraded
    to "declarative only" instead of a false MEDIUM. Any other status means the method is at least
    routed (we never *upgrade* severity from this, only downgrade), so it is left as advertised.

    Returns True when clearly rejected (405/501), False when routed/accepted, None on a network error.
    """
    marker = uuid.uuid4().hex
    target = engine.url.rstrip("/") + f"/hades_{method.lower()}_{marker}"
    try:
        resp = engine.request(method, target, content=b"")
    except httpx.HTTPError as exc:
        logger.debug(f"http_methods: {method} probe error: {exc}")
        return None
    return resp.status_code in (405, 501)


# A read-only PROPFIND body: request a single DAV property (``resourcetype``) of the target resource
# only. ``Depth: 0`` scopes it to that one URL — never a recursive ``Depth: infinity`` listing — and
# PROPFIND reads properties, it never writes. This is a liveness check, not an enumeration.
_PROPFIND_BODY = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/></D:prop></D:propfind>'
)

# Count WebDAV ``<response>`` elements in a Multi-Status body. The DAV namespace prefix varies by
# server (``D:``, ``d:``, ``lp1:``, or none), so match an optional ``prefix:`` before ``response``.
# This is a plain opening-tag count with NO XML entity resolution — the scanner is never exposed to
# an XXE/entity-expansion payload hidden in the target's response, unlike an XML parser would be.
_DAV_RESPONSE_RE = re.compile(r"<\s*[A-Za-z0-9._-]*:?response(?=[\s/>])", re.IGNORECASE)


def _count_dav_responses(body: str) -> int:
    """Count ``<...:response>`` opening tags in a WebDAV Multi-Status body via a plain regex."""
    return len(_DAV_RESPONSE_RE.findall(body))


def _verify_webdav_propfind(engine: ScanEngine) -> tuple[str, int, int]:
    """Confirm a WebDAV surface is *live* with ONE bounded, read-only PROPFIND (``Depth: 0``).

    Returns (verdict, status, responses): ``confirmed`` on a ``207 Multi-Status`` (the server actually
    handles WebDAV property requests, not merely advertising the ``DAV`` header), ``unconfirmed`` on any
    other status, or ``error`` on a network failure. ``responses`` is the number of ``<response>``
    elements in a confirmed Multi-Status body (0 otherwise). Never writes, never recurses (``Depth: 0``
    only), so it is safe against the target's own resource — it reads one property of the single URL.
    """
    try:
        resp = engine.request(
            "PROPFIND", engine.url,
            headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
            content=_PROPFIND_BODY,
        )
    except httpx.HTTPError as exc:
        logger.debug(f"http_methods: PROPFIND probe error: {exc}")
        return "error", 0, 0
    if resp.status_code == 207:
        return "confirmed", 207, _count_dav_responses(resp.text)
    return "unconfirmed", resp.status_code, 0


def _verify_trace(engine: ScanEngine) -> str:
    """Return 'confirmed' (XST), 'blocked', 'inconclusive', or 'error'."""
    marker = uuid.uuid4().hex
    try:
        resp = engine.request("TRACE", engine.url, headers={"X-Hades-Trace": marker})
    except httpx.HTTPError as exc:
        logger.debug(f"http_methods: TRACE probe error: {exc}")
        return "error"
    if resp.status_code == 200 and marker in resp.text:
        return "confirmed"
    if resp.status_code in (405, 501):
        return "blocked"
    return "inconclusive"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    try:
        options = engine.request("OPTIONS", engine.url)
    except httpx.HTTPError as exc:
        logger.warning(f"http_methods: OPTIONS request failed: {exc}")
        return []

    advertised = _parse_allow(options.headers)
    active_ok = engine.profile != "passive" and not engine.is_safe_mode()
    findings: list[Finding] = []

    if advertised:
        findings.append(Finding(
            MODULE, "HTTP Methods Allowed",
            f"Server advertises the following methods (Allow header): {', '.join(sorted(advertised))}.",
            Severity.INFO, "",
            {"methods": sorted(advertised), "confidence": "high"}))

    # --- WebDAV surface (read-only; reads the DAV header + Allow already fetched) ---
    webdav = _check_webdav(options, advertised)
    if webdav is not None:
        # Gated active confirmation (--exploit): when a DAV compliance header was seen, send ONE
        # bounded, read-only PROPFIND (Depth: 0) and upgrade to `verified` only on a 207 Multi-Status.
        # Never a write, never Depth: infinity; skipped in passive/safe mode and without --exploit.
        dav_listing: Finding | None = None
        if webdav.raw.get("dav_header") and active_ok and getattr(engine, "exploit", False):
            verdict, status, responses = _verify_webdav_propfind(engine)
            if verdict == "confirmed":
                webdav.title = "WebDAV Enabled (PROPFIND Confirmed)"
                webdav.severity = Severity.HIGH
                webdav.verified = True
                webdav.verification = "read-only PROPFIND (Depth: 0) returned 207 Multi-Status"
                webdav.raw["propfind_verified"] = True
                webdav.raw["propfind_status"] = status
                webdav.raw["propfind_responses"] = responses
                webdav.raw["confidence"] = "high"
                webdav.raw.setdefault("evidence", []).append(
                    "sent a read-only PROPFIND with Depth: 0 → 207 Multi-Status "
                    "(WebDAV property handling is live, not just advertised)")
                # A Depth:0 PROPFIND should describe only the target resource (one <response>). When the
                # 207 body carries MULTIPLE <response> elements the server enumerated child resources
                # anyway — the WebDAV surface discloses a directory listing of the target path.
                if responses >= 2:
                    dav_listing = Finding(
                        MODULE, "WebDAV Directory Listing Disclosed",
                        f"The confirmed read-only PROPFIND (Depth: 0) returned a 207 Multi-Status body "
                        f"enumerating {responses} resources, not just the single target URL. The WebDAV "
                        "surface therefore discloses a directory listing of the target path, exposing "
                        "child file and folder names to any client that can reach the endpoint.",
                        Severity.LOW,
                        "Restrict WebDAV PROPFIND to authenticated users, or configure the server not to "
                        "enumerate collection members for unauthorised requests.",
                        {"webdav": True, "verified": True, "confidence": "high",
                         "propfind_responses": responses,
                         "evidence": [
                             f"PROPFIND Depth: 0 → 207 Multi-Status with {responses} <response> elements",
                             "a Depth: 0 request should describe only the target resource; the extra "
                             "entries are enumerated child resources (directory listing)"]})
            elif verdict == "unconfirmed":
                webdav.raw["propfind_verified"] = False
                webdav.raw["propfind_status"] = status
        findings.append(webdav)
        if dav_listing is not None:
            findings.append(dav_listing)

    # --- PUT: verify by actual upload (only when active testing is permitted) ---
    if active_ok:
        verdict, detail = _verify_put(engine)
        if verdict == "confirmed":
            findings.append(Finding(
                MODULE, "Arbitrary File Upload Confirmed via PUT",
                (f"A file was successfully uploaded and retrieved using the PUT method "
                 f"({detail}). An attacker can place arbitrary files (e.g. a web shell) on the server."),
                Severity.CRITICAL,
                "Disable PUT at the web server/proxy unless required; if WebDAV is needed, enforce "
                "authentication and restrict writable paths. Remove any uploaded test file.",
                {"method": "PUT", "verified": True, "confidence": "high",
                 "evidence": [f"PUT a unique file then GET it back: {detail}",
                              "round-trip succeeded → arbitrary file write confirmed"]}))
        elif verdict == "processed":
            findings.append(Finding(
                MODULE, "PUT Accepted but Upload Not Confirmed",
                (f"PUT was accepted ({detail}), but the file could not be read back — it may be handled "
                 "by the application rather than written to disk. Worth manual verification."),
                Severity.LOW,
                "Confirm whether PUT writes to the filesystem; restrict it if not required.",
                {"method": "PUT", "verified": False, "confidence": "medium"}))
        elif verdict == "rejected" and "PUT" in advertised:
            findings.append(Finding(
                MODULE, "PUT Advertised but Rejected on Test",
                "The Allow header lists PUT, but an upload attempt was rejected — likely declarative only.",
                Severity.LOW,
                "Remove PUT from the advertised methods if it is not used.",
                {"method": "PUT", "verified": False, "confidence": "high"}))
    elif "PUT" in advertised:
        findings.append(Finding(
            MODULE, "PUT Method Advertised (Not Actively Tested)",
            "The Allow header lists PUT. Active upload testing was skipped (passive/safe mode), so "
            "exploitability is unconfirmed.",
            Severity.LOW,
            "Verify whether PUT permits file upload; disable it if not required.",
            {"method": "PUT", "verified": False, "confidence": "low"}))

    # --- TRACE: verify echo (read-only, always allowed) ---
    trace = _verify_trace(engine)
    if trace == "confirmed":
        findings.append(Finding(
            MODULE, "TRACE Enabled — Cross-Site Tracing (XST)",
            "The server echoes requests back via TRACE, which historically enables stealing headers/"
            "cookies (XST). Impact is reduced by HttpOnly cookies and modern browsers, but it should be off.",
            Severity.MEDIUM,
            "Disable the TRACE method at the web server (e.g. Apache 'TraceEnable off').",
            {"method": "TRACE", "verified": True, "confidence": "high",
             "evidence": ["sent TRACE with a unique X-Hades-Trace header",
                          "the server echoed it back in the response body → XST confirmed"]}))
    elif "TRACE" in advertised:
        findings.append(Finding(
            MODULE, "TRACE Advertised", "The Allow header lists TRACE but it did not echo on test.",
            Severity.LOW, "Disable TRACE unless required.",
            {"method": "TRACE", "verified": False, "confidence": "medium"}))

    # --- DELETE: never tested destructively on a real path; a non-existent-path probe only confirms
    #     whether the method is routed at all (safe — nothing exists there to delete). ---
    if "DELETE" in advertised:
        rejected = _method_rejected_on_probe(engine, "DELETE") if active_ok else None
        if rejected:
            findings.append(Finding(
                MODULE, "DELETE Advertised but Rejected on Test",
                "The Allow header lists DELETE, but a probe against a non-existent path was rejected "
                "(405/501) — the method is advertised declaratively but not actually handled.",
                Severity.LOW, "Remove DELETE from the advertised methods if it is not used.",
                {"method": "DELETE", "verified": False, "confidence": "high"}))
        else:
            note = ("" if rejected is None else
                    " A probe against a non-existent path was routed (not 405/501), so the method is "
                    "handled by the server.")
            findings.append(Finding(
                MODULE, "DELETE Method Advertised",
                "The Allow header lists DELETE. A real deletion was NOT attempted (it would be "
                f"destructive).{note} If unauthenticated DELETE works, an attacker could remove "
                "server-side resources.",
                Severity.MEDIUM,
                "Restrict DELETE to authenticated, authorised users — or disable it. Verify manually on "
                "a disposable resource.",
                {"method": "DELETE", "verified": False, "confidence": "medium",
                 "probe_routed": rejected is False}))

    # --- CONNECT: advertised-only (no safe automated probe) ---
    if "CONNECT" in advertised:
        findings.append(Finding(
            MODULE, "CONNECT Method Advertised",
            "The Allow header lists CONNECT, which can be abused to tunnel traffic through the server "
            "if the server acts as an open proxy.",
            Severity.MEDIUM, "Disable CONNECT on the web server unless it is an intended proxy.",
            {"method": "CONNECT", "verified": False, "confidence": "medium"}))

    # --- PATCH: non-existent-path probe downgrades a declarative-only advertisement ---
    if "PATCH" in advertised:
        rejected = _method_rejected_on_probe(engine, "PATCH") if active_ok else None
        if rejected:
            findings.append(Finding(
                MODULE, "PATCH Advertised but Rejected on Test",
                "The Allow header lists PATCH, but a probe against a non-existent path was rejected "
                "(405/501) — advertised declaratively, not actually handled.",
                Severity.INFO, "Remove PATCH from the advertised methods if it is not used.",
                {"method": "PATCH", "verified": False, "confidence": "high"}))
        else:
            findings.append(Finding(
                MODULE, "PATCH Method Advertised",
                "The Allow header lists PATCH (partial resource modification). Ensure it is authenticated.",
                Severity.LOW, "Confirm PATCH is intentional and access-controlled.",
                {"method": "PATCH", "verified": False, "confidence": "medium",
                 "probe_routed": rejected is False}))

    if not findings:
        findings.append(Finding(
            MODULE, "HTTP Methods: No Dangerous Methods Found",
            f"OPTIONS returned HTTP {options.status_code}; no dangerous methods were advertised or confirmed.",
            Severity.INFO, "", {"options_status": options.status_code, "confidence": "high"}))
    return findings
