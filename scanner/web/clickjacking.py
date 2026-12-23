"""
clickjacking — determines whether the page can be framed and how exploitable that is.

headers_check reports the presence of X-Frame-Options / CSP; this module renders a
concrete clickjacking verdict: it combines both headers into a single "framable?" answer
and weights severity by whether the page contains interactive elements worth hijacking
(a login form, password field, or other forms). Framable + sensitive form → High;
framable with forms → Medium; framable but static → Low; protected → Info.

It also recognises an X-Frame-Options value that modern browsers ignore — ``ALLOW-FROM`` (removed
from Chrome/Firefox) or any malformed directive — so a page relying on one is correctly reported as
framable with the misleading header called out, rather than as having "no header".

Likewise, a CSP delivered through an HTML ``<meta http-equiv="Content-Security-Policy">`` tag cannot
carry ``frame-ancestors`` — the directive is ignored in a meta policy per the CSP spec — so a site
whose *only* framing control is a meta-tag ``frame-ancestors`` has no clickjacking protection at all.
When the HTTP header provides no effective framing control but a meta CSP's ``frame-ancestors`` is the
apparent defence, that is called out explicitly rather than reported as a plain "no header" case.
"""
from __future__ import annotations

import re

import httpx
from loguru import logger

from scanner.csp import parse_policies
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "clickjacking"

_PASSWORD = re.compile(r"""type\s*=\s*['"]?password\b""", re.IGNORECASE)

# <meta http-equiv="Content-Security-Policy" content="..."> — attribute order varies, so match the tag
# then pull the two attributes out of it independently.
_META_TAG = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_HTTP_EQUIV = re.compile(
    r"""http-equiv\s*=\s*('|"|)\s*content-security-policy\s*\1""", re.IGNORECASE
)
_META_CONTENT = re.compile(r"""content\s*=\s*('|")(?P<val>.*?)\1""", re.IGNORECASE | re.DOTALL)

# The only two X-Frame-Options values honoured by modern browsers. ``ALLOW-FROM <uri>`` was removed
# (Chrome never implemented it; Firefox dropped it), and any other/malformed value is simply ignored —
# so a page relying on one of those has NO framing protection even though an XFO header is present.
_XFO_EFFECTIVE = ("deny", "sameorigin")


def _xfo_ineffective_reason(xfo_raw: str) -> str | None:
    """If an X-Frame-Options header is present but browsers ignore it, return a short why; else None."""
    val = xfo_raw.strip()
    if not val:
        return None
    low = val.lower()
    if _xfo_blocks(val):
        return None
    if low.startswith("allow-from"):
        return ("'ALLOW-FROM' is obsolete — Chrome never supported it and Firefox removed it, so modern "
                "browsers ignore this header entirely")
    return "this value is not a valid X-Frame-Options directive, so browsers ignore it"


def _xfo_blocks(xfo_raw: str) -> bool:
    """True when browsers refuse to frame the page because of this X-Frame-Options value.

    The header is often sent twice (by the application and by the web server). Repeated values count
    once; when they contradict each other, browsers refuse framing altogether.
    """
    values = {v.strip().lower() for v in xfo_raw.split(",")}
    return bool(values & set(_XFO_EFFECTIVE))


def _frame_ancestors(csp: str) -> list[str] | None:
    """The frame-ancestors list that decides, or None when no policy has the directive.

    With several policies a page is protected as soon as one of them is restrictive.
    """
    lists = [p["frame-ancestors"] for p in parse_policies(csp) if "frame-ancestors" in p]
    return next((fa for fa in lists if _fa_protects(fa)), lists[0] if lists else None)


def _fa_protects(fa: list[str]) -> bool:
    """True when a frame-ancestors source list would actually restrict framing.

    'none' or an empty list blocks all framing; a concrete allowlist ('self' / explicit hosts)
    protects — but a scheme-wide ('https:') or wildcard ('*', '*.x') source lets arbitrary origins
    frame the page, which is NOT protection.
    """
    return not any(tok.endswith(":") or "*" in tok for tok in fa)


def _meta_csp_frame_ancestors(body: str) -> list[str] | None:
    """Return the frame-ancestors tokens of the first meta-tag CSP that declares one, else None.

    A ``frame-ancestors`` directive in a ``<meta http-equiv="Content-Security-Policy">`` tag is
    ignored by browsers (the directive is not supported in a meta-delivered policy), so finding one
    here means the site's apparent framing defence is ineffective.
    """
    for tag in _META_TAG.findall(body):
        if not _HTTP_EQUIV.search(tag):
            continue
        content = _META_CONTENT.search(tag)
        if not content:
            continue
        fa = _frame_ancestors(content.group("val"))
        if fa is not None:
            return fa
    return None


def _is_protected(headers: httpx.Headers) -> tuple[bool, str]:
    """Return (protected, reason). A frame-ancestors directive replaces X-Frame-Options entirely:
    ``X-Frame-Options: DENY`` next to ``frame-ancestors *`` leaves the page framable."""
    fa = _frame_ancestors(headers.get("content-security-policy", ""))
    if fa is not None:
        return _fa_protects(fa), f"CSP frame-ancestors {' '.join(fa) or '(empty list)'}"
    xfo = headers.get("x-frame-options", "").strip()
    return _xfo_blocks(xfo), f"X-Frame-Options: {xfo.upper()}"


def run(engine: ScanEngine) -> list[Finding]:
    try:
        resp = engine.get()
    except httpx.HTTPError as exc:
        logger.warning(f"clickjacking: request failed: {exc}")
        return []

    protected, reason = _is_protected(resp.headers)
    if protected:
        return [Finding(
            module=MODULE, title="Clickjacking: Protected",
            description=f"The page cannot be framed by other origins ({reason}).",
            severity=Severity.INFO, recommendation="",
            raw={"protected": True, "reason": reason, "confidence": "high"},
        )]

    body = resp.text.lower()
    has_password = bool(_PASSWORD.search(body))
    has_form = "<form" in body

    xfo_raw = resp.headers.get("x-frame-options", "").strip()
    fa = _frame_ancestors(resp.headers.get("content-security-policy", ""))
    ineffective = _xfo_ineffective_reason(xfo_raw)

    # A meta-tag CSP frame-ancestors is ineffective (ignored in a meta policy), so flag it only when
    # it is the *apparent* framing defence: no effective header XFO/CSP backs it up and it would have
    # been protective had it been sent as a response header.
    meta_list = _meta_csp_frame_ancestors(resp.text)
    meta_fa = meta_list or []
    meta_fa_ineffective = fa is None and meta_list is not None and _fa_protects(meta_fa)
    overridden = _xfo_blocks(xfo_raw)       # it would block framing, had the CSP not replaced it

    if ineffective:
        xfo_evidence = f"X-Frame-Options: {xfo_raw} — IGNORED ({ineffective})"
    elif overridden:
        xfo_evidence = f"X-Frame-Options: {xfo_raw} — IGNORED (the CSP has a frame-ancestors directive)"
    else:
        xfo_evidence = "X-Frame-Options header absent"
    evidence = [
        xfo_evidence,
        (f"CSP frame-ancestors: {' '.join(fa)}" if fa else "CSP frame-ancestors directive absent"),
        f"interactive targets — password field: {has_password}, form: {has_form}",
    ]
    if meta_fa_ineffective:
        evidence.append(
            f"meta-tag CSP frame-ancestors: {' '.join(meta_fa)} — IGNORED "
            "(frame-ancestors is not supported in a <meta> CSP)"
        )

    if has_password:
        severity = Severity.HIGH
        impact = ("The page contains a password/login form, so a framing attack could trick users "
                  "into submitting credentials or performing authenticated actions.")
    elif has_form:
        severity = Severity.MEDIUM
        impact = ("The page contains interactive forms that an attacker could overlay to hijack "
                  "user clicks (UI redress).")
    else:
        severity = Severity.LOW
        impact = "The page is framable; impact is limited as no interactive forms were detected."

    if ineffective:
        framing_cause = (f"An X-Frame-Options header is present ('{xfo_raw}') but {ineffective}, and no "
                         "restrictive CSP frame-ancestors directive backs it up, so the page can be "
                         "embedded in an attacker-controlled <iframe> despite the apparent protection.")
    elif overridden:
        framing_cause = (f"X-Frame-Options is set to '{xfo_raw}', but the CSP directive 'frame-ancestors "
                         f"{' '.join(fa or [])}' replaces it in browsers and allows other sites, so the page "
                         "can be embedded in an attacker-controlled <iframe> despite the apparent protection.")
    elif meta_fa_ineffective:
        framing_cause = (
            "The only framing control is a CSP 'frame-ancestors' directive delivered in an HTML "
            f"<meta> tag ('{' '.join(meta_fa)}'), which browsers ignore — 'frame-ancestors' is not "
            "supported in a meta-delivered policy and must be sent as a response header. No effective "
            "X-Frame-Options or header CSP backs it up, so the page can be embedded in an "
            "attacker-controlled <iframe> despite the apparent protection.")
    else:
        framing_cause = ("Neither X-Frame-Options nor a restrictive CSP frame-ancestors directive is "
                         "set, so the page can be embedded in an attacker-controlled <iframe>.")

    if meta_fa_ineffective:
        recommendation = ("Move the 'frame-ancestors' directive out of the <meta> tag and into a "
                          "'Content-Security-Policy' response header (and/or add 'X-Frame-Options: "
                          "DENY'/SAMEORIGIN) — 'frame-ancestors' has no effect in a meta-delivered CSP.")
    elif overridden:
        recommendation = ("Restrict the CSP directive to 'frame-ancestors 'none'' (or 'self' and the exact "
                          "sites allowed to embed the page), or remove it to let X-Frame-Options apply.")
    else:
        recommendation = ("Add 'X-Frame-Options: DENY' (or SAMEORIGIN) and a "
                          "'Content-Security-Policy: frame-ancestors 'none'' directive. Do not rely on "
                          "'X-Frame-Options: ALLOW-FROM' — modern browsers ignore it; use CSP "
                          "frame-ancestors to allow specific origins.")

    return [Finding(
        module=MODULE,
        title="Clickjacking: Page Is Framable",
        description=f"{framing_cause} {impact}",
        severity=severity,
        recommendation=recommendation,
        raw={"protected": False, "has_password": has_password, "has_form": has_form,
             "xfo_ineffective": ineffective is not None, "xfo_overridden": overridden,
             "meta_frame_ancestors_ineffective": meta_fa_ineffective,
             "meta_frame_ancestors": " ".join(meta_fa) if meta_fa_ineffective else None,
             "xfo_value": xfo_raw or None, "confidence": "high", "evidence": evidence},
    )]
