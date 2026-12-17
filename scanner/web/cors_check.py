"""
cors_check — detects CORS misconfigurations that allow cross-origin credential theft.

Sends probes with crafted Origin headers and inspects Access-Control-Allow-Origin
and Access-Control-Allow-Credentials to identify reflected-origin and wildcard issues.

When a reflected origin is seen, a single bounded confirmation probe with a *distinct* attacker-style
origin reproduces the reflection: a server that echoes that distinct origin too is reflecting arbitrary
origins (the exploitable shape), which both marks the finding ``verified`` and, for a reflected origin
that returns ``Allow-Credentials: true`` on reproduction, escalates the no-credentials reflection from
MEDIUM to HIGH. This keeps the credentialed-reflection finding low false-positive — two requests, and a
flag only when the misconfiguration reproduces.

A reflected ACAO served without ``Vary: Origin`` is additionally flagged (LOW): such a response can be
cached by a shared/CDN cache keyed on the URL alone and replayed to a different origin, making the
reflected-origin policy exploitable through the cache.

A single cross-origin preflight (OPTIONS) is also sent: an over-permissive ``Access-Control-Allow-Methods``
(wildcard or state-changing PUT/DELETE/PATCH) or wildcard ``Access-Control-Allow-Headers`` is flagged
LOW, or MEDIUM when the preflight reflects the attacker origin with credentials.
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "cors_check"

_EVIL_ORIGIN = "https://evil.example.com"

# A second, deliberately distinct attacker-style origin used only to *confirm* a reflected-origin
# finding. A server that echoes this one too is reflecting arbitrary origins (the exploitable shape);
# one that reflects the first probe but not this distinct one may just be matching a real allowlist
# entry that coincidentally equalled our probe — so reproduction separates a true misconfig from noise.
_CONFIRM_ORIGIN = "https://hades-cors-confirm.example.net"

# Additional probes: null origin (sandboxed iframe trick) and
# a subdomain-prefix bypass attempt against the target itself.
_EXTRA_ORIGINS = [
    "null",
    "https://evil.example.com",
]


def _probe(engine: ScanEngine, origin: str) -> httpx.Response | None:
    try:
        return engine.request("GET", engine.url, headers={"Origin": origin})
    except httpx.HTTPError as exc:
        logger.debug(f"cors_check: probe with Origin:{origin} failed: {exc}")
        return None


def _acao(resp: httpx.Response) -> str:
    return resp.headers.get("access-control-allow-origin", "").strip()


def _acac(resp: httpx.Response) -> bool:
    return resp.headers.get("access-control-allow-credentials", "").strip().lower() == "true"


_DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH"}

# A distinctive, non-standard request-header name. A server that returns it in Access-Control-Allow-
# Headers is reflecting the requested headers verbatim (rather than echoing a real allowlist entry),
# which — like Allow-Headers: * — lets an attacker page send arbitrary custom headers on a
# cross-origin request. Using a made-up name keeps this unambiguous and low-FP.
_PROBE_HEADER = "x-hades-cors-probe"


def _preflight(engine: ScanEngine) -> httpx.Response | None:
    """One bounded CORS preflight (OPTIONS) with an attacker origin requesting a state-changing method."""
    try:
        return engine.request("OPTIONS", engine.url, headers={
            "Origin": _EVIL_ORIGIN,
            "Access-Control-Request-Method": "DELETE",
            "Access-Control-Request-Headers": _PROBE_HEADER,
        })
    except httpx.HTTPError as exc:
        logger.debug(f"cors_check: preflight OPTIONS failed: {exc}")
        return None


def _check_preflight(engine: ScanEngine) -> Finding | None:
    """Flag an over-permissive CORS preflight: wildcard/state-changing Allow-Methods or wildcard
    Allow-Headers returned for a cross-origin OPTIONS. Detection-only, a single OPTIONS request."""
    resp = _preflight(engine)
    if resp is None:
        return None
    acao = _acao(resp)
    if not acao:                      # the preflight was not answered with CORS → nothing to flag
        return None

    methods_raw = resp.headers.get("access-control-allow-methods", "")
    headers_raw = resp.headers.get("access-control-allow-headers", "")
    creds = _acac(resp)
    reflected = acao in (_EVIL_ORIGIN, "*")
    methods = {t.strip().upper() for t in methods_raw.split(",") if t.strip()}

    issues: list[str] = []
    if methods_raw.strip() == "*" or "*" in methods:
        issues.append("Access-Control-Allow-Methods: * (every method)")
    else:
        dangerous = sorted(_DANGEROUS_METHODS & methods)
        if dangerous:
            issues.append("state-changing methods allowed cross-origin: " + ", ".join(dangerous))
    if headers_raw.strip() == "*":
        issues.append("Access-Control-Allow-Headers: * (any request header)")
    elif _PROBE_HEADER in {t.strip().lower() for t in headers_raw.split(",")}:
        # The server echoed our made-up requested header back into Allow-Headers → it reflects the
        # requested headers verbatim, so an attacker can get any custom header allowed cross-origin.
        issues.append(
            f"Access-Control-Allow-Headers reflects the requested header verbatim ('{_PROBE_HEADER}')")
    if not issues:
        return None

    # Over-permissive methods/headers are a hygiene gap (LOW); they become directly meaningful when the
    # preflight also reflects the attacker origin WITH credentials — a credentialed cross-origin
    # state-changing request would then be permitted — so nudge to MEDIUM there.
    severity = Severity.MEDIUM if (creds and reflected) else Severity.LOW
    return Finding(
        module=MODULE,
        title="CORS: Over-Permissive Preflight Response",
        description=(
            f"A cross-origin preflight (OPTIONS) from '{_EVIL_ORIGIN}' was answered with "
            f"Access-Control-Allow-Origin '{acao}' and an over-permissive policy: {'; '.join(issues)}. "
            + ("Combined with Allow-Credentials: true and a reflected origin, an attacker page could make "
               "credentialed cross-origin state-changing requests. " if (creds and reflected) else "")
            + "An over-broad preflight widens what a cross-origin caller may do beyond simple requests."
        ),
        severity=severity,
        recommendation=(
            "Return only the methods and headers the endpoint actually needs in the preflight response "
            "(never '*' alongside credentials), and restrict Access-Control-Allow-Origin to an allowlist."
        ),
        raw={"acao": acao, "acac": creds, "allow_methods": methods_raw, "allow_headers": headers_raw,
             "issues": issues, "confidence": "high",
             "evidence": ev.from_response(
                 resp, indicator=f"OPTIONS preflight → ACAO: {acao}, "
                 f"Allow-Methods: '{methods_raw or '(none)'}', Allow-Headers: '{headers_raw or '(none)'}'")},
    )


def _vary_has_origin(resp: httpx.Response) -> bool:
    """True when the response's Vary header lists 'Origin' (case-insensitive, comma-separated)."""
    vary = resp.headers.get("vary", "")
    return any(tok.strip().lower() == "origin" for tok in vary.split(","))


def _subdomain_bypass_origin(target_url: str) -> str:
    """Return a crafted origin that prepends 'evil.' to the target host."""
    parsed = urlparse(target_url)
    return f"{parsed.scheme}://evil.{parsed.netloc}"


def _suffix_bypass_origin(target_url: str) -> str:
    """Attacker domain that CONTAINS the target host as a prefix (e.g. example.com.evil.example).
    Catches an allowlist that naively does `origin.startswith(host)` or `host in origin`."""
    parsed = urlparse(target_url)
    return f"{parsed.scheme}://{parsed.netloc}.evil.example"


def _prefix_bypass_origin(target_url: str) -> str:
    """Attacker domain that ENDS WITH the target host without a dot boundary
    (e.g. notexample.com). Catches an allowlist that does `origin.endswith(host)`."""
    parsed = urlparse(target_url)
    return f"{parsed.scheme}://not{parsed.netloc}"


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []
    reported: set[str] = set()   # deduplicate findings across probes
    _confirm_cache: dict[str, tuple[bool, bool]] = {}   # one extra probe at most, memoised

    def _add(finding: Finding) -> None:
        key = finding.title
        if key not in reported:
            reported.add(key)
            findings.append(finding)

    def _confirm_reflection(first_origin: str) -> tuple[bool, bool]:
        """Second bounded probe with a DISTINCT attacker origin confirming the server reflects *any*
        origin. Returns (reproduced, allow_credentials_on_second). Memoised to one extra request."""
        if "r" not in _confirm_cache:
            second = _CONFIRM_ORIGIN if first_origin != _CONFIRM_ORIGIN else _EVIL_ORIGIN
            resp2 = _probe(engine, second)
            _confirm_cache["r"] = ((_acao(resp2) == second, _acac(resp2)) if resp2 is not None
                                   else (False, False))
        return _confirm_cache["r"]

    origins_to_test = [
        _EVIL_ORIGIN,
        "null",
        _subdomain_bypass_origin(engine.url),
        _suffix_bypass_origin(engine.url),
        _prefix_bypass_origin(engine.url),
    ]

    for origin in origins_to_test:
        resp = _probe(engine, origin)
        if resp is None:
            continue

        acao = _acao(resp)
        credentials = _acac(resp)

        if not acao:
            continue

        # ----------------------------------------------------------------
        # Case 1: wildcard + credentials — impossible per spec, but some
        #         servers do it anyway, meaning they ignore the spec check
        # ----------------------------------------------------------------
        if acao == "*" and credentials:
            _add(Finding(
                module=MODULE,
                title="CORS: Wildcard Origin with Allow-Credentials",
                description=(
                    "Server responds with 'Access-Control-Allow-Origin: *' and "
                    "'Access-Control-Allow-Credentials: true'. Browsers block this per spec, "
                    "but some non-browser clients (mobile apps, Electron) will honour it, "
                    "allowing any origin to make credentialed cross-origin requests."
                ),
                severity=Severity.CRITICAL,
                recommendation=(
                    "Never combine a wildcard ACAO with Allow-Credentials: true. "
                    "Maintain an explicit allowlist of trusted origins."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "evidence": ev.from_response(
                         resp, indicator=f"sent Origin: {origin} → ACAO: {acao or '(none)'}, "
                         f"ACAC: {str(credentials).lower()}")},
            ))

        # ----------------------------------------------------------------
        # Case 2: reflected arbitrary origin + credentials → exploitable CSRF/data theft
        # ----------------------------------------------------------------
        elif acao == origin and origin != "null" and credentials:
            reproduced, acac2 = _confirm_reflection(origin)
            verified = reproduced and acac2
            _add(Finding(
                module=MODULE,
                title="CORS: Arbitrary Origin Reflected with Allow-Credentials",
                description=(
                    f"Server reflects the attacker-controlled Origin '{origin}' back in "
                    "Access-Control-Allow-Origin and also sets Allow-Credentials: true. "
                    "Any website can make authenticated cross-origin requests and read the response, "
                    "enabling session hijacking and data exfiltration."
                    + (" Confirmed: a second, distinct attacker origin was reflected with "
                       "Allow-Credentials: true, so the server reflects arbitrary origins."
                       if verified else
                       " (Single-probe observation — a distinct second origin did not reproduce the "
                       "reflection, so this may be a specific allowlist match rather than blanket "
                       "reflection.)")
                ),
                severity=Severity.CRITICAL,
                recommendation=(
                    "Validate the Origin header against an explicit allowlist of trusted origins. "
                    "Never echo back an arbitrary Origin value."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "reproduced": reproduced, "verified": verified,
                     "verification": ("a distinct second attacker origin was also reflected with "
                                      "Allow-Credentials: true" if verified else
                                      "distinct second origin not reproduced (single-probe reflection)"),
                     "evidence": ev.from_response(
                         resp, indicator=f"sent Origin: {origin} → ACAO: {acao or '(none)'}, "
                         f"ACAC: {str(credentials).lower()}")},
            ))

        # ----------------------------------------------------------------
        # Case 3: reflected arbitrary origin, no credentials — still a risk
        # ----------------------------------------------------------------
        elif acao == origin and origin != "null":
            reproduced, acac2 = _confirm_reflection(origin)
            # Exploitable shape = blanket reflection + credentials. If the distinct second probe both
            # reproduces the reflection AND returns Allow-Credentials: true, the first response merely
            # omitted credentials for this path → escalate MEDIUM → HIGH. Otherwise stay MEDIUM.
            escalate = reproduced and acac2
            _add(Finding(
                module=MODULE,
                title="CORS: Arbitrary Origin Reflected (No Credentials)",
                description=(
                    f"Server reflects the attacker-controlled Origin '{origin}' in "
                    "Access-Control-Allow-Origin. Without Allow-Credentials the impact is limited "
                    "to reading non-authenticated cross-origin responses, but this still violates "
                    "the same-origin policy and may expose API data."
                    + (" Escalated: a distinct second attacker origin was reflected WITH "
                       "Allow-Credentials: true, so the endpoint can expose authenticated data."
                       if escalate else
                       (" Confirmed by a distinct second reflected origin (blanket reflection)."
                        if reproduced else
                        " (Single-probe observation; a distinct second origin did not reproduce it.)"))
                ),
                severity=Severity.HIGH if escalate else Severity.MEDIUM,
                recommendation=(
                    "Validate the Origin header against an allowlist. "
                    "Do not dynamically reflect arbitrary origin values."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "reproduced": reproduced, "verified": reproduced,
                     "verification": ("distinct second attacker origin reflected with credentials"
                                      if escalate else
                                      ("distinct second attacker origin also reflected"
                                       if reproduced else
                                       "distinct second origin not reproduced (single-probe reflection)")),
                     "evidence": ev.from_response(
                         resp, indicator=f"sent Origin: {origin} → ACAO: {acao or '(none)'}, "
                         f"ACAC: {str(credentials).lower()}")},
            ))

        # ----------------------------------------------------------------
        # Case 4: null origin reflected — sandboxed iframe / file:// bypass
        # ----------------------------------------------------------------
        elif acao == "null" and origin == "null":
            _add(Finding(
                module=MODULE,
                title="CORS: Null Origin Allowed",
                description=(
                    "Server permits 'Origin: null', which can be sent by sandboxed iframes, "
                    "local file:// pages, and data: URIs. An attacker can use a sandboxed iframe "
                    "to issue credentialed cross-origin requests if Allow-Credentials is also set."
                ),
                severity=Severity.HIGH if credentials else Severity.MEDIUM,
                recommendation=(
                    "Remove 'null' from the CORS allowlist. "
                    "Only explicitly trusted HTTPS origins should be permitted."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "evidence": ev.from_response(
                         resp, indicator=f"sent Origin: {origin} → ACAO: {acao or '(none)'}, "
                         f"ACAC: {str(credentials).lower()}")},
            ))

        # ----------------------------------------------------------------
        # Case 5: wildcard origin, no credentials
        # ----------------------------------------------------------------
        elif acao == "*":
            _add(Finding(
                module=MODULE,
                title="CORS: Wildcard Origin (Access-Control-Allow-Origin: *)",
                description=(
                    "Server sets 'Access-Control-Allow-Origin: *'. Without Allow-Credentials this is the "
                    "intended, safe configuration for public, read-only resources (CDNs, fonts, open APIs) "
                    "and cannot expose authenticated data — browsers refuse to send cookies. It is only "
                    "worth tightening if this specific endpoint serves per-user data."
                ),
                severity=Severity.LOW,
                recommendation=(
                    "No action needed for genuinely public resources. If THIS endpoint returns "
                    "authenticated/per-user data, replace the wildcard with an explicit allowlist of "
                    "trusted origins."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "evidence": ev.from_response(
                         resp, indicator=f"sent Origin: {origin} → ACAO: {acao or '(none)'}, "
                         f"ACAC: {str(credentials).lower()}")},
            ))

        # Cacheable CORS: a *dynamically reflected* ACAO served without 'Vary: Origin' can be stored by
        # a shared/CDN cache keyed on the URL alone and then replayed to a DIFFERENT origin — turning a
        # per-origin ACL into a cross-origin leak, and amplifying any reflected-origin misconfig above.
        # Reads a header already fetched (no extra request) and fires only when the origin was reflected.
        if acao == origin and origin != "null" and not _vary_has_origin(resp):
            _add(Finding(
                module=MODULE,
                title="CORS: Reflected Origin Cacheable Without 'Vary: Origin'",
                description=(
                    f"The server reflected the Origin '{origin}' into Access-Control-Allow-Origin but "
                    "did not send 'Vary: Origin'. A shared or CDN cache keyed on the URL alone can store "
                    "this per-origin response and replay it to another origin, so a victim may receive an "
                    "ACAO minted for the attacker's origin (or vice-versa). This makes a reflected-origin "
                    "CORS policy exploitable even where the application itself checks the Origin."
                ),
                severity=Severity.LOW,
                recommendation=(
                    "Always send 'Vary: Origin' on any response whose Access-Control-Allow-Origin depends "
                    "on the request Origin, and mark credentialed CORS responses non-cacheable "
                    "('Cache-Control: no-store' / 'private'). Better still, use an explicit allowlist."
                ),
                raw={"acao": acao, "acac": credentials, "probe_origin": origin,
                     "vary": resp.headers.get("vary", ""), "confidence": "high",
                     "evidence": ev.from_response(
                         resp, indicator=f"reflected Origin {origin} with Vary: "
                         f"'{resp.headers.get('vary', '(absent)')}'")},
            ))

    # Preflight (OPTIONS) over-permissiveness — a surface the GET probes above do not cover.
    preflight = _check_preflight(engine)
    if preflight is not None:
        _add(preflight)

    if not findings:
        findings.append(Finding(
            module=MODULE,
            title="CORS: No Misconfiguration Detected",
            description="CORS probes with crafted Origin headers did not reveal a misconfiguration.",
            severity=Severity.INFO,
            recommendation="",
            raw={"probes": origins_to_test},
        ))

    return findings
