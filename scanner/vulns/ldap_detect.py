"""
ldap_detect — LDAP injection detection (WSTG-INPV-06, CWE-90).

Applications that build an LDAP search filter by concatenating user input
(``(uid=$user)`` for a directory-backed login or people search) let an attacker inject filter
metacharacters (``*``, ``(``, ``)``, ``&``, ``|``) to broaden the filter, bypass authentication,
or enumerate the directory. Hades detects — never exfiltrates — with two techniques:

  1. Error-based — inject an unbalanced filter metacharacter and match an LDAP engine error
                   signature that the clean baseline (and a benign control) did not produce.
                   HIGH, verified from the proof.
  2. Wildcard-divergence indicator — a bare ``*`` (an LDAP "match everything" wildcard) that
                   produces a response reproducibly different from a benign non-matching control
                   suggests the input is interpreted as an LDAP filter, not a literal string.
                   MEDIUM, reported as an unverified *indicator* (a plain text search also treats
                   ``*`` specially), to be confirmed with a dedicated tool on an authorised target.

Detection-only, with ``sqli_detect``'s false-positive discipline (baseline + control + reproduce
guards, WAF-block rejection, page-stability check). Active probing is skipped in safe mode.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import (
    InputPoint,
    get,
    inject_param,
    param_urls,
    select_points,
    similar,
)

MODULE = "ldap_detect"

# Breaking payloads for the error stage: an unbalanced LDAP filter metacharacter. A concatenated
# filter such as ``(uid=$v)`` becomes syntactically invalid, so the directory API raises.
_ERROR_PAYLOADS: list[tuple[str, str]] = [
    ("open_paren",  "("),
    ("close_paren", ")"),
    ("star_paren",  "*)("),
    ("ampersand",   ")(&"),
    ("pipe",        ")(|"),
    ("authbypass",  "*)(uid=*))(|(uid=*"),
]

_WILDCARD = "*"
_NOMATCH = "hades9271nomatch"       # a value no directory entry will carry

# LDAP engine / library error signatures. Each is distinctive to a directory API's output so it does
# not fire on prose; keyed by the runtime it names.
_ERROR_RE = [(re.compile(p, re.IGNORECASE), label) for p, label in [
    # Java JNDI / javax.naming — the most common enterprise LDAP stack.
    (r"javax\.naming\.(?:directory\.)?(?:invalidsearchfilterexception|namingexception)", "Java/JNDI"),
    (r"com\.sun\.jndi\.ldap|ldapctx",                                        "Java/JNDI"),
    # OpenLDAP / libldap (PHP ldap_*, C).
    (r"ldap_search(?:_[a-z]+)?\(\): |ldap_bind\(\): ",                       "PHP/libldap"),
    (r"(?:bad|invalid) search filter|filter error|error number: 0x",        "OpenLDAP"),
    # Generic protocol/result messages distinctive enough to be safe.
    (r"ldap: error code \d+|ldaperror|protocol error.*ldap",                 "Generic LDAP"),
    (r"invalid dn syntax|supplied argument is not a valid ldap",             "Generic LDAP"),
    # .NET System.DirectoryServices.
    (r"system\.directoryservices\.|directoryservicescomexception",          ".NET DirectoryServices"),
]]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _detect_error(text: str) -> str | None:
    for pattern, label in _ERROR_RE:
        if pattern.search(text):
            return label
    return None


_VERIFY_NOTE = {
    "error-based": "LDAP engine error signature introduced by our payload (absent in baseline)",
}


def _evidence(param: str, payload: str, resp: httpx.Response | None = None,
              indicator: str = "") -> list[str]:
    lines = [f"injected into URL parameter '{param}': {ev.note(payload)[:80]}"]
    if resp is not None:
        lines += ev.from_response(resp, indicator=indicator)
    elif indicator:
        lines.append(f"matched: {ev.note(indicator)}")
    return lines


def _error_finding(url: str, param: str, payload: str, engine_name: str,
                   evidence: list[str]) -> Finding:
    return Finding(
        module=MODULE,
        title=f"LDAP Injection (error-based): {InputPoint(param, url).title} ({engine_name})",
        description=(f"The '{param}' parameter of {url} is injectable into an LDAP search filter: "
                     f"user input reaches an LDAP query unsanitised. Confirmed by error-based "
                     f"detection against a {engine_name} directory API with the payload {payload!r} "
                     f"— {_VERIFY_NOTE['error-based']}. Impact: LDAP filters carry no access "
                     "control, so an attacker can broaden the filter with ``*`` and ``)(|`` to "
                     "bypass a directory-backed login, enumerate every user, or read attributes "
                     "(password hashes, group membership) they should not see. The clickable proof "
                     "link replays the exact injected request."),
        severity=Severity.HIGH,
        recommendation=("Never build an LDAP filter by concatenating user input. Escape every "
                        "user-supplied value per RFC 4515 (``\\2a`` for ``*``, ``\\28``/``\\29`` for "
                        "parentheses, ``\\5c`` for backslash) using the platform's LDAP encoding "
                        "helper, or use a parameterised directory API. As defence in depth, "
                        "allowlist the characters a username/search term may contain and keep LDAP "
                        "library errors out of HTTP responses."),
        raw={"url": url, "parameter": param, "technique": "error-based", "payload": payload,
             "engine": engine_name, "proof_url": inject_param(url, param, payload),
             "confidence": "high", "verified": True, "verification": _VERIFY_NOTE["error-based"],
             "evidence": evidence},
    )


def _wildcard_finding(url: str, param: str, evidence: list[str]) -> Finding:
    return Finding(
        module=MODULE,
        title=f"LDAP Injection Indicator (wildcard divergence): {InputPoint(param, url).title}",
        description=(f"A bare LDAP wildcard ('*') in the '{param}' parameter of {url} produced a "
                     "response reproducibly different from a benign non-matching control value. In "
                     "an LDAP-backed search an unescaped '*' matches every entry, so this divergence "
                     "is an indicator that the parameter reaches an LDAP filter unescaped (CWE-90). "
                     "This is a heuristic signal, not proof — a plain-text search feature can also "
                     "treat '*' specially — so it is reported unverified. Confirm on an authorised "
                     "target with a directory-aware payload or a dedicated tool."),
        severity=Severity.MEDIUM,
        recommendation=("Escape user input per RFC 4515 before it enters an LDAP filter ('*' → "
                        "'\\2a'), or use a parameterised directory API, so a '*' is treated as a "
                        "literal search term rather than a wildcard."),
        raw={"url": url, "parameter": param, "technique": "wildcard-divergence", "payload": _WILDCARD,
             "proof_url": inject_param(url, param, _WILDCARD), "confidence": "low",
             "verified": False, "verification": "unverified indicator (wildcard response divergence)",
             "evidence": evidence},
    )


# ---------------------------------------------------------------------------
# Per-parameter test (error → wildcard indicator)
# ---------------------------------------------------------------------------

def _test_param(engine: ScanEngine, url: str, param: str) -> Finding | None:
    base = get(engine, url)
    base_has_error = base is not None and _detect_error(base.text) is not None

    base2 = get(engine, url)
    page_stable = base is not None and base2 is not None and similar(base.text, base2.text)

    # 1. Error-based — the LDAP error must be INTRODUCED by a metacharacter, not by any odd input.
    # Guards: clean baseline error-free AND a benign control value must not trigger it either.
    control = get(engine, inject_param(url, param, "hades9271control"))
    control_has_error = control is not None and _detect_error(control.text) is not None
    if not base_has_error and not control_has_error:
        for _name, payload in _ERROR_PAYLOADS:
            resp = get(engine, inject_param(url, param, payload))
            if resp and (eng_name := _detect_error(resp.text)):
                return _error_finding(url, param, payload, eng_name,
                                      _evidence(param, payload, resp,
                                                f"{eng_name} LDAP error signature appeared for a "
                                                f"filter metacharacter but not for a benign control "
                                                f"value (absent in baseline)"))

    # 2. Wildcard-divergence indicator — only on a stable, non-block page. The '*' response must
    #    differ from a non-matching control AND reproduce, so a flaky page can't fake it.
    if base is not None and page_stable and not ev.is_block_page(base):
        r_star = get(engine, inject_param(url, param, _WILDCARD))
        r_none = get(engine, inject_param(url, param, _NOMATCH))
        if (r_star is not None and r_none is not None
                and not ev.is_block_page(r_star) and not ev.is_block_page(r_none)
                and not similar(r_star.text, r_none.text)):
            # Reproduce before trusting it.
            r_star2 = get(engine, inject_param(url, param, _WILDCARD))
            r_none2 = get(engine, inject_param(url, param, _NOMATCH))
            if (r_star2 is not None and r_none2 is not None
                    and similar(r_star.text, r_star2.text) and similar(r_none.text, r_none2.text)
                    and not similar(r_star2.text, r_none2.text)):
                return _wildcard_finding(
                    url, param,
                    _evidence(param, _WILDCARD, r_star,
                              f"wildcard '*' response ({len(r_star.text)}B) differs reproducibly "
                              f"from a non-matching control ({len(r_none.text)}B)"))
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    if engine.is_safe_mode():
        logger.info("ldap_detect: safe mode — skipping active injection")
        return [Finding(MODULE, "LDAP Injection Scan Skipped (Safe Mode)",
                        "Active LDAP probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    candidate_urls = param_urls(engine)
    if not candidate_urls:
        return [Finding(MODULE, "LDAP Injection: No Parametrised URLs Found",
                        "No URLs with query parameters were discovered to test.",
                        Severity.INFO, "", {"scanned_url": engine.url, "confidence": "high"})]

    work = [(point.url, point.name) for point in select_points(candidate_urls)[0]]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_test_param, engine, url, param): (url, param) for url, param in work}
        for future in as_completed(futures):
            result = future.result()
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "LDAP Injection: None Detected",
                        f"Tested {len(work)} parameter(s) with error-based and wildcard-divergence "
                        "techniques. No injection was detected.",
                        Severity.INFO, "", {"params_tested": len(work), "confidence": "high"})]
    return findings
