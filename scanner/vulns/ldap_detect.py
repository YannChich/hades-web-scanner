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

Both run over every injectable input the crawl found — URL query parameters **and** the
state-changing forms (a directory-backed login is the classic LDAP sink) — through the shared
``iter_injectors`` plumbing, which refreshes CSRF/framework tokens before each form submit and
never sends a real credential beyond the probe value.

Detection-only, with ``sqli_detect``'s false-positive discipline (baseline + control + reproduce
guards, WAF-block rejection, page-stability check). Active probing is skipped in safe mode.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import (
    Injector,
    evidence,
    is_safe_mode,
    iter_injectors,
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


def _proof_hint(proof_url: str | None) -> str:
    return (" The clickable proof link replays the exact injected request." if proof_url
            else " The payload above reproduces the injection against this input.")


def _error_finding(inj: Injector, payload: str, engine_name: str,
                   evidence_lines: list[str]) -> Finding:
    proof_url = inj.proof(payload) if inj.proof else None
    return Finding(
        module=MODULE,
        title=f"LDAP Injection (error-based): {inj.title} ({engine_name})",
        description=(f"Input to {inj.label} is injectable into an LDAP search filter: "
                     f"user input reaches an LDAP query unsanitised. Confirmed by error-based "
                     f"detection against a {engine_name} directory API with the payload {payload!r} "
                     f"— {_VERIFY_NOTE['error-based']}. Impact: LDAP filters carry no access "
                     "control, so an attacker can broaden the filter with ``*`` and ``)(|`` to "
                     "bypass a directory-backed login, enumerate every user, or read attributes "
                     "(password hashes, group membership) they should not see."
                     + _proof_hint(proof_url)),
        severity=Severity.HIGH,
        recommendation=("Never build an LDAP filter by concatenating user input. Escape every "
                        "user-supplied value per RFC 4515 (``\\2a`` for ``*``, ``\\28``/``\\29`` for "
                        "parentheses, ``\\5c`` for backslash) using the platform's LDAP encoding "
                        "helper, or use a parameterised directory API. As defence in depth, "
                        "allowlist the characters a username/search term may contain and keep LDAP "
                        "library errors out of HTTP responses."),
        raw={"url": inj.url, "location": inj.label, "parameter": inj.param,
             "technique": "error-based", "payload": payload, "engine": engine_name,
             "proof_url": proof_url, "confidence": "high", "verified": True,
             "verification": _VERIFY_NOTE["error-based"], "evidence": evidence_lines},
    )


def _wildcard_finding(inj: Injector, evidence_lines: list[str]) -> Finding:
    proof_url = inj.proof(_WILDCARD) if inj.proof else None
    return Finding(
        module=MODULE,
        title=f"LDAP Injection Indicator (wildcard divergence): {inj.title}",
        description=(f"A bare LDAP wildcard ('*') in {inj.label} produced a "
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
        raw={"url": inj.url, "location": inj.label, "parameter": inj.param,
             "technique": "wildcard-divergence", "payload": _WILDCARD, "proof_url": proof_url,
             "confidence": "low", "verified": False,
             "verification": "unverified indicator (wildcard response divergence)",
             "evidence": evidence_lines},
    )


# ---------------------------------------------------------------------------
# Per-input test (error → wildcard indicator)
# ---------------------------------------------------------------------------

def _test(inj: Injector) -> Finding | None:
    orig = inj.orig
    base = inj.inject(orig)
    base_has_error = base is not None and _detect_error(base.text) is not None

    base2 = inj.inject(orig)
    page_stable = base is not None and base2 is not None and similar(base.text, base2.text)

    # 1. Error-based — the LDAP error must be INTRODUCED by a metacharacter, not by any odd input.
    # Guards: clean baseline error-free AND a benign control value must not trigger it either.
    control = inj.inject("hades9271control")
    control_has_error = control is not None and _detect_error(control.text) is not None
    if not base_has_error and not control_has_error:
        for _name, payload in _ERROR_PAYLOADS:
            resp = inj.inject(payload)
            if resp and (eng_name := _detect_error(resp.text)):
                return _error_finding(inj, payload, eng_name,
                                      evidence(inj, payload, resp,
                                               indicator=f"{eng_name} LDAP error signature appeared for "
                                                         f"a filter metacharacter but not for a benign "
                                                         f"control value (absent in baseline)"))

    # 2. Wildcard-divergence indicator — only on a stable, non-block page. The '*' response must
    #    differ from a non-matching control AND reproduce, so a flaky page can't fake it.
    if base is not None and page_stable and not ev.is_block_page(base):
        r_star = inj.inject(_WILDCARD)
        r_none = inj.inject(_NOMATCH)
        if (r_star is not None and r_none is not None
                and not ev.is_block_page(r_star) and not ev.is_block_page(r_none)
                and not similar(r_star.text, r_none.text)):
            # Reproduce before trusting it.
            r_star2 = inj.inject(_WILDCARD)
            r_none2 = inj.inject(_NOMATCH)
            if (r_star2 is not None and r_none2 is not None
                    and similar(r_star.text, r_star2.text) and similar(r_none.text, r_none2.text)
                    and not similar(r_star2.text, r_none2.text)):
                return _wildcard_finding(
                    inj,
                    evidence(inj, _WILDCARD, r_star,
                             indicator=f"wildcard '*' response ({len(r_star.text)}B) differs "
                                       f"reproducibly from a non-matching control ({len(r_none.text)}B)"))
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        logger.info("ldap_detect: safe mode — skipping active injection")
        return [Finding(MODULE, "LDAP Injection Scan Skipped (Safe Mode)",
                        "Active LDAP probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    injectors = iter_injectors(engine)
    if not injectors:
        return [Finding(MODULE, "LDAP Injection: No Injectable Inputs Found",
                        "No URL parameters or form fields were discovered to test.",
                        Severity.INFO, "", {"scanned_url": engine.url, "confidence": "high"})]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        for result in pool.map(_test, injectors):
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "LDAP Injection: None Detected",
                        f"Tested {len(injectors)} input(s) with error-based and wildcard-divergence "
                        "techniques. No injection was detected.",
                        Severity.INFO, "", {"inputs_tested": len(injectors), "confidence": "high"})]
    return findings
