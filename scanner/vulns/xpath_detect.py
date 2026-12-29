"""
xpath_detect — XPath / XQuery injection detection (WSTG-INPV-10, CWE-643).

Applications that build an XPath query by concatenating user input (a classic pattern for
XML-backed authentication and data stores, ``//user[name='$u' and pass='$p']``) are injectable
the same way SQL is. Hades detects — never extracts — with two techniques, in increasing cost:

  1. Error-based   — inject an XPath metacharacter and match an XPath/XQuery engine error
                     signature that the clean baseline (and a benign control) did not produce.
  2. Boolean-based — compare a TRUE condition (``' or '1'='1``) against a FALSE one
                     (``' or '1'='2``); a reproduced response split is blind XPath injection.

Both run over every injectable input the crawl found — URL query parameters **and** the
state-changing forms (an XML-backed login is the classic XPath sink) — through the shared
``iter_injectors`` plumbing, which refreshes CSRF/framework tokens before each form submit and
never sends a real credential beyond the probe value.

Detection-only, mirroring ``sqli_detect``'s false-positive discipline (baseline + control +
reproduce guards, WAF-block rejection, page-stability check). Active probing is skipped in safe
mode. Confirm hits on an authorised target.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

import httpx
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

MODULE = "xpath_detect"

# Breaking payloads for the error stage: an XPath metacharacter that unbalances a string literal
# or a predicate, so a concatenated query becomes syntactically invalid.
_ERROR_PAYLOADS: list[tuple[str, str]] = [
    ("single_quote", "'"),
    ("double_quote", '"'),
    ("close_pred",   "']"),
    ("close_paren",  "')"),
    ("or_true",      "' or '1'='1"),
]

# Boolean pairs: (true_condition, false_condition). {v} = original parameter value.
_BOOL_PAIRS: list[tuple[str, str]] = [
    ("{v}' or '1'='1",       "{v}' or '1'='2"),
    ('{v}" or "1"="1',       '{v}" or "1"="2'),
    ("{v} or 1=1 or '1'='1", "{v} or 1=2 or '1'='2"),
]

# XPath / XQuery engine error signatures. Each is distinctive to a parser's output so it does not
# fire on ordinary prose that happens to mention "xpath"; keyed by the engine/runtime it names.
_ERROR_RE = [(re.compile(p, re.IGNORECASE), label) for p, label in [
    # libxml2 (PHP SimpleXML/DOMXPath, lxml) — the most common XML stack on the web. The PHP wrapper
    # names are matched first so a finding is labelled with the more specific runtime when both appear.
    (r"simplexmlelement::xpath\(\)|domxpath::(?:query|evaluate)\(\)",      "PHP/libxml2"),
    (r"warning:\s*(?:dom|simplexml)[a-z]*::.*xpath",                       "PHP/libxml2"),
    (r"xmlxpatheval|xmlxpathcompopeval|xpath_eval|invalid predicate",     "libxml2"),
    # .NET System.Xml.XPath.
    (r"system\.xml\.xpath\.xpath(?:exception|expression)",                ".NET"),
    (r"expression must evaluate to a node-?set",                          ".NET"),
    # Java JAXP / Saxon.
    (r"javax\.xml\.(?:xpath\.xpathexpressionexception|transform)",        "Java/JAXP"),
    (r"net\.sf\.saxon|xpst0003|a sequence of more than one item",         "Saxon"),
    # MSXML.
    (r"msxml[0-9]*\.dll|ms\.internal\.xml",                               "MSXML"),
    (r"expected token .{0,20} found the end of the expression",           "MSXML"),
    # Generic parser messages that name XPath/XQuery explicitly enough to be safe.
    (r"xpath(?:exception|expression exception)|xqueryexception",          "Generic"),
    (r"(?:unclosed|unterminated) (?:string|token).{0,30}xpath",           "Generic"),
    (r"xpath syntax error|error (?:in|compiling) xpath expression",       "Generic"),
]]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _detect_error(text: str) -> str | None:
    for pattern, label in _ERROR_RE:
        if pattern.search(text):
            return label
    return None


def _boolean_split_once(inj: Injector, orig: str, base: httpx.Response,
                        true_t: str, false_t: str) -> httpx.Response | None:
    """One round of the boolean-blind test. Returns the TRUE response when the split holds.

    The split holds when the TRUE condition reproduces the clean baseline while the FALSE condition
    diverges from BOTH the baseline and the TRUE response. A WAF/CDN block page on either side is
    rejected (a block on only one side manufactures a fake divergence)."""
    rt = inj.inject(true_t.format(v=orig))
    rf = inj.inject(false_t.format(v=orig))
    if rt is None or rf is None or ev.is_block_page(rt) or ev.is_block_page(rf):
        return None
    if similar(rt.text, base.text) and not similar(rf.text, base.text) \
            and not similar(rt.text, rf.text):
        return rt
    return None


_VERIFY_NOTE = {
    "error-based":         "XPath engine error signature introduced by our payload (absent in baseline)",
    "boolean-based blind": "TRUE payload matched baseline while FALSE diverged — blind boolean split",
}


def _finding(inj: Injector, technique: str, payload: str, engine_name: str,
             evidence_lines: list[str]) -> Finding:
    proof_url = inj.proof(payload) if inj.proof else None
    proof_hint = (" The clickable proof link replays the exact injected request."
                  if proof_url else
                  " The payload above reproduces the injection against this input.")
    return Finding(
        module=MODULE,
        title=f"XPath Injection ({technique}): {inj.title}"
              + (f" ({engine_name})" if engine_name else ""),
        description=(f"Input to {inj.label} is injectable into an XPath/XQuery expression: user "
                     f"input reaches an XPath query unsanitised. Confirmed by {technique} detection"
                     + (f" against a {engine_name} XML engine" if engine_name else "")
                     + f" with the payload {payload!r} — {_VERIFY_NOTE.get(technique, 'actively confirmed')}. "
                     "Impact: XPath has no access control, so an attacker can craft predicates that "
                     "return every node of the backing XML document — bypassing an XML-backed login "
                     "(``' or '1'='1``) or walking the whole store to read other users' data. Blind "
                     "boolean/true-false extraction can reconstruct the document node by node."
                     + proof_hint),
        severity=Severity.HIGH,
        recommendation=("Never build an XPath expression by concatenating user input. Use a "
                        "pre-compiled parameterised XPath with variable binding (e.g. "
                        "``XPathExpression`` with ``XPathVariableResolver`` in Java, variables in "
                        ".NET ``XPathExpression``/``XsltArgumentList``, or an XQuery with declared "
                        "external variables). As defence in depth, validate and escape input, keep "
                        "XML parser errors out of HTTP responses, and apply an allowlist for any "
                        "value that becomes part of the query structure."),
        raw={"url": inj.url, "location": inj.label, "parameter": inj.param, "technique": technique,
             "payload": payload, "engine": engine_name, "proof_url": proof_url,
             "confidence": "high", "verified": True,
             "verification": _VERIFY_NOTE.get(technique, "active XPath injection confirmed"),
             "evidence": evidence_lines},
    )


# ---------------------------------------------------------------------------
# Per-input test (error → boolean)
# ---------------------------------------------------------------------------

def _test(inj: Injector) -> Finding | None:
    orig = inj.orig

    base = inj.inject(orig)
    base_has_error = base is not None and _detect_error(base.text) is not None

    # Page-stability probe: a second clean request. If the two clean responses already differ
    # (per-request tokens, timestamps, rotating content), the page is DYNAMIC and a boolean-blind
    # length comparison would manufacture a false positive — so the boolean stage is skipped.
    base2 = inj.inject(orig)
    page_stable = base is not None and base2 is not None and similar(base.text, base2.text)

    # 1. Error-based — the XPath error must be INTRODUCED specifically by a metacharacter, not by any
    # odd input. Two guards: (a) the clean baseline is error-free, and (b) a benign, unusual but
    # non-breaking control value must NOT trigger the error either — otherwise the endpoint simply
    # returns a generic error page for anything it can't parse, which is not XPath injection.
    control = inj.inject("hades9271control")
    control_has_error = control is not None and _detect_error(control.text) is not None
    if not base_has_error and not control_has_error:
        for _name, payload in _ERROR_PAYLOADS:
            resp = inj.inject(payload)
            if resp and (eng_name := _detect_error(resp.text)):
                return _finding(inj, "error-based", payload, eng_name,
                                evidence(inj, payload, resp,
                                         indicator=f"{eng_name} XPath error signature appeared for an "
                                                   f"XPath metacharacter but not for a benign control "
                                                   f"value (absent in baseline)"))

    # 2. Boolean-based blind — only on a stable page, and the split must REPRODUCE (two independent
    #    rounds) before we trust it. A one-off divergence from a flaky/dynamic page is discarded.
    if base is not None and page_stable and not ev.is_block_page(base):
        for true_t, false_t in _BOOL_PAIRS:
            rt = _boolean_split_once(inj, orig, base, true_t, false_t)
            if rt is None:
                continue
            if _boolean_split_once(inj, orig, base, true_t, false_t) is None:
                continue  # did not reproduce → treat as noise, not a finding
            return _finding(
                inj, "boolean-based blind", true_t.format(v=orig), "",
                evidence(inj, true_t.format(v=orig), rt,
                         indicator=f"TRUE≈baseline ({len(rt.text)}B≈{len(base.text)}B) while FALSE "
                                   f"differs — blind boolean split reproduced across two rounds"))
    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        logger.info("xpath_detect: safe mode — skipping active injection")
        return [Finding(MODULE, "XPath Injection Scan Skipped (Safe Mode)",
                        "Active XPath probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    injectors = iter_injectors(engine)
    if not injectors:
        return [Finding(MODULE, "XPath Injection: No Injectable Inputs Found",
                        "No URL parameters or form fields were discovered to test.",
                        Severity.INFO, "", {"scanned_url": engine.url, "confidence": "high"})]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        for result in pool.map(_test, injectors):
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "XPath Injection: None Detected",
                        f"Tested {len(injectors)} input(s) with error- and boolean-based techniques. "
                        "No injection was detected.",
                        Severity.INFO, "", {"inputs_tested": len(injectors), "confidence": "high"})]
    return findings
