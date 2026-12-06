"""
hpp_detect — HTTP Parameter Pollution: how does the back-end resolve a *duplicated* query parameter?

When the same parameter is supplied twice (``?role=user&role=admin``), there is no single standard
for which value "wins" — each stack decides for itself:

* **PHP / Apache** keep the **last** occurrence.
* **ASP.NET** *concatenates* every occurrence with a comma (``user,admin``).
* **JSP / Tomcat, Python (``request.args``)**, and several others keep the **first**.
* Some frameworks expose **both** values as a list.

On its own this is only an *indicator* (CWE-235, *Improper Handling of Extra Parameters*). It becomes
exploitable when two components in the request path disagree: a WAF or front-end proxy validates the
**first** copy while the application reads the **last** (or vice-versa), letting an attacker smuggle a
payload past the filter, or override a server-set parameter by appending a second copy of it. The
comma-concatenation shape (ASP.NET) is a classic way to break an input filter apart.

This module is **detection only and safe**. For each discovered parameter it sends a single request
carrying two *unique random* sentinel values under the same key and observes which sentinel(s) come
back in the response, inferring the resolution behaviour. Because both sentinels are random, a
reflection cannot come from pre-existing page content, so there are no false positives from a page
that merely echoes a fixed string. It never submits a form and never injects an attack payload — the
sentinels are inert tokens.
"""
from __future__ import annotations

import secrets
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import is_safe_mode

MODULE = "hpp_detect"

_MAX_PARAMS = 12          # cap probed parameters so a param-heavy target stays quick and quiet


def _sentinel() -> str:
    """A unique, inert token that cannot legitimately appear in a clean response."""
    return f"hpp{secrets.token_hex(4)}"


def _polluted_url(url: str, param: str, val_a: str, val_b: str) -> str:
    """Rebuild *url* with *param* duplicated as (val_a, val_b); every other param kept once, as-is."""
    parsed = urlparse(url)
    pairs: list[tuple[str, str]] = []
    inserted = False
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if k == param:
            if not inserted:
                pairs.append((k, val_a))
                pairs.append((k, val_b))
                inserted = True
            # drop any further copies of the target param already in the URL
        else:
            pairs.append((k, v))
    if not inserted:                     # param wasn't in the URL (shouldn't happen) — add the pair
        pairs.append((param, val_a))
        pairs.append((param, val_b))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def _classify(body: str, a: str, b: str) -> str | None:
    """Infer duplicate-parameter resolution from which sentinel(s) appear in *body*.

    Returns one of ``concat`` / ``both`` / ``last`` / ``first`` / ``neither`` (``neither`` ⇒ the
    parameter is not reflected, so nothing can be inferred).
    """
    low = body.lower()
    a, b = a.lower(), b.lower()
    has_a, has_b = a in low, b in low
    if not has_a and not has_b:
        return "neither"
    if has_a and has_b:
        # ASP.NET-style comma/semicolon concatenation of both copies.
        if f"{a},{b}" in low or f"{a};{b}" in low or f"{a}, {b}" in low:
            return "concat"
        return "both"
    return "first" if has_a else "last"


# Behaviour → (severity, short label, why it matters). ``first``/``last`` are the common, mostly-safe
# defaults (INFO); ``concat`` and ``both`` widen the HPP attack surface, so they are LOW indicators.
_VERDICTS: dict[str, tuple[Severity, str, str]] = {
    "concat": (Severity.LOW, "concatenates duplicate values (comma-joined)",
               "An ASP.NET-style comma join lets an attacker split a value across two copies to slip a "
               "payload past a filter that inspects only one copy."),
    "both":   (Severity.LOW, "exposes both duplicate values",
               "The app reads both copies, so a front-end that validates only the first can be "
               "bypassed by appending a second, malicious copy."),
    "last":   (Severity.INFO, "keeps the last duplicate value (PHP/Apache style)",
               "A proxy or WAF that inspects the first copy while the app uses the last can be bypassed "
               "(front-end/back-end parser discrepancy)."),
    "first":  (Severity.INFO, "keeps the first duplicate value (JSP/Python style)",
               "A component that validates the last copy while the app uses the first can be bypassed "
               "(front-end/back-end parser discrepancy)."),
}


def _probe(engine: ScanEngine, url: str, param: str) -> tuple[str, str] | None:
    """Send the dual-sentinel request for one (url, param); return (param, behaviour) or None."""
    a, b = _sentinel(), _sentinel()
    polluted = _polluted_url(url, param, a, b)
    try:
        resp = engine.request("GET", polluted)
    except httpx.HTTPError as exc:
        logger.debug(f"hpp_detect: GET {polluted} → {exc}")
        return None
    if resp is None or ev.is_block_page(resp):
        return None
    try:
        body = resp.text
    except Exception:  # noqa: BLE001 — unreadable body is not a signal
        return None
    behaviour = _classify(body, a, b)
    if behaviour in (None, "neither"):
        return None
    return (param, behaviour)


def _discover(engine: ScanEngine) -> list[tuple[str, str]]:
    """Unique (url, param) pairs to probe, deduped by parameter name, capped at ``_MAX_PARAMS``."""
    crawl = engine.get_crawl()
    candidate_urls = list(getattr(crawl, "parametrised_urls", []) or [])
    if urlparse(engine.url).query and engine.url not in candidate_urls:
        candidate_urls.insert(0, engine.url)

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for url in candidate_urls:
        for param, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
            if param in seen:
                continue
            seen.add(param)
            out.append((url, param))
            if len(out) >= _MAX_PARAMS:
                return out
    return out


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        return [Finding(MODULE, "HPP Scan Skipped (Safe Mode)",
                        "Duplicate-parameter probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    targets = _discover(engine)
    if not targets:
        return [Finding(MODULE, "HPP: No Parameters to Probe",
                        "No URL parameters were discovered to test for duplicate-parameter handling.",
                        Severity.INFO, "", {"confidence": "high"})]

    results: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_probe, engine, url, param): param for url, param in targets}
        for future in as_completed(futures):
            r = future.result()
            if r:
                results.append(r)

    _REC = ("Normalise duplicate parameters to a single value at the edge (reject or canonicalise "
            "repeated keys), and make sure every component in the request path — WAF, proxy and "
            "application — resolves duplicates the same way so a filter cannot be bypassed by a second "
            "copy of a parameter.")

    # Risky shapes (concat/both) widen the HPP attack surface → one LOW indicator per parameter.
    # Benign shapes (first/last-wins) are the common framework default → folded into ONE INFO summary
    # so a same-framework, param-heavy page produces a single line instead of N identical findings.
    risky = sorted((p, b) for p, b in results if b in ("concat", "both"))
    benign = sorted((p, b) for p, b in results if b in ("first", "last"))

    findings: list[Finding] = []
    for param, behaviour in risky:
        severity, label, why = _VERDICTS[behaviour]
        findings.append(Finding(
            module=MODULE,
            title=f"HTTP Parameter Pollution Indicator: '{param}' {label.split(' (')[0]}",
            description=(f"When the parameter '{param}' is supplied twice, {engine.url} {label}. {why} "
                         "This is reported as an indicator — Hades only observed which of two random "
                         "sentinel values was reflected and sent no attack payload."),
            severity=severity,
            recommendation=_REC,
            raw={"param": param, "behaviour": behaviour, "confidence": "high", "verified": True,
                 "verification": f"two random sentinels injected under '{param}'; "
                                 f"reflection shows the app {label}",
                 "evidence": [ev.note(f"parameter '{param}' resolved as: {behaviour}"),
                              ev.note(f"probe: ?{param}=<sentinelA>&{param}=<sentinelB>")]},
        ))

    if benign:
        behaviours = {p: b for p, b in benign}
        params = ", ".join(f"'{p}' ({b}-wins)" for p, b in benign)
        findings.append(Finding(
            module=MODULE,
            title="HTTP Parameter Pollution: Duplicate-Parameter Handling Observed",
            description=(f"{engine.url} resolves a duplicated parameter deterministically for "
                         f"{len(benign)} tested parameter(s): {params}. First/last-wins is the common "
                         "framework default and is low-risk on its own, but it still matters when a "
                         "front-end proxy or WAF inspects a different copy than the application reads "
                         "(a parser discrepancy that can be used to bypass a filter). Reported as an "
                         "indicator — Hades only observed which random sentinel was reflected."),
            severity=Severity.INFO,
            recommendation=_REC,
            raw={"behaviour": behaviours.get(benign[0][0]), "behaviours": behaviours,
                 "params": [p for p, _ in benign], "confidence": "high", "verified": True,
                 "verification": "random-sentinel reflection shows a deterministic duplicate-param order",
                 "evidence": [ev.note(f"{p}: {b}-wins") for p, b in benign]},
        ))

    if not findings:
        return [Finding(MODULE, "HPP: No Reflected Duplicate-Parameter Behaviour",
                        f"Probed {len(targets)} parameter(s) with duplicate random sentinels; none was "
                        "reflected, so duplicate-parameter handling could not be inferred.",
                        Severity.INFO, "", {"params_tested": len(targets), "confidence": "high"})]
    logger.info(f"hpp_detect: {len(findings)} duplicate-parameter indicator(s)")
    return findings
