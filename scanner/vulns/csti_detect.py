"""
csti_detect — browser-verified Client-Side Template Injection (WSTG-CLNT, CWE-1336).

``ssti_detect`` catches template injection evaluated on the *server*. A different, equally standard
bug lives in the browser: a client-side framework (AngularJS, Vue) compiles the DOM it is handed, so
a reflected ``{{7*7}}`` the server echoes **verbatim** is evaluated to ``49`` by the framework once
the page loads. An HTTP-only scanner is structurally blind to this — the server response only ever
contains the literal ``{{7*7}}``; the computed value appears solely in the rendered DOM.

This pass confirms the bug the only sound way: it drives headless Chromium, injects a distinctive
arithmetic marker in each client-side template syntax into a reflected URL parameter, and checks the
**rendered** DOM contains the computed product while the literal expression does not — i.e. the
framework evaluated our input. Two independent prime products must both compute (an echoed number or
a coincidence cannot satisfy both), and a benign baseline render must not already carry the product.

Detection-only: the marker is pure arithmetic, nothing is exfiltrated, scope/token containment comes
from the shared browser context, and every browser failure is swallowed so a hiccup never breaks the
scan. Skipped in safe mode. Confirm on an authorised target.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from loguru import logger

from scanner import browser as br
from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import get, inject_param, is_safe_mode, param_points

MODULE = "csti_detect"

# Two independent distinctive products (primes), exactly as ssti_detect: a real template engine
# evaluates ANY arithmetic, so a genuine CSTI returns both; an echoed literal or a coincidental
# number on the page cannot satisfy both.
_A, _B = 9787, 7919
_PRODUCT = str(_A * _B)        # 77503253
_EXPR = f"{_A}*{_B}"
_A2, _B2 = 8209, 7883
_PRODUCT2 = str(_A2 * _B2)     # 64711547
_EXPR2 = f"{_A2}*{_B2}"

# (template syntax with {e} for the expression, likely framework). {{…}} is the mustache
# interpolation of AngularJS and Vue; ${…} covers frameworks that use that delimiter client-side.
_SYNTAXES: list[tuple[str, str]] = [
    ("{{{{{e}}}}}", "AngularJS / Vue"),   # {{a*b}}
    ("${{{e}}}",    "template-literal / interpolation"),  # ${a*b}
]

# Signatures that a client-side template framework is present on the page — used only to LABEL the
# finding (the browser evaluation is the proof); absence never suppresses a confirmed hit.
_FRAMEWORK_HINTS: list[tuple[str, str]] = [
    ("ng-app", "AngularJS"),
    ("ng-controller", "AngularJS"),
    ("angular.js", "AngularJS"),
    ("angular.min.js", "AngularJS"),
    ("data-ng-", "AngularJS"),
    ("v-bind", "Vue"),
    ("v-model", "Vue"),
    ("vue.js", "Vue"),
    ("vue.min.js", "Vue"),
    ("id=\"app\"", "Vue/SPA"),
]

_MAX_PARAMS = 8
_NAV_TIMEOUT_MS = 15000
_NAV_WAIT = "load"
_SETTLE_MS = 900        # let the framework's digest/render cycle run after load


@dataclass
class CstiHit:
    url: str
    param: str
    payload: str
    framework: str
    rendered_snippet: str


# ---------------------------------------------------------------------------
# Pure helpers (browser-independent → fully unit-testable)
# ---------------------------------------------------------------------------

def _marker_payload(syntax: str, expr: str) -> str:
    """Build a client-side template payload for *expr* in the given *syntax* template."""
    return syntax.format(e=expr)


def evaluated(rendered: str, product: str, expr: str) -> bool:
    """True when the framework COMPUTED the expression: the product appears in the rendered DOM and
    the literal expression does not (a page that merely echoes ``{{a*b}}`` is not CSTI)."""
    return bool(rendered) and product in rendered and expr not in rendered


def detect_framework(html: str) -> str:
    """Best-effort client-side-framework label from the server HTML (for the finding text only)."""
    low = (html or "").lower()
    for needle, label in _FRAMEWORK_HINTS:
        if needle in low:
            return label
    return ""


def _reflects(engine: ScanEngine, url: str, param: str) -> bool:
    """Cheap pre-filter: the server must echo the parameter verbatim into the HTML the framework will
    compile, or client-side evaluation is impossible. Avoids driving the browser for dead params."""
    token = f"hadescsti{uuid.uuid4().hex[:8]}"
    resp = get(engine, inject_param(url, param, token))
    return resp is not None and token in resp.text


# ---------------------------------------------------------------------------
# Browser driver (thin; every failure swallowed)
# ---------------------------------------------------------------------------

def _render(context: Any, url: str) -> str:
    """Navigate to *url*, let the framework render, and return the rendered DOM text (+ HTML)."""
    page = context.new_page()
    try:
        page.goto(url, timeout=_NAV_TIMEOUT_MS, wait_until=_NAV_WAIT)
        page.wait_for_timeout(_SETTLE_MS)
        try:
            text = page.inner_text("body")
        except Exception:  # noqa: BLE001 — fall back to full HTML if body text is unavailable
            text = ""
        html = ""
        try:
            html = page.content()
        except Exception:  # noqa: BLE001
            pass
        return f"{text}\n{html}"
    finally:
        try:
            page.close()
        except Exception:  # noqa: BLE001
            pass


def _verify_param(context: Any, url: str, param: str, framework: str) -> CstiHit | None:
    """Confirm CSTI on one reflected parameter: both prime products must compute in the rendered DOM,
    and a benign baseline must not already carry the first product."""
    # Baseline guard: the distinctive product must not be on the page independently of our payload.
    base = _render(context, inject_param(url, param, "hadescsti_base"))
    if _PRODUCT in base or _PRODUCT2 in base:
        return None

    for syntax, likely in _SYNTAXES:
        payload = _marker_payload(syntax, _EXPR)
        rendered = _render(context, inject_param(url, param, payload))
        if not evaluated(rendered, _PRODUCT, _EXPR):
            continue
        # Confirm with the SECOND independent expression in the same syntax.
        confirm = _marker_payload(syntax, _EXPR2)
        rendered2 = _render(context, inject_param(url, param, confirm))
        if not evaluated(rendered2, _PRODUCT2, _EXPR2):
            continue
        snippet = next((ln for ln in rendered.splitlines() if _PRODUCT in ln), _PRODUCT)[:200]
        return CstiHit(url=url, param=param, payload=payload,
                       framework=framework or likely, rendered_snippet=snippet)
    return None


def verify(engine: ScanEngine, candidates: list[tuple[str, str]]) -> list[CstiHit]:
    """Drive headless Chromium over the reflected (url, param) *candidates*. Never raises."""
    hits: list[CstiHit] = []
    if not candidates:
        return hits
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"csti_detect: Playwright unavailable: {exc}")
        return hits

    try:
        with sync_playwright() as p:
            browser, context = br.launch_context(p, engine)
            try:
                tried: set[str] = set()
                for url, param in candidates[:_MAX_PARAMS]:
                    # Best-effort framework label from the server HTML (one extra GET already cached
                    # by the reflection pre-filter path upstream is not reused here for simplicity).
                    framework = ""
                    resp = get(engine, url)
                    if resp is not None:
                        framework = detect_framework(resp.text)
                    key = f"{param}@{url}"
                    if key in tried:
                        continue
                    tried.add(key)
                    try:
                        hit = _verify_param(context, url, param, framework)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug(f"csti_detect: {param} at {url} failed: {exc}")
                        continue
                    if hit:
                        hits.append(hit)
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 — a browser failure must never break the scan
        logger.warning(f"csti_detect: browser pass failed: {exc}")
    return hits


# ---------------------------------------------------------------------------
# Finding factory
# ---------------------------------------------------------------------------

def to_finding(hit: CstiHit) -> Finding:
    proof_url = inject_param(hit.url, hit.param, hit.payload)
    fw = hit.framework or "a client-side template framework"
    return Finding(
        module=MODULE,
        title=f"Client-Side Template Injection: {hit.param} in {hit.url} ({hit.framework or 'client-side'})",
        description=(f"The '{hit.param}' parameter is reflected into a page that {fw} compiles in the "
                     f"browser, and the payload {hit.payload!r} was evaluated to {_PRODUCT} in the "
                     "rendered DOM (and a second independent expression to its own product) rather "
                     "than echoed back. This is client-side template injection (CWE-1336): the server "
                     "response only ever carries the literal expression, but the framework executes it "
                     "in every visitor's browser. Impact: in AngularJS a CSTI escalates to full DOM XSS "
                     "through a sandbox escape, and even without an escape an attacker controls the "
                     "rendered template — reading other bindings, rewriting the page, or exfiltrating "
                     "data visible to the app. The proof link replays the exact request in a browser."),
        severity=Severity.HIGH,
        recommendation=("Never reflect user input into a region a client-side framework compiles. "
                        "Bind user data as text only (Angular ``ng-bind``/interpolation of a trusted "
                        "scope value, Vue ``v-text``/mustache over data — never ``v-html`` or a "
                        "server-concatenated template), and treat server-rendered HTML that a framework "
                        "will bootstrap as untrusted. Upgrade off end-of-life AngularJS, whose expression "
                        "sandbox was removed precisely because CSTI bypassed it. As defence in depth, "
                        "escape ``{{``/``}}``/``${`` in reflected values."),
        raw={"url": hit.url, "parameter": hit.param, "payload": hit.payload,
             "framework": hit.framework, "proof_url": proof_url, "confidence": "high",
             "verified": True,
             "verification": (f"client-side framework evaluated {_EXPR}→{_PRODUCT} and "
                              f"{_EXPR2}→{_PRODUCT2} in the rendered DOM (two independent expressions)"),
             "evidence": [f"injected into URL parameter '{hit.param}': {hit.payload}",
                          f"rendered DOM contained the computed product: {hit.rendered_snippet}"]},
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _candidates(engine: ScanEngine) -> list[tuple[str, str]]:
    """Reflected URL (url, param) pairs worth driving the browser for."""
    out: list[tuple[str, str]] = []
    for point in param_points(engine):
        if _reflects(engine, point.url, point.name):
            out.append((point.url, point.name))
    return out


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        logger.info("csti_detect: safe mode — skipping active injection")
        return [Finding(MODULE, "Client-Side Template Injection Scan Skipped (Safe Mode)",
                        "Active CSTI probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    if not br.chromium_available():
        logger.info("csti_detect: headless Chromium unavailable — skipping browser-verified CSTI pass")
        return [Finding(MODULE, "Client-Side Template Injection: Browser Unavailable",
                        "A headless Chromium browser is required to confirm client-side template "
                        "injection (the bug only evaluates in the browser) and none is available.",
                        Severity.INFO, "Install the Playwright Chromium extra to enable this pass.",
                        {"reason": "no_browser", "confidence": "high"})]

    candidates = _candidates(engine)
    if not candidates:
        return [Finding(MODULE, "Client-Side Template Injection: No Reflected Parameters",
                        "No URL parameters were reflected into the page, so client-side template "
                        "injection is not reachable.",
                        Severity.INFO, "", {"scanned_url": engine.url, "confidence": "high"})]

    findings = [to_finding(hit) for hit in verify(engine, candidates)]
    if not findings:
        return [Finding(MODULE, "Client-Side Template Injection: None Detected",
                        f"Drove a browser over {len(candidates)} reflected parameter(s) with "
                        "client-side template markers. No evaluation was detected.",
                        Severity.INFO, "", {"params_tested": len(candidates), "confidence": "high"})]
    return findings
