"""
csti_detect — browser-verified Client-Side Template Injection (WSTG-CLNT, CWE-1336).

``ssti_detect`` catches template injection evaluated on the *server*. A different, equally standard
bug lives in the browser: a client-side framework (AngularJS, Vue) compiles the DOM it is handed, so
a reflected ``{{7*7}}`` the server echoes **verbatim** is evaluated to ``49`` by the framework once
the page loads. An HTTP-only scanner is structurally blind to this — the server response only ever
contains the literal ``{{7*7}}``; the computed value appears solely in the rendered DOM.

This pass confirms the bug the only sound way: it drives headless Chromium, injects a distinctive
arithmetic marker in each client-side template syntax into a reflected input, and checks the
**rendered** DOM contains the computed product while the literal expression does not — i.e. the
framework evaluated our input. Two independent prime products must both compute (an echoed number or
a coincidence cannot satisfy both), and a benign baseline render must not already carry the product.

The reflected input can be a URL **query parameter**, a **path segment**, or a request **header**
(``Referer`` / ``X-Forwarded-Host``): any of them that the server echoes into a region the framework
compiles is the same sink, so the reflection pre-filter and the browser driver cover all three through
a small ``CstiTarget``/:func:`place` abstraction (navigation URL + headers).

Detection-only: the marker is pure arithmetic, nothing is exfiltrated, scope/token containment comes
from the shared browser context, and every browser failure is swallowed so a hiccup never breaks the
scan. Skipped in safe mode. Confirm on an authorised target.
"""
from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlparse, urlunparse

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

_MAX_PARAMS = 10        # total browser-verified targets across all input classes
_MAX_QUERY = 8          # reflecting query params considered
_MAX_PATH = 4           # reflecting path segments considered
_NAV_TIMEOUT_MS = 15000
_NAV_WAIT = "load"
_SETTLE_MS = 900        # let the framework's digest/render cycle run after load

# Request headers a server commonly echoes into the page (a "you came from …" banner, a host-based
# link). Each is a standard reflected-input class a framework can then compile.
_HEADERS_TO_TEST: list[str] = ["Referer", "X-Forwarded-Host"]


@dataclass(frozen=True)
class CstiTarget:
    """One reflected input to drive the browser against: a query param, a path segment, or a header."""
    kind: str               # "query" | "path" | "header"
    url: str                # the base URL (query/header) or the URL whose path carries the segment
    name: str               # param name, header name, or "" for a path segment
    seg_index: int = -1     # the path-segment index (path kind only)

    @property
    def label(self) -> str:
        if self.kind == "header":
            return f"{self.name} header"
        if self.kind == "path":
            return f"path segment #{self.seg_index}"
        return self.name


def inject_path_segment(url: str, index: int, value: str) -> str:
    """Replace the *index*-th path segment of *url* with *value* (URL-encoded), leaving the rest intact."""
    parsed = urlparse(url)
    segments = parsed.path.split("/")
    if 0 <= index < len(segments):
        segments[index] = quote(value, safe="")
    return urlunparse(parsed._replace(path="/".join(segments)))


def place(target: CstiTarget, value: str) -> tuple[str, dict[str, str]]:
    """Render *target* carrying *value* as a (navigation URL, extra request headers) pair."""
    if target.kind == "header":
        return target.url, {target.name: value}
    if target.kind == "path":
        return inject_path_segment(target.url, target.seg_index, value), {}
    return inject_param(target.url, target.name, value), {}


@dataclass
class CstiHit:
    url: str
    param: str
    payload: str
    framework: str
    rendered_snippet: str
    kind: str = "query"             # which input class carried the payload
    seg_index: int = -1             # path-segment index (path kind only)
    headers: dict[str, str] = field(default_factory=dict)  # extra headers sent (header kind only)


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


def _reflects_target(engine: ScanEngine, target: CstiTarget) -> bool:
    """Cheap pre-filter: the server must echo the input verbatim into the HTML the framework will
    compile, or client-side evaluation is impossible. Avoids driving the browser for dead inputs."""
    token = f"hadescsti{uuid.uuid4().hex[:8]}"
    nav_url, headers = place(target, token)
    resp = get(engine, nav_url, headers=headers or None)
    return resp is not None and token in resp.text


def _reflects(engine: ScanEngine, url: str, param: str) -> bool:
    """Back-compat wrapper: reflection pre-filter for a URL query parameter."""
    return _reflects_target(engine, CstiTarget("query", url, param))


# ---------------------------------------------------------------------------
# Browser driver (thin; every failure swallowed)
# ---------------------------------------------------------------------------

def _render(context: Any, url: str, headers: dict[str, str] | None = None) -> str:
    """Navigate to *url* (optionally with extra request *headers*), let the framework render, and
    return the rendered DOM text (+ HTML). ``Referer`` is passed through goto's dedicated argument so
    the browser treats it as a real referrer; any other header is set on the page."""
    page = context.new_page()
    try:
        referer: str | None = None
        extra: dict[str, str] = {}
        for key, value in (headers or {}).items():
            if key.lower() == "referer":
                referer = value
            else:
                extra[key] = value
        if extra:
            page.set_extra_http_headers(extra)
        goto_kwargs: dict[str, Any] = {"timeout": _NAV_TIMEOUT_MS, "wait_until": _NAV_WAIT}
        if referer is not None:
            goto_kwargs["referer"] = referer
        page.goto(url, **goto_kwargs)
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


def _verify_target(context: Any, target: CstiTarget, framework: str) -> CstiHit | None:
    """Confirm CSTI on one reflected input (query param, path segment or header): both prime products
    must compute in the rendered DOM, and a benign baseline must not already carry the first product."""
    # Baseline guard: the distinctive product must not be on the page independently of our payload.
    base_url, base_headers = place(target, "hadescsti_base")
    base = _render(context, base_url, base_headers)
    if _PRODUCT in base or _PRODUCT2 in base:
        return None

    for syntax, likely in _SYNTAXES:
        payload = _marker_payload(syntax, _EXPR)
        nav_url, headers = place(target, payload)
        rendered = _render(context, nav_url, headers)
        if not evaluated(rendered, _PRODUCT, _EXPR):
            continue
        # Confirm with the SECOND independent expression in the same syntax.
        confirm = _marker_payload(syntax, _EXPR2)
        nav_url2, headers2 = place(target, confirm)
        rendered2 = _render(context, nav_url2, headers2)
        if not evaluated(rendered2, _PRODUCT2, _EXPR2):
            continue
        snippet = next((ln for ln in rendered.splitlines() if _PRODUCT in ln), _PRODUCT)[:200]
        return CstiHit(url=target.url, param=target.name, payload=payload,
                       framework=framework or likely, rendered_snippet=snippet,
                       kind=target.kind, seg_index=target.seg_index,
                       headers=place(target, payload)[1])
    return None


def _verify_param(context: Any, url: str, param: str, framework: str) -> CstiHit | None:
    """Back-compat wrapper: confirm CSTI on one reflected URL query parameter."""
    return _verify_target(context, CstiTarget("query", url, param), framework)


def _as_target(candidate: CstiTarget | tuple[str, str]) -> CstiTarget:
    """Normalise a candidate to a CstiTarget — a bare ``(url, param)`` tuple is a query target."""
    if isinstance(candidate, CstiTarget):
        return candidate
    url, param = candidate
    return CstiTarget("query", url, param)


def verify(engine: ScanEngine, candidates: Sequence[CstiTarget | tuple[str, str]]) -> list[CstiHit]:
    """Drive headless Chromium over the reflected *candidates* (query params, path segments or
    headers; bare ``(url, param)`` tuples are treated as query targets). Never raises."""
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
                for candidate in candidates[:_MAX_PARAMS]:
                    target = _as_target(candidate)
                    # Best-effort framework label from the server HTML (for the finding text only).
                    framework = ""
                    resp = get(engine, target.url)
                    if resp is not None:
                        framework = detect_framework(resp.text)
                    key = f"{target.kind}:{target.label}@{target.url}"
                    if key in tried:
                        continue
                    tried.add(key)
                    try:
                        hit = _verify_target(context, target, framework)
                    except Exception as exc:  # noqa: BLE001
                        logger.debug(f"csti_detect: {target.label} at {target.url} failed: {exc}")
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
    target = CstiTarget(hit.kind, hit.url, hit.param, hit.seg_index)
    proof_url, _ = place(target, hit.payload)
    fw = hit.framework or "a client-side template framework"
    # How the input is described in prose: a named parameter/header, or a path segment.
    if hit.kind == "header":
        input_desc = f"The '{hit.param}' request header"
    elif hit.kind == "path":
        input_desc = f"A path segment (#{hit.seg_index})"
    else:
        input_desc = f"The '{hit.param}' parameter"
    proof_hint = (f" Replay by sending the header {hit.param}: {hit.payload} to {hit.url}."
                  if hit.kind == "header" else " The proof link replays the exact request in a browser.")
    return Finding(
        module=MODULE,
        title=f"Client-Side Template Injection: {target.label} in {hit.url} ({hit.framework or 'client-side'})",
        description=(f"{input_desc} is reflected into a page that {fw} compiles in the "
                     f"browser, and the payload {hit.payload!r} was evaluated to {_PRODUCT} in the "
                     "rendered DOM (and a second independent expression to its own product) rather "
                     "than echoed back. This is client-side template injection (CWE-1336): the server "
                     "response only ever carries the literal expression, but the framework executes it "
                     "in every visitor's browser. Impact: in AngularJS a CSTI escalates to full DOM XSS "
                     "through a sandbox escape, and even without an escape an attacker controls the "
                     "rendered template — reading other bindings, rewriting the page, or exfiltrating "
                     "data visible to the app." + proof_hint),
        severity=Severity.HIGH,
        recommendation=("Never reflect user input into a region a client-side framework compiles. "
                        "Bind user data as text only (Angular ``ng-bind``/interpolation of a trusted "
                        "scope value, Vue ``v-text``/mustache over data — never ``v-html`` or a "
                        "server-concatenated template), and treat server-rendered HTML that a framework "
                        "will bootstrap as untrusted. Upgrade off end-of-life AngularJS, whose expression "
                        "sandbox was removed precisely because CSTI bypassed it. As defence in depth, "
                        "escape ``{{``/``}}``/``${`` in reflected values."),
        raw={"url": hit.url, "parameter": hit.param, "input_kind": hit.kind, "payload": hit.payload,
             "framework": hit.framework, "proof_url": proof_url, "confidence": "high",
             "verified": True,
             "headers": hit.headers or None,
             "verification": (f"client-side framework evaluated {_EXPR}→{_PRODUCT} and "
                              f"{_EXPR2}→{_PRODUCT2} in the rendered DOM (two independent expressions)"),
             "evidence": [f"injected into {target.label}: {hit.payload}",
                          f"rendered DOM contained the computed product: {hit.rendered_snippet}"]},
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _query_candidates(engine: ScanEngine) -> list[CstiTarget]:
    """Reflected query-parameter targets."""
    out: list[CstiTarget] = []
    for point in param_points(engine):
        target = CstiTarget("query", point.url, point.name)
        if _reflects_target(engine, target):
            out.append(target)
        if len(out) >= _MAX_QUERY:
            break
    return out


def _path_candidates(engine: ScanEngine) -> list[CstiTarget]:
    """Reflected path-segment targets: for each distinct crawled URL, each non-trivial path segment
    the server echoes. Numeric/short segments are tested too (an id can land in a compiled region)."""
    out: list[CstiTarget] = []
    urls: list[str] = []
    for point in param_points(engine):
        if point.url not in urls:
            urls.append(point.url)
    if engine.url not in urls:
        urls.append(engine.url)
    seen: set[tuple[str, int]] = set()
    for url in urls:
        segments = urlparse(url).path.split("/")
        for index, segment in enumerate(segments):
            if not segment:                     # skip the leading '' and any empty segment
                continue
            key = (urlparse(url).path, index)
            if key in seen:
                continue
            seen.add(key)
            target = CstiTarget("path", url, "", index)
            if _reflects_target(engine, target):
                out.append(target)
            if len(out) >= _MAX_PATH:
                return out
    return out


def _header_candidates(engine: ScanEngine) -> list[CstiTarget]:
    """Reflected request-header targets (Referer / X-Forwarded-Host) on the base scan URL."""
    out: list[CstiTarget] = []
    for name in _HEADERS_TO_TEST:
        target = CstiTarget("header", engine.url, name)
        if _reflects_target(engine, target):
            out.append(target)
    return out


def _candidates(engine: ScanEngine) -> list[CstiTarget]:
    """Reflected targets worth driving the browser for, across query params, path segments and headers."""
    return _query_candidates(engine) + _path_candidates(engine) + _header_candidates(engine)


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
        return [Finding(MODULE, "Client-Side Template Injection: No Reflected Inputs",
                        "No URL parameter, path segment or request header was reflected into the page, "
                        "so client-side template injection is not reachable.",
                        Severity.INFO, "", {"scanned_url": engine.url, "confidence": "high"})]

    findings = [to_finding(hit) for hit in verify(engine, candidates)]
    if not findings:
        return [Finding(MODULE, "Client-Side Template Injection: None Detected",
                        f"Drove a browser over {len(candidates)} reflected input(s) (query parameters, "
                        "path segments and headers) with client-side template markers. No evaluation "
                        "was detected.",
                        Severity.INFO, "", {"params_tested": len(candidates), "confidence": "high"})]
    return findings
