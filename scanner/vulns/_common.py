"""
_common — shared plumbing for the active injection modules (cmd, ssti, lfi, open_redirect,
ssrf). It pulls injectable inputs from the shared crawl and exposes a single uniform
"injector" abstraction so each module only has to write its payloads and its verification.

An Injector knows how to send one payload (into a URL parameter or a form field) and, for
URL parameters, how to build the exact proof URL (used for the clickable verification link).
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as _ev
from scanner.crawler import fresh_form_fields
from scanner.engine import ScanEngine
from scanner.js_endpoints import urls_to_test

InjectFn = Callable[[str], "httpx.Response | None"]
ProofFn = Callable[[str], str]

# Errors a single crafted probe can raise that must *never* end a whole module. httpx.HTTPError
# covers transport/status failures, but building or sending a request can also raise a few siblings
# that are NOT under HTTPError: a malformed URL (a crawl yields an odd href, or a payload with
# control characters reshapes the path) raises httpx.InvalidURL, and a smuggled Set-Cookie can
# raise httpx.CookieConflict. One bad input point must only skip that input, so the active modules
# catch this tuple rather than httpx.HTTPError alone.
REQUEST_ERRORS: tuple[type[Exception], ...] = (
    httpx.HTTPError,
    httpx.InvalidURL,
    httpx.CookieConflict,
)


@dataclass
class Injector:
    label: str                 # human description, e.g. "URL parameter 'id'"
    param: str                 # the parameter/field name
    inject: InjectFn           # send a payload, return the response (or None)
    proof: ProofFn | None      # build the proof URL for a payload (None for POST forms)
    url: str | None = None     # base URL carrying the param (for sqlmap -u); None for forms


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def is_safe_mode(engine: ScanEngine) -> bool:
    """Thin wrapper around ScanEngine.is_safe_mode() (kept for the many call sites that import it here);
    tolerant of mock engines used in tests."""
    try:
        return engine.is_safe_mode()
    except AttributeError:
        return False


def inject_param(url: str, param: str, payload: str) -> str:
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    params[param] = [payload]
    return urlunparse(parsed._replace(query=urlencode(params, doseq=True)))


def get(engine: ScanEngine, url: str, **kwargs) -> httpx.Response | None:
    try:
        return engine.request("GET", url, **kwargs)
    except REQUEST_ERRORS as exc:
        logger.debug(f"inject: GET {url} → {exc}")
        return None


def timed_get(engine: ScanEngine, url: str, **kwargs) -> float | None:
    """Return the wall-clock seconds of a GET, or None on error."""
    start = time.monotonic()
    try:
        engine.request("GET", url, **kwargs)
    except REQUEST_ERRORS:
        return None
    return time.monotonic() - start


def similar(a: str, b: str, tol: float = 0.05) -> bool:
    la, lb = len(a), len(b)
    return abs(la - lb) / max(la, lb, 1) <= tol


def evidence(injector: Injector, payload: str, resp: httpx.Response | None,
             indicator: str = "", snippet: str = "") -> list[str]:
    """Standard ``raw["evidence"]`` for an injection finding: the injection point + the payload that
    proved it + the response it produced. Reused by every active vuln module so they all look alike.
    """
    lines: list[str] = [f"injected into {injector.label}: {_ev.note(payload)[:80]}"]
    if resp is not None:
        lines += _ev.from_response(resp, indicator=indicator, snippet=snippet)
    elif indicator:
        lines.append(f"matched: {_ev.note(indicator)}")
    return lines


# ---------------------------------------------------------------------------
# Injector enumeration (URL params + form fields, deduped by name)
# ---------------------------------------------------------------------------

def _url_inject(engine: ScanEngine, url: str, param: str, payload: str) -> httpx.Response | None:
    """Send *payload* in the query parameter *param* of *url*."""
    return get(engine, inject_param(url, param, payload))


def _form_inject(engine: ScanEngine, form, field: str) -> InjectFn:
    def inject(payload: str) -> httpx.Response | None:
        # Refresh hidden tokens (ASP.NET __VIEWSTATE/__EVENTVALIDATION, CSRF) before each submit so a
        # stateful framework accepts the postback instead of returning a token-error page.
        data = {**fresh_form_fields(engine, form), field: payload}
        try:
            if form.method == "post":
                return engine.request("POST", form.action, data=data)
            return engine.request("GET", form.action, params=data)
        except REQUEST_ERRORS as exc:
            logger.debug(f"inject: form {form.action} → {exc}")
            return None
    return inject


def param_urls(engine: ScanEngine) -> list[str]:
    """Every URL with a query string worth testing: the target itself when it has one, the crawled links,
    then the requests found in the site's JavaScript. The single source all the parameter-probing modules
    read, so they cover the same inputs."""
    urls = [engine.url] if urlparse(engine.url).query else []
    urls += getattr(engine.get_crawl(), "parametrised_urls", None) or []
    if hasattr(engine, "get_js_endpoints"):         # absent from the minimal engines used in tests
        urls += urls_to_test(engine)
    return list(dict.fromkeys(urls))


def iter_injectors(engine: ScanEngine) -> list[Injector]:
    """Every unique URL parameter and form field discovered by the shared crawl."""
    crawl = engine.get_crawl()
    injectors: list[Injector] = []
    seen: set[str] = set()

    for url in param_urls(engine):
        for param in parse_qs(urlparse(url).query, keep_blank_values=True):
            if param in seen:
                continue
            seen.add(param)
            injectors.append(Injector(
                label=f"URL parameter '{param}'",
                param=param,
                inject=partial(_url_inject, engine, url, param),
                proof=partial(inject_param, url, param),
                url=url,
            ))

    for form in crawl.forms:
        for field in form.fields:
            if field in seen:
                continue
            seen.add(field)
            injectors.append(Injector(
                label=f"form field '{field}' ({form.method.upper()} {form.action})",
                param=field,
                inject=_form_inject(engine, form, field),
                proof=None,
            ))

    return injectors
