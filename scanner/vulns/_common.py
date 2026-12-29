"""
_common — shared plumbing for the active injection modules (cmd, ssti, lfi, open_redirect,
ssrf). It pulls injectable inputs from the shared crawl and exposes a single uniform
"injector" abstraction so each module only has to write its payloads and its verification.

An Injector knows how to send one payload (into a URL parameter or a form field) and, for
URL parameters, how to build the exact proof URL (used for the clickable verification link).
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as _ev
from scanner.crawler import Form, fresh_form_fields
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

MAX_ENDPOINTS_PER_NAME = 4      # endpoints tested for one input name
MAX_EXTRA_POINTS = 30           # endpoints tested in all beyond the first of each name

_IDENTIFIER_RE = re.compile(r"\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{16,}", re.IGNORECASE)
# Anti-CSRF tokens and framework state: the same code reads them on every page.
_PLUMBING_RE = re.compile(r"csrf|xsrf|^_*(?:request_?verification)?_?token$|^__(?:VIEWSTATE|EVENT)|authenticity_token",
                          re.IGNORECASE)


@dataclass
class Injector:
    label: str                 # human description, e.g. "URL parameter 'id'"
    param: str                 # the parameter/field name
    inject: InjectFn           # send a payload, return the response (or None)
    proof: ProofFn | None      # build the proof URL for a payload (None for POST forms)
    url: str | None = None     # base URL carrying the param (for sqlmap -u); None for forms
    title: str = ""            # how finding titles name the input, e.g. "id in /product"
    orig: str = "1"            # the benign/baseline value this point already carries, so a
                               # boolean-blind module can build a TRUE/FALSE pair around a value
                               # the backend would otherwise treat normally (a URL param's current
                               # query value, or a form field's crawl-time default)

    def __post_init__(self) -> None:
        self.title = self.title or self.param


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
# Inputs to test (URL params + form fields, one per name and endpoint)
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


@dataclass(frozen=True)
class InputPoint:
    """One place to inject: the query parameter *name* of *url*, or the field *name* of *form*."""
    name: str
    url: str
    form: Form | None = None

    @property
    def endpoint(self) -> str:
        return endpoint_shape(self.url)

    @property
    def title(self) -> str:
        """How findings name it. The endpoint is part of it: ``id`` on two pages is two problems."""
        return f"{self.name} in {self.endpoint}"


def endpoint_shape(url: str) -> str:
    """The path of *url* with identifiers replaced: ``/users/12/posts`` and ``/users/7/posts`` run the same code."""
    path = urlparse(url).path or "/"
    return "/".join("{id}" if _IDENTIFIER_RE.fullmatch(part) else part for part in path.split("/"))


def select_points(urls: list[str], forms: list[Form] | None = None) -> tuple[list[InputPoint], int]:
    """The inputs to test among *urls* and *forms*, and how many were left out to bound the scan.

    A name is tested on every endpoint that takes it, since ``/product?id=`` and ``/invoice?id=`` run
    different code. The first endpoint of each name comes first, so that a module which limits itself
    still covers every name; the others are capped (a site-wide ``?lang=`` would otherwise take the
    whole budget), and anti-CSRF tokens and framework state are tested once."""
    first: list[InputPoint] = []
    others: list[InputPoint] = []
    seen: set[tuple[str, str, str, str]] = set()
    per_name: dict[str, int] = {}
    skipped = 0

    candidates = [InputPoint(name, url) for url in urls
                  for name in parse_qs(urlparse(url).query, keep_blank_values=True)]
    candidates += [InputPoint(name, form.action, form) for form in forms or [] for name in form.fields]
    for point in candidates:
        method = "POST" if point.form and point.form.method == "post" else "GET"
        key = (method, urlparse(point.url).netloc, point.endpoint, point.name)
        if key in seen:
            continue
        seen.add(key)
        count = per_name[point.name] = per_name.get(point.name, 0) + 1
        if count == 1:
            first.append(point)
        elif _PLUMBING_RE.search(point.name):
            continue
        elif count > MAX_ENDPOINTS_PER_NAME or len(others) >= MAX_EXTRA_POINTS:
            skipped += 1
        else:
            others.append(point)
    return first + others, skipped


def param_points(engine: ScanEngine) -> list[InputPoint]:
    """The query parameters to test (see :func:`select_points`)."""
    return select_points(param_urls(engine))[0]


def input_points(engine: ScanEngine) -> list[InputPoint]:
    """The query parameters and form fields to test (see :func:`select_points`)."""
    points, skipped = select_points(param_urls(engine), engine.get_crawl().forms)
    if skipped:
        logger.debug(f"inputs: {len(points)} selected, {skipped} more endpoint(s) taking an already tested name left out")
    return points


def make_injector(engine: ScanEngine, point: InputPoint) -> Injector:
    """The injector sending payloads into *point*."""
    if point.form is not None:
        return Injector(
            label=f"form field '{point.name}' ({point.form.method.upper()} {point.form.action})",
            param=point.name, inject=_form_inject(engine, point.form, point.name), proof=None,
            title=point.title, orig=(point.form.fields.get(point.name) or "1"))
    orig = (parse_qs(urlparse(point.url).query, keep_blank_values=True).get(point.name) or ["1"])[0] or "1"
    return Injector(
        label=f"URL parameter '{point.name}' of {point.endpoint}", param=point.name,
        inject=partial(_url_inject, engine, point.url, point.name),
        proof=partial(inject_param, point.url, point.name), url=point.url, title=point.title, orig=orig)


def iter_injectors(engine: ScanEngine) -> list[Injector]:
    """An injector for every URL parameter and form field to test."""
    return [make_injector(engine, point) for point in input_points(engine)]
