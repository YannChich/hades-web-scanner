"""
host_header — detect Host-header injection and web-cache-poisoning *indicators*.

Many frameworks build absolute URLs (password-reset links, redirects, canonical tags, loaded script
`src`s) from the request's ``Host`` header — or from a header a front-end cache forwards unvalidated
(``X-Forwarded-Host`` and friends). When that value is attacker-controlled and reflected, it enables:

* **Password-reset / routing poisoning** — a reset link built from a spoofed ``Host`` points at the
  attacker's domain.
* **Web-cache poisoning** — if a reflected, *unkeyed* header is cached, every later visitor is served
  the poisoned response.
* **Open-redirect via Host** — a ``Location`` built from the spoofed ``Host``.

By default this module is **detection only**. It sends a handful of requests carrying a unique,
clearly-invalid sentinel host and reports *reflection* — the sentinel coming back in the body or a
``Location`` header — as an **indicator**. It never attempts to actually poison a cache or hijack a
reset flow. Because the sentinel is random and clearly bogus, a reflection can't come from the clean
baseline, so there are no false positives from pages that merely echo their own hostname.

**Gated cache-poisoning confirmation (``--exploit``).** When a body reflection comes through an
*unkeyed* forwarded header, ``--exploit`` adds a safe proof step: against a unique **cache-buster**
URL (so the real page is never touched), Hades sends a harmless ``.invalid`` marker in that header,
then re-requests the same URL **without** the header; if the marker is still served it was cached, so
web-cache poisoning is confirmed and the finding is upgraded to HIGH ``verified``. No malicious payload
is ever stored and no live cache entry for a real URL is affected.
"""
from __future__ import annotations

import secrets
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "host_header"

# Headers a front-end / CDN / reverse proxy may forward to the app unvalidated ("unkeyed" inputs:
# usually not part of the cache key, which is exactly what makes them cache-poisoning vectors).
_FORWARD_HEADERS: tuple[str, ...] = (
    "X-Forwarded-Host",
    "X-Forwarded-Server",
    "X-Host",
    "X-Forwarded-For-Host",
    "Forwarded",
)


def _sentinel() -> str:
    """A unique, clearly-invalid host that cannot legitimately appear in a clean response."""
    return f"hades-hhi-{secrets.token_hex(4)}.invalid"


def _safe_request(engine: ScanEngine, headers: dict[str, str]) -> httpx.Response | None:
    """One GET of the scan root with custom headers, redirects NOT followed (so we can read Location)."""
    try:
        return engine.request("GET", engine.url, headers=headers, follow_redirects=False)
    except httpx.HTTPError as exc:
        logger.debug(f"host_header: {engine.url} with {list(headers)} → {exc}")
        return None


def _location(resp: httpx.Response) -> str:
    return resp.headers.get("location", "") or ""


def _reflected_where(resp: httpx.Response | None, sentinel: str) -> str | None:
    """Return 'redirect Location', 'response body', or None — where the sentinel came back."""
    if resp is None or ev.is_block_page(resp):
        return None
    if sentinel.lower() in _location(resp).lower():
        return "redirect Location"
    try:
        if sentinel.lower() in resp.text.lower():
            return "response body"
    except Exception:  # noqa: BLE001 — unreadable body is not a reflection signal
        return None
    return None


def _cache_marker() -> str:
    """A unique, harmless marker host for the cache-poisoning confirmation (never a payload)."""
    return f"hades-cp-{secrets.token_hex(6)}.invalid"


def _with_cache_buster(url: str, token: str) -> str:
    """Append a unique ``hades_cb`` query param so only a throwaway URL variant is ever cached."""
    p = urlparse(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q["hades_cb"] = token
    return urlunparse(p._replace(query=urlencode(q)))


def _confirm_cache_poison(engine: ScanEngine, vector: str) -> dict[str, str] | None:
    """Gated (``--exploit``) confirmation that an unkeyed-header reflection is actually cacheable.

    The standard safe PoC: against a **cache-buster** URL that nobody else requests, send one request
    carrying a unique harmless marker in the unkeyed ``vector`` header, then request the *same* URL again
    **without** the header. If the marker comes back on the second, header-less request it can only have
    been served from cache — proving the unkeyed input is cached (web-cache poisoning). The marker is a
    bogus ``.invalid`` host, never a script or redirect payload, and the cache buster means the real page
    is never poisoned. Returns proof detail on confirmation, else None (never fabricates).
    """
    marker = _cache_marker()
    cb = secrets.token_hex(8)
    url = _with_cache_buster(engine.url, cb)
    value = f"host={marker}" if vector == "Forwarded" else marker
    # 1) Prime: the poisoning request must itself reflect the marker (sanity — else nothing to cache).
    r1 = _safe_request_url(engine, url, {vector: value})
    if r1 is None or marker.lower() not in _body(r1):
        return None
    # 2) Clean re-request of the same cache-buster URL with NO injected header.
    r2 = _safe_request_url(engine, url, {})
    if r2 is None or marker.lower() not in _body(r2):
        return None
    cache_status = (r2.headers.get("x-cache") or r2.headers.get("cf-cache-status")
                    or r2.headers.get("age") or "")
    return {"marker": marker, "cache_buster": cb, "cache_status": cache_status}


def _body(resp: httpx.Response) -> str:
    try:
        return resp.text.lower()
    except Exception:  # noqa: BLE001 — unreadable body → treat as empty
        return ""


def _safe_request_url(engine: ScanEngine, url: str, headers: dict[str, str]) -> httpx.Response | None:
    try:
        return engine.request("GET", url, headers=headers, follow_redirects=False)
    except httpx.HTTPError as exc:
        logger.debug(f"host_header: cache-poison GET {url} with {list(headers)} → {exc}")
        return None


def _finding(vector: str, where: str, sentinel: str, resp: httpx.Response,
             cache_poison: dict[str, str] | None = None) -> Finding:
    in_location = where == "redirect Location"
    # A spoofed value steering a redirect is the higher-impact shape (reset-link / open-redirect
    # poisoning); body reflection is a cache-poisoning *candidate*. Both are reported as indicators —
    # active cache-poisoning confirmation stays behind --exploit.
    severity = Severity.MEDIUM if in_location else Severity.LOW
    impact = ("it is used to build a redirect target (Location) — enabling password-reset-link "
              "poisoning or an open redirect"
              if in_location else
              "it is reflected into the response body (e.g. an absolute URL, canonical tag or script "
              "src) — a web-cache-poisoning candidate if the response is cacheable")
    indicator = (f"sentinel host '{sentinel}' sent via {vector} came back in the {where}")
    raw: dict[str, object] = {
        "vector": vector, "reflected_in": where, "sentinel": sentinel,
        "confidence": "high", "verified": True,
        "verification": f"sentinel reflected in the {where} (concrete request/response proof)",
        "evidence": ev.from_response(resp, indicator=indicator)}

    title = f"Host-Header Injection Indicator via {vector} ({where})"
    description = (f"The value supplied in the '{vector}' header is reflected by {engine_url(resp)}: "
                   f"a unique sentinel host was injected and {impact}. This is reported as an "
                   "indicator — Hades did not attempt to poison a cache or hijack a reset flow.")

    # --exploit confirmation: the unkeyed header's value survives into a cache and is served to a
    # request that never sent it → web-cache poisoning PROVEN. Upgrade MEDIUM/LOW → HIGH.
    if cache_poison is not None:
        severity = Severity.HIGH
        title = f"Web-Cache Poisoning Confirmed via {vector}"
        description = (
            f"The value supplied in the unkeyed '{vector}' header is reflected by {engine_url(resp)} "
            "and is cached: under --exploit, Hades sent a unique harmless marker on a cache-buster URL, "
            "then re-requested the same URL with no injected header and still received the marker — so "
            "it was served from cache. Every later visitor to that cached URL would be served the "
            "attacker-controlled value. No malicious payload was ever stored (the marker is a bogus "
            ".invalid host) and only a throwaway cache-buster URL was affected.")
        raw["cache_poisoning_confirmed"] = True
        raw["cache_marker"] = cache_poison["marker"]
        raw["cache_buster"] = cache_poison["cache_buster"]
        if cache_poison.get("cache_status"):
            raw["cache_status"] = cache_poison["cache_status"]
        raw["verification"] = (
            "a unique marker injected via the unkeyed header on a cache-buster URL was served back on a "
            "later request that did not send it — the response was cached (web-cache poisoning proven)")

    return Finding(
        module=MODULE,
        title=title,
        description=description,
        severity=severity,
        recommendation=("Validate the Host header against an allowlist of expected hostnames and reject "
                        "unknown values; build absolute URLs from server-side configuration, not from "
                        "the request. Do not trust X-Forwarded-* headers unless set by a controlled "
                        "proxy, and ensure such headers are part of the cache key (or stripped) at the "
                        "CDN/edge."),
        raw=raw,
    )


def engine_url(resp: httpx.Response) -> str:
    """Best-effort origin for the description (the request we actually sent)."""
    try:
        p = urlparse(str(resp.request.url))
        return f"{p.scheme}://{p.netloc}"
    except Exception:  # noqa: BLE001
        return "the target"


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []

    # 1) Override the real Host header with a bogus sentinel.
    s_host = _sentinel()
    resp = _safe_request(engine, {"Host": s_host})
    where = _reflected_where(resp, s_host)
    if where and resp is not None:
        findings.append(_finding("Host", where, s_host, resp))

    # 2) Keep the real Host, smuggle the sentinel through each forwarded-host header in turn.
    exploit = getattr(engine, "exploit", False)
    for header in _FORWARD_HEADERS:
        s = _sentinel()
        value = f"{s}" if header != "Forwarded" else f"host={s}"
        r = _safe_request(engine, {header: value})
        w = _reflected_where(r, s)
        if w and r is not None:
            # A body reflection via an *unkeyed* header is the cache-poisoning shape: under --exploit,
            # try to confirm the reflection is actually cached (verified proof), else stay an indicator.
            cache_poison = (_confirm_cache_poison(engine, header)
                            if exploit and w == "response body" else None)
            findings.append(_finding(header, w, s, r, cache_poison))

    if not findings:
        return [Finding(MODULE, "Host-Header Injection: No Reflection Detected",
                        "Injected a unique sentinel host via the Host header and common "
                        "X-Forwarded-* headers; none was reflected in the body or a redirect "
                        "Location. No Host-header injection indicator found.",
                        Severity.INFO, "",
                        {"vectors_tested": 1 + len(_FORWARD_HEADERS), "confidence": "high"})]
    logger.info(f"host_header: {len(findings)} reflection indicator(s)")
    return findings
