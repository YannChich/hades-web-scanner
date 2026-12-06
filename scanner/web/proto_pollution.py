"""
proto_pollution — server-side prototype-pollution / object-injection *indicator* (CWE-1321).

Many Node/JS back-ends (and some Python/PHP merge helpers) deep-merge request parameters into an
object. When they do so without guarding the special keys ``__proto__`` / ``constructor.prototype``,
an attacker can inject a property onto the *object prototype*, which every other object then inherits
— a prototype-pollution bug that can escalate to privilege bypass, DoS or, with the right gadget, RCE.

Confirming the full gadget chain is intrusive and app-specific, so Hades reports a conservative
**indicator**: it sends a benign nested key via ``?__proto__[<marker>]=<value>`` (and the
``constructor[prototype][<marker>]`` variant) and only flags the endpoint when the response reflects
that key back as a *bare* object field (``"<marker>":"<value>"`` / ``<marker>=<value>``) that a
baseline request did not contain. Both the marker and the value are unique random sentinels, and the
literal bracketed query string is excluded by the match shapes, so a server that merely echoes the
query cannot false-positive — the bare-key reflection only appears when the app parsed the bracket
notation into an object property and merged it.

Detection/heuristic only: the injected value is an inert token; nothing is executed. Active probing,
so it is skipped in safe mode. MEDIUM, ``verified`` from the reflection proof.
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

MODULE = "proto_pollution"

_MAX_PARAMS = 12          # cap probed parameters so a param-heavy target stays quick and quiet

# The two classic prototype-pollution injection vectors, as a (vector-key-prefix, label) pair.
_VECTORS: list[tuple[str, str]] = [
    ("__proto__", "__proto__[<key>]"),
    ("constructor][prototype", "constructor[prototype][<key>]"),
]


def _sentinel() -> str:
    """A unique, inert token that cannot legitimately appear in a clean response."""
    return f"hpp{secrets.token_hex(5)}"


def _injected_key(vector: str, marker: str) -> str:
    """Build the bracketed query key for a vector, e.g. ``__proto__[marker]`` or
    ``constructor[prototype][marker]`` (the stored vector uses ``][`` as its internal separator)."""
    if vector == "__proto__":
        return f"__proto__[{marker}]"
    return f"constructor[prototype][{marker}]"


def _polluted_url(url: str, key: str, value: str) -> str:
    """Rebuild *url* with an extra ``key=value`` pair appended; existing params kept as-is."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    pairs.append((key, value))
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def _reflects_bare_key(body: str, marker: str, value: str) -> bool:
    """True only when *body* contains the marker as a BARE object field mapped to *value* — never the
    literal ``[marker]=value`` query echo. These shapes require the brackets to be gone, which only
    happens when the app parsed the nested key into a real property."""
    low = body.lower()
    m, v = marker.lower(), value.lower()
    shapes = (f'"{m}":"{v}"', f'"{m}": "{v}"', f"'{m}':'{v}'", f"'{m}': '{v}'",
              f"{m}={v}", f"{m}: {v}", f"{m}:{v}")
    return any(s in low for s in shapes)


def _baseline(engine: ScanEngine, url: str) -> str | None:
    try:
        resp = engine.request("GET", url)
    except httpx.HTTPError as exc:
        logger.debug(f"proto_pollution: baseline GET {url} → {exc}")
        return None
    if resp is None or ev.is_block_page(resp):
        return None
    try:
        return resp.text
    except Exception:  # noqa: BLE001
        return None


def _probe(engine: ScanEngine, url: str, param: str) -> dict | None:
    """Probe one (url, param) with both pollution vectors; return a hit dict or None.

    *param* is only used to dedupe the work surface — the pollution payload is a NEW nested key added
    to the query, independent of the existing parameter's name."""
    base = _baseline(engine, url)
    for vector, label in _VECTORS:
        marker, value = _sentinel(), _sentinel()
        key = _injected_key(vector, marker)
        polluted = _polluted_url(url, key, value)
        try:
            resp = engine.request("GET", polluted)
        except httpx.HTTPError as exc:
            logger.debug(f"proto_pollution: GET {polluted} → {exc}")
            continue
        if resp is None or ev.is_block_page(resp):
            continue
        try:
            body = resp.text
        except Exception:  # noqa: BLE001
            continue
        # The value must be new (absent from the baseline) AND reflected as a bare object field.
        if base is not None and value.lower() in base.lower():
            continue
        if _reflects_bare_key(body, marker, value):
            return {"url": url, "param": param, "vector": label, "key": key,
                    "marker": marker, "value": value, "resp": resp}
    return None


def _discover(engine: ScanEngine) -> list[tuple[str, str]]:
    """Unique (url, param) pairs to probe, deduped by parameter name, capped at ``_MAX_PARAMS``.

    A parametrised URL is the natural host for the extra pollution key; the bare site root is also
    probed once so an API that merges the whole query is still covered when no param was crawled."""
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
    if not out:                                   # no parametrised URL discovered — probe the root once
        out.append((engine.url, "(root)"))
    return out


def _finding(hit: dict) -> Finding:
    url, label = hit["url"], hit["vector"]
    return Finding(
        module=MODULE,
        title=f"Prototype-Pollution Indicator: {label} merged at {urlparse(url).path or '/'}",
        description=(
            f"The endpoint deep-merges request parameters into an object without guarding the special "
            f"`{label}` key: a benign nested key injected via `{hit['key']}={hit['value']}` came back "
            "reflected as a bare object field, proving the bracket notation was parsed into a real "
            "property. This is the precondition for prototype pollution — polluting "
            "`Object.prototype` so every object inherits an attacker-controlled property, which can "
            "lead to authentication/authorisation bypass, denial of service, or remote code execution "
            "when a suitable gadget exists. Reported as an indicator: Hades injected only inert random "
            "sentinels and never attempted a gadget."),
        severity=Severity.MEDIUM,
        recommendation=(
            "Reject or strip the keys `__proto__`, `constructor` and `prototype` from any user input "
            "before merging it into an object. Prefer `Object.create(null)` / `Map` for user-controlled "
            "dictionaries, use a merge helper hardened against prototype pollution (or schema-validate "
            "the input shape), and freeze `Object.prototype` where feasible."),
        raw={"location": url, "parameter": hit["param"], "vector": label,
             "payload": f"{hit['key']}={hit['value']}", "confidence": "high", "verified": True,
             "verification": "injected nested key reflected back as a bare object field "
                             "(not the literal bracketed query echo)",
             "evidence": [ev.note(f"injected: {hit['key']}={hit['value']}"),
                          ev.note(f"reflected marker '{hit['marker']}' as a bare object field "
                                  f"= '{hit['value']}'")]
                         + ev.from_response(hit["resp"], indicator="merged prototype key reflected")},
    )


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        return [Finding(MODULE, "Prototype-Pollution Scan Skipped (Safe Mode)",
                        "Prototype-pollution probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    targets = _discover(engine)

    findings: list[Finding] = []
    seen: set[str] = set()
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_probe, engine, url, param): (url, param) for url, param in targets}
        for future in as_completed(futures):
            hit = future.result()
            if hit and hit["vector"] not in seen:     # one finding per distinct vector is enough
                seen.add(hit["vector"])
                findings.append(_finding(hit))

    if not findings:
        return [Finding(MODULE, "Prototype Pollution: None Detected",
                        f"Probed {len(targets)} parameter surface(s) with `__proto__` and "
                        "`constructor.prototype` nested keys; none was merged back into the response.",
                        Severity.INFO, "", {"params_tested": len(targets), "confidence": "high"})]
    logger.info(f"proto_pollution: {len(findings)} prototype-pollution indicator(s)")
    return findings
