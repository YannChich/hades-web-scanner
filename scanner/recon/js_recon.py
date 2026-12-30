"""
js_recon — offensive JavaScript reconnaissance.

Fetches the JavaScript referenced by the crawled pages (plus inline scripts and the page
HTML itself) and mines it for two things a red team wants early:

  1. **Leaked secrets** — API keys, tokens and private keys hard-coded in front-end code
     (AWS, Google, Stripe, GitHub, Slack, SendGrid, Twilio, private keys, JWTs…).
  2. **Hidden endpoints / routes** — the requests and screens written in the code (see
     ``scanner/js_endpoints.py``) that no page links to.
  3. **Fields the server must not trust** — a role, a price or an owner id that the code sends in a request.
  4. **Screens matched to their data** — a client-side route paired with the API call that loads it
     (same resource and parameter), so a tester sees a hidden screen and the request behind it together.

Detection only: it reads files the site already serves. Secrets are redacted in the report.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.js_endpoints import Endpoint
from scanner.js_sinks import (
    find_code_injection_sinks,
    find_document_domain_writes,
    find_dom_xss_sinks,
    find_framework_html_sinks,
    find_open_redirect_sinks,
    find_sensitive_storage_writes,
    find_unsafe_message_handlers,
)

MODULE = "js_recon"

_MAX_LISTED = 200
_MAX_EVIDENCE = 12

# (name, compiled pattern, severity). Patterns with a capture group expose the value in
# group(1); otherwise the whole match is the secret. Prefixes are specific to keep FP low.
_SECRETS: list[tuple[str, re.Pattern[str], Severity]] = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), Severity.CRITICAL),
    ("AWS Secret Access Key",
     re.compile(r"(?i)aws_secret_access_key['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9/+]{40})"), Severity.CRITICAL),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), Severity.HIGH),
    ("Google OAuth Client", re.compile(r"\b([0-9]+-[0-9a-z]{32}\.apps\.googleusercontent\.com)\b"), Severity.MEDIUM),
    ("Stripe Live Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"), Severity.CRITICAL),
    ("Stripe Restricted Key", re.compile(r"\b(rk_live_[0-9a-zA-Z]{24,})\b"), Severity.HIGH),
    ("GitHub Personal Token", re.compile(r"\b(ghp_[0-9A-Za-z]{36})\b"), Severity.CRITICAL),
    ("GitHub OAuth Token", re.compile(r"\b(gh[ous]_[0-9A-Za-z]{36})\b"), Severity.CRITICAL),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,48})\b"), Severity.CRITICAL),
    ("Slack Webhook", re.compile(r"(https://hooks\.slack\.com/services/[A-Za-z0-9/]+)"), Severity.HIGH),
    ("SendGrid API Key", re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), Severity.CRITICAL),
    ("Twilio Account SID", re.compile(r"\b(AC[0-9a-fA-F]{32})\b"), Severity.HIGH),
    ("Mailgun API Key", re.compile(r"\b(key-[0-9a-zA-Z]{32})\b"), Severity.HIGH),
    ("Square Access Token", re.compile(r"\b(sq0atp-[0-9A-Za-z_\-]{22})\b"), Severity.HIGH),
    ("Private Key Block",
     re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"), Severity.CRITICAL),
    ("Generic Secret Assignment",
     re.compile(r"(?i)(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|client[_-]?secret|"
                r"auth[_-]?token|password)['\"]?\s*[:=]\s*['\"]([0-9a-zA-Z_\-]{16,64})['\"]"),
     Severity.MEDIUM),
]

# Obvious non-secret placeholders to ignore (reduce false positives).
_PLACEHOLDER_RE = re.compile(
    r"(?i)your[_-]?api|example|xxxx|placeholder|<.*>|change[_-]?me|0{8,}|1234567|sample")


# Fields a server should decide by itself, matched on the whole name in snake_case.
_GUARDED_FIELDS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("privilege", re.compile(r"(?:user_)?roles?(?:_ids?|_names?)?|(?:is_)?(?:super_?)?admin|is_(?:staff|superuser|owner)|"
                             r"permissions?|privileges?|access_level|user_type|(?:is_|email_)verified|is_approved")),
    ("amount", re.compile(r"(?:unit_|total_|sub_|final_|sale_)?(?:price|amount|total|cost)(?:_cents)?|"
                          r"discount(?:_amount|_percent|_rate)?|balance|credits?")),
    ("owner", re.compile(r"(?:user|owner|account|customer|tenant|organi[sz]ation|org|created_by|author)_?id")),
)


def _redact(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "…"
    return f"{value[:4]}…{value[-4:]} ({len(value)} chars)"


# ---------------------------------------------------------------------------
# JavaScript collection
# ---------------------------------------------------------------------------

def _collect_sources(engine: ScanEngine) -> dict[str, str]:
    """Return {source_label: text} for every page (inline scripts included) and first-party JS file."""
    try:
        sources = dict(engine.get_crawl().pages)
        sources.update({url: script.text for url, script in engine.get_scripts().items()})
        # A served source map carries the original code, comments included.
        for source_map in engine.get_source_maps():
            original = "\n".join(f.content for f in source_map.files if f.content)
            if original:
                sources[f"{source_map.label} (source map)"] = original
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"js_recon: sources unavailable: {exc}")
        return {}
    return sources


# ---------------------------------------------------------------------------
# Mining
# ---------------------------------------------------------------------------

def _scan_secrets(sources: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for src, text in sources.items():
        for name, rx, sev in _SECRETS:
            for m in rx.finditer(text):
                value = m.group(1) if m.groups() else m.group(0)
                if _PLACEHOLDER_RE.search(value):
                    continue
                key = (name, value)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    module=MODULE,
                    title=f"Leaked Secret in JavaScript: {name}",
                    description=(
                        f"A {name} is hard-coded in front-end code at {src}: {_redact(value)}. "
                        "Anyone can read it from the browser and abuse the associated service."
                    ),
                    severity=sev,
                    recommendation=(
                        "Remove the secret from client-side code, move it server-side, and "
                        "rotate/revoke the exposed key immediately."
                    ),
                    raw={"type": name, "source": src, "secret": _redact(value),
                         "confidence": "high" if name != "Generic Secret Assignment" else "medium",
                         "attack": "T1552.001 Credentials in Files"},
                ))
    return findings


def _linked_paths(engine: ScanEngine) -> set[str]:
    """Paths a visitor reaches by following the site's own links and forms."""
    crawl = engine.get_crawl()
    urls = [*crawl.pages, *crawl.internal_links, *(form.action for form in crawl.forms)]
    return {unquote(urlparse(url).path).rstrip("/") or "/" for url in urls}


def _endpoint_finding(endpoints: list[Endpoint], title: str, intro: str, recommendation: str) -> Finding:
    ordered = sorted(endpoints, key=lambda e: (e.path, e.method))
    names = [str(e) for e in ordered]
    evidence = [ev.note(f"{e} ← {e.source}") for e in ordered[:_MAX_EVIDENCE]]
    if len(ordered) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(ordered) - _MAX_EVIDENCE} more"))
    return Finding(
        module=MODULE,
        title=title,
        description=f"{intro} " + ", ".join(names[:25]) + (" …" if len(names) > 25 else ""),
        severity=Severity.INFO,
        recommendation=recommendation,
        raw={"endpoints": list(dict.fromkeys(e.path for e in ordered))[:_MAX_LISTED],
             "requests": names[:_MAX_LISTED], "count": len(ordered), "confidence": "high",
             "attack": "T1595 Active Scanning", "evidence": evidence},
    )


def _guarded_field(name: str) -> str:
    """What the field *name* decides when it is one the server should set itself, or ''."""
    last = name.rpartition(".")[2]
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", last).lower().replace("-", "_").strip("_")
    return next((what for what, pattern in _GUARDED_FIELDS if pattern.fullmatch(words)), "")


def _scan_guarded_fields(engine: ScanEngine) -> list[Finding]:
    """Requests whose body sets a role, an amount or an owner: where to try mass assignment by hand.

    Covers both REST request bodies and GraphQL *mutation* variables — a mutation carrying a ``$role``,
    ``$amount`` or ``$ownerId`` is the same mass-assignment surface, just over GraphQL.
    """
    lines: list[str] = []
    requests: list[dict[str, object]] = []
    for item in sorted(engine.get_js_endpoints(), key=lambda e: (e.path, e.method)):
        fields = {name: what for name in item.body if (what := _guarded_field(name))}
        if fields:
            requests.append({"request": f"{item.method} {item.path}", "fields": list(fields), "source": item.source})
            lines.append(f"{item.method} {item.path}: "
                         + ", ".join(f"{name} ({what})" for name, what in fields.items()) + f" ← {item.source}")
    for op in sorted(engine.get_graphql_ops(), key=lambda o: (o.name, o.fields)):
        if not op.mutation:
            continue
        fields = {name: what for name in op.variables if (what := _guarded_field(name))}
        if fields:
            label = f"mutation {op.name}".strip() or "mutation"
            requests.append({"request": label, "fields": list(fields), "source": op.source})
            lines.append(f"{label}: "
                         + ", ".join(f"${name} ({what})" for name, what in fields.items()) + f" ← {op.source}")
    if not requests:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Sensitive Fields Sent by the Client ({len(requests)} request{'s' if len(requests) > 1 else ''})",
        description=(
            "The site's JavaScript sends fields that decide a privilege, an amount or an owner. This is only a "
            "problem if the server trusts them, which Hades did not test. With an account you may use, change "
            "their value and check that the server refuses it or ignores it: "
            + ", ".join(f"{r['request']}" for r in requests[:25]) + (" …" if len(requests) > 25 else "")),
        severity=Severity.INFO,
        recommendation=(
            "Compute prices, roles and ownership on the server from the session and the database, and accept only "
            "an explicit list of fields for each request."),
        cwe="CWE-915",
        owasp="A08:2021 Software and Data Integrity Failures",
        mitre=["T1190"],
        raw={"requests": requests[:_MAX_LISTED], "count": len(requests), "confidence": "medium",
             "evidence": evidence},
    )]


# Segments that are too generic to be a resource noun on their own (a bare match on one of these is noise).
_GENERIC_SEGMENTS = frozenset({"api", "rest", "gql", "graphql", "v1", "v2", "v3", "index", "app",
                               "public", "static", "assets", "admin", "internal", "private"})


def _path_signature(path: str) -> tuple[str, ...]:
    """Segments of *path* with every placeholder (``:id`` / ``{id}`` / ``*``) reduced to ``*``."""
    tokens: list[str] = []
    for seg in path.strip("/").split("/"):
        if not seg:
            continue
        placeholder = seg.startswith(":") or (seg.startswith("{") and seg.endswith("}")) or seg == "*"
        tokens.append("*" if placeholder else seg.lower())
    return tuple(tokens)


def _resource_suffix(sig: tuple[str, ...]) -> tuple[str, ...]:
    """The signature from its last literal (non-``*``) segment onward — the resource noun and its params."""
    last = max((i for i, tok in enumerate(sig) if tok != "*"), default=-1)
    return sig[last:] if last >= 0 else ()


def _routes_match_api(route_path: str, api_path: str) -> bool:
    """True when a client-side route and an API call share a resource noun and the same param tail.

    ``/admin/users/:id`` ↔ ``/api/users/{id}`` — different prefixes, same ``users`` resource and trailing
    ``{id}`` — is the signal; a bare generic noun (``/api`` ↔ ``/api/x``) is not enough.
    """
    suffix = _resource_suffix(_path_signature(route_path))
    if not suffix or (len(suffix) == 1 and suffix[0] in _GENERIC_SEGMENTS):
        return False
    return suffix == _resource_suffix(_path_signature(api_path))


def _scan_route_api_links(engine: ScanEngine) -> list[Finding]:
    """Pair each client-side route with the API call(s) that load its data (same resource + param tail).

    A hidden screen whose backing request is also visible in the code tells a tester exactly what data to
    probe for missing authorization — the screen and the request it drives, side by side. Passive: reads
    only the endpoints already mined from JavaScript.
    """
    endpoints = engine.get_js_endpoints()
    routes = [e for e in endpoints if e.route]
    calls = [e for e in endpoints if not e.route and e.method]
    if not routes or not calls:
        return []
    pairs: list[dict[str, object]] = []
    lines: list[str] = []
    for route in sorted(routes, key=lambda e: e.path):
        matched = [c for c in calls if _routes_match_api(route.path, c.path)]
        if not matched:
            continue
        requests = sorted({f"{c.method} {c.path}" for c in matched})
        pairs.append({"route": route.path, "api": requests, "source": route.source})
        lines.append(f"{route.path}  →  {', '.join(requests)}")
    if not pairs:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Client Routes Mapped to Their API Calls ({len(pairs)})",
        description=(
            "Hades matched client-side screens to the API requests that load their data, by resource and "
            "parameter. Where a screen is restricted (an admin or back-office route) but its API call is "
            "reachable, the data sits behind nothing but a hidden URL. With an account you may use — or "
            "none — call each request directly and confirm the server enforces authorization: "
            + "; ".join(lines[:25]) + (" …" if len(lines) > 25 else "")),
        severity=Severity.INFO,
        recommendation=(
            "Enforce authentication and object-level authorization on the API behind every screen; hiding "
            "the route or the endpoint in the client protects neither."),
        cwe="CWE-639",
        owasp="A01:2021 Broken Access Control",
        mitre=["T1595"],
        raw={"pairs": pairs[:_MAX_LISTED], "count": len(pairs), "confidence": "medium", "evidence": evidence},
    )]


def _first_party_sources(engine: ScanEngine) -> dict[str, str]:
    """{label: code} for the target's *own* JavaScript — recovered originals, non-library files and the
    inline scripts in each page. Published library builds are left out: their client-side sinks (an embed
    widget, an analytics shim) say nothing about this site and would only add noise to a taint lead."""
    sources: dict[str, str] = {}
    try:
        for source_map in engine.get_source_maps():
            for file in source_map.own_files():
                if file.content:
                    sources[f"{file.path} (source map)"] = file.content
        for url, script in engine.get_scripts().items():
            if not script.is_library:
                sources[url] = script.text
        for url, html in engine.get_crawl().pages.items():
            sources.setdefault(url, html or "")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"js_recon: first-party sources unavailable: {exc}")
    return sources


def _scan_open_redirect(sources: dict[str, str]) -> list[Finding]:
    """DOM open redirects: a navigation sink driven by an attacker-influenced URL, read statically."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()
    for label, code in sources.items():
        for sink in find_open_redirect_sinks(code):
            dedup = (sink.sink, sink.source, label)
            if dedup in seen:
                continue
            seen.add(dedup)
            hits.append({"sink": sink.sink, "source": sink.source, "where": label, "snippet": sink.snippet})
            lines.append(f"{sink.sink} ← {sink.source}  ({label}): {sink.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"DOM Open-Redirect Sink in JavaScript ({len(hits)})",
        description=(
            "The site's own JavaScript takes a URL from a value an attacker can control (a URL fragment or "
            "query string, document.referrer, window.name) and hands it to a navigation sink "
            "(location.assign/replace, a location assignment, window.open, a history.pushState/replaceState "
            "URL, or a dynamically-set anchor href/formAction) with no visible allowlist or "
            "scheme check. A crafted link — or, for window.name/postMessage, another page — can then send a "
            "visitor to any site, which is used for phishing and to capture an OAuth token carried in the URL. "
            "Confirm by loading the page with a crafted value and watching where the browser navigates: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.LOW,
        recommendation=(
            "Never navigate to a URL built from untrusted input. Allow only same-origin, relative paths, or "
            "an explicit allowlist of destinations; reject absolute URLs and non-http(s) schemes "
            "(javascript:, data:)."),
        cwe="CWE-601",
        owasp="A01:2021 Broken Access Control",
        mitre=["T1566.002"],
        raw={"sinks": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "attack": "T1566.002 Spearphishing Link", "evidence": evidence},
    )]


def _scan_dom_xss(sources: dict[str, str]) -> list[Finding]:
    """DOM-based XSS: an attacker-influenced URL reaching an HTML-execution sink, read statically."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()
    for label, code in sources.items():
        for sink in find_dom_xss_sinks(code):
            dedup = (sink.sink, sink.source, label)
            if dedup in seen:
                continue
            seen.add(dedup)
            hits.append({"sink": sink.sink, "source": sink.source, "where": label, "snippet": sink.snippet})
            lines.append(f"{sink.sink} ← {sink.source}  ({label}): {sink.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Potential DOM XSS Sink in JavaScript ({len(hits)})",
        description=(
            "The site's own JavaScript takes a value an attacker can control (a URL fragment or query "
            "string, document.referrer, window.name) and writes it into the page as HTML "
            "(innerHTML/outerHTML, insertAdjacentHTML, document.write or jQuery .html()) with no visible "
            "sanitiser between. If that path is reachable, a crafted URL runs attacker script in the "
            "victim's browser (DOM-based XSS). This is a static lead read from the code, not confirmed "
            "execution — Hades' browser pass (dom_xss) confirms the reachable cases. Confirm by loading the "
            "page with a crafted value and watching whether it executes: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.MEDIUM,
        recommendation=(
            "Never write untrusted input as HTML. Use textContent / safe DOM APIs, or sanitise with a "
            "vetted library (DOMPurify) before insertion; add a strict Content-Security-Policy and enforce "
            "Trusted Types for script sinks."),
        cwe="CWE-79",
        owasp="A03:2021 Injection",
        mitre=["T1059.007"],
        raw={"sinks": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "attack": "T1059.007 JavaScript", "evidence": evidence},
    )]


def _scan_framework_html(sources: dict[str, str]) -> list[Finding]:
    """Angular [innerHTML] / Vue v-html bindings fed an attacker-influenced source, read statically."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()
    any_bypass = False
    for label, code in sources.items():
        for sink in find_framework_html_sinks(code):
            dedup = (sink.sink, sink.source, label)
            if dedup in seen:
                continue
            seen.add(dedup)
            any_bypass = any_bypass or sink.bypass
            note = " [sanitizer bypassed]" if sink.bypass else ""
            hits.append({"framework": sink.framework, "sink": sink.sink, "source": sink.source,
                         "bypass": sink.bypass, "where": label, "snippet": sink.snippet})
            lines.append(f"{sink.framework} {sink.sink} ← {sink.source}{note}  ({label}): {sink.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Framework HTML-Binding Sink in Template ({len(hits)})",
        description=(
            "The site's own framework templates bind an attacker-influenced value (a URL fragment or query "
            "string, document.referrer, window.name, or a router query/param) straight into the page as raw "
            "HTML through Angular's [innerHTML]/bind-innerHTML or Vue's v-html. These escape hatches skip the "
            "framework's normal text escaping, so a reachable tainted value runs attacker script in the "
            "victim's browser (DOM-based XSS / client-side template-injection sink). Note: Angular normally "
            "sanitises [innerHTML] automatically, so a DomSanitizer.bypassSecurityTrust… call in the "
            "expression" + (" — present here —" if any_bypass else "") + " is what makes it exploitable; Vue's "
            "v-html never sanitises. This is a static lead read from the templates, not confirmed execution: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.LOW,
        recommendation=(
            "Prefer text interpolation ({{ }}) so the framework escapes the value. When raw HTML is "
            "unavoidable, sanitise it with a vetted library (DOMPurify, or Angular's DomSanitizer.sanitize — "
            "never bypassSecurityTrustHtml on untrusted input) before binding, and add a strict "
            "Content-Security-Policy with Trusted Types."),
        cwe="CWE-79",
        owasp="A03:2021 Injection",
        mitre=["T1059.007"],
        raw={"sinks": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "cwe_secondary": "CWE-1336", "attack": "T1059.007 JavaScript", "evidence": evidence},
    )]


def _scan_code_injection(sources: dict[str, str]) -> list[Finding]:
    """DOM code injection: an attacker-influenced URL reaching eval/Function/string-timer, read statically."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, str, str]] = set()
    for label, code in sources.items():
        for sink in find_code_injection_sinks(code):
            dedup = (sink.sink, sink.source, label)
            if dedup in seen:
                continue
            seen.add(dedup)
            hits.append({"sink": sink.sink, "source": sink.source, "where": label, "snippet": sink.snippet})
            lines.append(f"{sink.sink}() ← {sink.source}  ({label}): {sink.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Potential DOM Code Injection Sink in JavaScript ({len(hits)})",
        description=(
            "The site's own JavaScript takes a value an attacker can control (a URL fragment or query "
            "string, document.referrer, window.name) and runs it as code — eval(), new Function(), or a "
            "setTimeout/setInterval called with a string first argument — with no visible validation "
            "between. If that path is reachable, a crafted URL executes arbitrary attacker script in the "
            "victim's browser (DOM-based code injection — stronger than markup-only XSS). This is a static "
            "lead read from the code, not confirmed execution: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.MEDIUM,
        recommendation=(
            "Never pass untrusted input to eval, new Function, or a string-form setTimeout/setInterval. "
            "Parse data with JSON.parse, pass a real function (not a string) to timers, and dispatch on a "
            "fixed allowlist of actions; add a strict Content-Security-Policy that forbids 'unsafe-eval'."),
        cwe="CWE-95",
        owasp="A03:2021 Injection",
        mitre=["T1059.007"],
        raw={"sinks": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "attack": "T1059.007 JavaScript", "evidence": evidence},
    )]


def _scan_client_storage(sources: dict[str, str]) -> list[Finding]:
    """Security-sensitive values (token/JWT/API key) the code writes to local/sessionStorage (CWE-922)."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    # find_sensitive_storage_writes already dedups per script on (store, key) — the same granularity
    # reported here — and labels are unique, so no extra per-scan dedup is needed.
    for label, code in sources.items():
        for write in find_sensitive_storage_writes(code):
            hits.append({"store": write.store, "key": write.key, "where": label, "snippet": write.snippet})
            lines.append(f"{write.store}['{write.key}']  ({label}): {write.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"Sensitive Data Stored in Web Storage ({len(hits)})",
        description=(
            "The site's own JavaScript writes a security-sensitive value (a token, JWT, session id or API "
            "key) into localStorage or sessionStorage. Web Storage is readable by any JavaScript on the "
            "origin, so a single cross-site-scripting flaw can exfiltrate it in full; localStorage also "
            "persists after the browser closes, exposing it on a shared machine. Hades read only the key "
            "name from the code, never the value: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.LOW,
        recommendation=(
            "Keep session tokens in a cookie marked HttpOnly, Secure and SameSite so client script cannot "
            "read them; if Web Storage is unavoidable, store only short-lived, narrowly-scoped tokens and "
            "pair it with a strict Content-Security-Policy to limit XSS."),
        cwe="CWE-922",
        owasp="A02:2021 Cryptographic Failures",
        mitre=["T1539"],
        raw={"writes": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "attack": "T1539 Steal Web Session Cookie", "evidence": evidence},
    )]


def _scan_document_domain(sources: dict[str, str]) -> list[Finding]:
    """Explicit document.domain writes — a deliberate same-origin relaxation (CWE-1385/-346)."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    # find_document_domain_writes already dedups per script on the snippet, and labels are unique, so
    # no extra per-scan dedup is needed.
    for label, code in sources.items():
        for write in find_document_domain_writes(code):
            hits.append({"value": write.value, "where": label, "snippet": write.snippet})
            lines.append(f"document.domain = {write.value}  ({label})")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"document.domain Write Relaxes Same-Origin Policy ({len(hits)})",
        description=(
            "The site's own JavaScript assigns document.domain, which deliberately loosens the same-origin "
            "policy so pages sharing the parent domain can script each other. Once set, any page on a "
            "sibling subdomain — including one an attacker controls (via a subdomain takeover or a less "
            "trusted service on the same parent domain) — can reach into this page's DOM, read its data and "
            "drive its authenticated session. Browsers are deprecating this mechanism. Hades read the write "
            "statically: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.LOW,
        recommendation=(
            "Remove the document.domain assignment and use postMessage (with a strict origin allowlist) for "
            "legitimate cross-frame communication instead. If it cannot be removed yet, scope the shared "
            "parent domain to fully trusted subdomains only and set the Origin-Agent-Cluster header."),
        cwe="CWE-1385",
        owasp="A05:2021 Security Misconfiguration",
        mitre=["T1185"],
        raw={"writes": hits[:_MAX_LISTED], "count": len(hits), "confidence": "high",
             "attack": "T1185 Browser Session Hijacking", "evidence": evidence},
    )]


def _scan_postmessage(sources: dict[str, str]) -> list[Finding]:
    """window 'message' handlers that act on event.data without checking event.origin (CWE-346)."""
    lines: list[str] = []
    hits: list[dict[str, object]] = []
    # find_unsafe_message_handlers already dedups per script on (registration, snippet) — the same
    # granularity reported here — and labels are unique, so no extra per-scan dedup is needed.
    for label, code in sources.items():
        for handler in find_unsafe_message_handlers(code):
            hits.append({"registration": handler.registration, "param": handler.param,
                         "where": label, "snippet": handler.snippet})
            lines.append(f"{handler.registration} (param {handler.param})  ({label}): {handler.snippet}")
    if not hits:
        return []
    evidence = [ev.note(line) for line in lines[:_MAX_EVIDENCE]]
    if len(lines) > _MAX_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_EVIDENCE} more"))
    return [Finding(
        module=MODULE,
        title=f"postMessage Handler Without Origin Check ({len(hits)})",
        description=(
            "A window 'message' event handler reads event.data and acts on it but never checks event.origin. "
            "Any page that can open or embed this one can then post it a message and drive whatever the "
            "handler does — navigate, write to the DOM, change state or call privileged code. Confirm by "
            "posting a message from an unrelated origin and checking the handler runs: "
            + "; ".join(lines[:15]) + (" …" if len(lines) > 15 else "")),
        severity=Severity.LOW,
        recommendation=(
            "At the top of every 'message' handler, verify event.origin against an explicit allowlist of "
            "trusted origins before using event.data, and ignore messages from anywhere else."),
        cwe="CWE-346",
        owasp="A05:2021 Security Misconfiguration",
        mitre=["T1185"],
        raw={"handlers": hits[:_MAX_LISTED], "count": len(hits), "confidence": "medium",
             "attack": "T1185 Browser Session Hijacking", "evidence": evidence},
    )]


def _scan_endpoints(engine: ScanEngine) -> list[Finding]:
    linked = _linked_paths(engine)
    hidden = [e for e in engine.get_js_endpoints() if (e.path.rstrip("/") or "/") not in linked]
    calls = [e for e in hidden if not e.route]
    routes = [e for e in hidden if e.route]
    findings: list[Finding] = []
    if calls:
        findings.append(_endpoint_finding(
            calls, f"Hidden Endpoints Disclosed in JavaScript ({len(calls)})",
            "The site's JavaScript names endpoints that no page links to. They expand the attack surface "
            "(test them for authorization and injection; those read with parameters are fed to Hades' own "
            "injection modules):",
            "Ensure every referenced endpoint enforces authentication and authorization; do not "
            "rely on the URL being unknown."))
    if routes:
        findings.append(_endpoint_finding(
            routes, f"Unlinked Application Routes Disclosed in JavaScript ({len(routes)})",
            "The application's router declares screens that no page links to, such as back-office or "
            "unreleased ones. Open them without the expected role to check what the server returns:",
            "Hiding a screen in the client protects nothing: enforce access on the server for the data each "
            "route loads, and leave routes that are not released out of the build."))
    return findings


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    sources = _collect_sources(engine)
    if not sources:
        return []
    findings = _scan_secrets(sources)
    findings.extend(_scan_endpoints(engine))
    findings.extend(_scan_route_api_links(engine))
    findings.extend(_scan_guarded_fields(engine))
    own = _first_party_sources(engine)
    findings.extend(_scan_open_redirect(own))
    findings.extend(_scan_dom_xss(own))
    findings.extend(_scan_framework_html(own))
    findings.extend(_scan_code_injection(own))
    findings.extend(_scan_postmessage(own))
    findings.extend(_scan_client_storage(own))
    findings.extend(_scan_document_domain(own))
    _order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: _order.get(f.severity.value, 9))
    logger.info(f"js_recon: scanned {len(sources)} source(s), {len(findings)} finding(s)")
    return findings
