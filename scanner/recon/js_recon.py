"""
js_recon — offensive JavaScript reconnaissance.

Fetches the JavaScript referenced by the crawled pages (plus inline scripts and the page
HTML itself) and mines it for two things a red team wants early:

  1. **Leaked secrets** — API keys, tokens and private keys hard-coded in front-end code
     (AWS, Google, Stripe, GitHub, Slack, SendGrid, Twilio, private keys, JWTs…).
  2. **Hidden endpoints / routes** — the requests and screens written in the code (see
     ``scanner/js_endpoints.py``) that no page links to.

Detection only: it reads files the site already serves. Secrets are redacted in the report.
"""
from __future__ import annotations

import re
from urllib.parse import unquote, urlparse

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.js_endpoints import Endpoint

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
    _order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: _order.get(f.severity.value, 9))
    logger.info(f"js_recon: scanned {len(sources)} source(s), {len(findings)} finding(s)")
    return findings
