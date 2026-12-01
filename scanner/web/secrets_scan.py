"""
secrets_scan — passive hunt for exposed cloud / SaaS credentials in crawled responses (CWE-798/312).

Secrets hard-coded into client-side HTML, inline JavaScript or exposed config are one of the highest-
impact findings on a web target: an AWS access key, a GitHub token, a Stripe live key or a PEM private
key shipped to the browser hands an attacker the owner's cloud account, source repositories, payment
stack or TLS identity. OWASP covers this under A05 misconfiguration / A02 cryptographic failures;
CWE-798 *Use of Hard-coded Credentials* and CWE-312 *Cleartext Storage of Sensitive Information*.

This complements ``llm_recon`` (which hunts **AI-provider** keys specifically): here Hades looks for
general cloud and SaaS credentials. The page scan is **passive and detection-only** — it parses HTML
Hades already fetched and never submits or replays a found credential. In an active profile (not
passive / safe mode) it additionally fetches sibling ``.js.map`` **sourcemaps** and scans their
un-minified ``sourcesContent``, where a secret stripped of its string context by minification is often
readable again. To stay low false-positive:

* each provider pattern is specific (a distinctive prefix/shape), not a bare "40 hex chars";
* a Shannon-entropy floor and a placeholder filter drop obvious fakes
  (``your_api_key_here``, ``xxxxxxxx``, ``AKIAIOSFODNN7EXAMPLE``);
* the generic ``name = "value"`` rule only fires on a secret-looking variable name AND a high-entropy
  value;
* every reported value is **redacted** (prefix + length) — Hades never prints the full secret.

JWTs and AI-provider keys (including Google's ``AIza`` keys) are intentionally left to
``jwt_attacks`` / ``llm_recon`` so a single scan does not double-report the same string. The
non-AI Google secrets here (OAuth client secret ``GOCSPX-``, access token ``ya29.``) do not overlap.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "secrets_scan"

_MAX_EXAMPLES = 10
_MAX_SOURCEMAPS = 8          # cap sourcemap fetches in the gated active pass
_SOURCEMAP_HINT = re.compile(r"(?i)//[#@]\s*sourceMappingURL=([^\s'\"]+)")

# Obvious non-secrets: documentation placeholders and well-known example values.
_PLACEHOLDER_RE = re.compile(
    r"(?i)\b(?:example|examples|placeholder|your[_-]?|my[_-]?|dummy|sample|test|fake|changeme|"
    r"redacted|xxxx+|0{8,}|1234567|abcdef|insert[_-]?|replace[_-]?|todo|none|null)\b")
# AWS's canonical docs key — must never be flagged.
_AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"


def _shannon(s: str) -> float:
    """Shannon entropy in bits/char — a cheap randomness proxy to reject low-entropy placeholders."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_fake(secret: str) -> bool:
    if secret == _AWS_EXAMPLE:
        return True
    if len(set(secret)) < 6:                       # "aaaaaaaa", "12121212" …
        return True
    if _PLACEHOLDER_RE.search(secret):
        return True
    return False


def _redact(secret: str) -> str:
    """Show enough to recognise the kind of secret, never enough to use it."""
    s = secret.strip().strip("'\"")
    if len(s) <= 10:
        return f"{s[:2]}…({len(s)} chars)"
    return f"{s[:4]}…{s[-2:]} ({len(s)} chars)"


@dataclass
class _Rule:
    provider: str
    severity: Severity
    pattern: "re.Pattern[str]"
    group: int = 0          # which capture group holds the secret (0 = whole match)
    min_entropy: float = 2.5
    min_len: int = 0


# Distinctive, prefix-anchored patterns — specific enough to stand alone. AI-provider keys (sk-ant,
# sk-proj, gsk_, AIza, hf_, …) and JWTs are deliberately omitted (owned by llm_recon / jwt_attacks).
_RULES: list[_Rule] = [
    _Rule("AWS Access Key ID",        Severity.HIGH,     re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    _Rule("AWS Secret Access Key",    Severity.CRITICAL,
          re.compile(r"(?i)aws.{0,40}?['\"]([A-Za-z0-9/+]{40})['\"]"), group=1, min_entropy=4.0, min_len=40),
    _Rule("GitHub Token",             Severity.CRITICAL, re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b")),
    _Rule("GitHub Fine-grained PAT",  Severity.CRITICAL, re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    _Rule("GitLab PAT",               Severity.CRITICAL, re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    _Rule("Slack Token",              Severity.HIGH,     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    _Rule("Slack Webhook",            Severity.MEDIUM,
          re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+"),
          min_entropy=3.0),
    _Rule("Stripe Live Secret Key",   Severity.CRITICAL, re.compile(r"\b[rs]k_live_[A-Za-z0-9]{24,}\b")),
    _Rule("Stripe Test Secret Key",   Severity.MEDIUM,   re.compile(r"\b[rs]k_test_[A-Za-z0-9]{24,}\b")),
    _Rule("Twilio API Key",           Severity.HIGH,     re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    _Rule("SendGrid API Key",         Severity.CRITICAL,
          re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), min_entropy=3.5),
    _Rule("Mailgun API Key",          Severity.HIGH,     re.compile(r"\bkey-[0-9a-f]{32}\b")),
    _Rule("npm Access Token",         Severity.HIGH,     re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    _Rule("PyPI Upload Token",        Severity.HIGH,     re.compile(r"\bpypi-AgEIcHlwaS[A-Za-z0-9_-]{50,}\b")),
    _Rule("Square Access Token",      Severity.HIGH,     re.compile(r"\b(?:sq0atp|EAAA)[A-Za-z0-9_-]{22,}\b")),
    _Rule("DigitalOcean PAT",         Severity.HIGH,     re.compile(r"\bdop_v1_[a-f0-9]{64}\b")),
    _Rule("Azure Storage Conn String",Severity.CRITICAL,
          re.compile(r"DefaultEndpointsProtocol=https;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]{40,}"),
          min_entropy=3.5),
    _Rule("Private Key (PEM)",        Severity.CRITICAL,
          re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), min_entropy=0.0),
    # ── Added breadth (all distinctive prefixes; AI/Google-AI AIza keys stay with llm_recon) ──
    _Rule("Shopify Access Token",     Severity.CRITICAL,
          re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b"), min_entropy=3.0),
    _Rule("Google OAuth Client Secret", Severity.HIGH,
          re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{28}\b"), min_entropy=3.0),
    _Rule("Google OAuth Access Token", Severity.HIGH,
          re.compile(r"\bya29\.[A-Za-z0-9_-]{30,}"), min_entropy=3.5, min_len=35),
    _Rule("Mailchimp API Key",        Severity.HIGH,
          re.compile(r"\b[0-9a-f]{32}-us[0-9]{1,2}\b"), min_entropy=3.0),
    _Rule("Postman API Key",          Severity.HIGH,
          re.compile(r"\bPMAK-[0-9a-f]{24}-[0-9a-f]{34}\b"), min_entropy=3.0),
    _Rule("Telegram Bot Token",       Severity.MEDIUM,
          re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{32,}\b"), min_entropy=3.0),
    # Generic catch-all: a secret-looking variable name assigned a high-entropy literal.
    _Rule("Generic Hard-coded Secret",Severity.MEDIUM,
          re.compile(r"(?i)(?:api[_-]?key|secret|passwd|password|auth[_-]?token|access[_-]?token|"
                     r"client[_-]?secret|private[_-]?key)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9+/_=.-]{16,})['\"]"),
          group=1, min_entropy=3.3, min_len=16),
]


def _finding(rule: _Rule, red: str, pages: list[str]) -> Finding:
    """*red* is the already-redacted secret (prefix + length) — the full value never reaches here."""
    examples = pages[:_MAX_EXAMPLES]
    more = len(pages) - len(examples)
    evidence = [ev.note(f"{rule.provider}: {red}")]
    evidence += [ev.note(f"page: {u}") for u in examples]
    if more > 0:
        evidence.append(ev.note(f"… and {more} more page(s)"))
    return Finding(
        module=MODULE,
        title=f"Exposed Secret: {rule.provider}",
        description=(
            f"A {rule.provider} ({red}) is exposed in client-accessible content on {len(pages)} "
            "page(s). Hard-coded credentials shipped to the browser can be lifted by anyone who views "
            "the source and used directly against the provider — cloud/account takeover, repository or "
            "payment access, or impersonation (CWE-798 / CWE-312). Detection is passive and the value "
            "is redacted; Hades never used or replayed it."),
        severity=rule.severity,
        recommendation=(
            "Treat this secret as compromised: revoke/rotate it now, then move all credentials "
            "server-side (environment variables or a secrets manager) and inject them at request time "
            "— never embed a secret in HTML, JS bundles or client config. Add pre-commit/CI secret "
            "scanning (gitleaks, trufflehog) to stop regressions."),
        raw={"provider": rule.provider, "secret": red, "pages": len(pages), "examples": examples,
             "confidence": "high", "evidence": evidence},
    )


def _accept(rule: _Rule, value: str) -> bool:
    if rule.min_len and len(value) < rule.min_len:
        return False
    if _looks_fake(value):
        return False
    # PEM blocks are self-evidently secret; entropy on the header is meaningless.
    if rule.min_entropy > 0 and _shannon(value) < rule.min_entropy:
        return False
    return True


def _scan_text(text: str, source: str,
               hits: dict[tuple[str, str], list[str]],
               rule_by_key: dict[tuple[str, str], _Rule]) -> None:
    """Scan *text* (from *source*) against every rule, recording accepted, redacted hits."""
    for rule in _RULES:
        for m in rule.pattern.finditer(text):
            value = m.group(rule.group)
            if not value or not _accept(rule, value):
                continue
            key = (rule.provider, _redact(value))
            hits.setdefault(key, [])
            if source not in hits[key]:
                hits[key].append(source)
            rule_by_key[key] = rule


def _sourcemap_urls(pages: dict[str, str]) -> list[str]:
    """Candidate .js.map URLs: an explicit sourceMappingURL hint, else <js-url>.map."""
    out: list[str] = []
    seen: set[str] = set()
    for url, body in pages.items():
        candidates: list[str] = []
        if body:
            for m in _SOURCEMAP_HINT.finditer(body):
                ref = m.group(1).strip()
                if ref and not ref.startswith("data:"):     # skip inlined data: sourcemaps (already in body)
                    candidates.append(urljoin(url, ref))
        if urlparse(url).path.endswith(".js"):
            candidates.append(url + ".map")
        for c in candidates:
            if c not in seen:
                seen.add(c)
                out.append(c)
        if len(out) >= _MAX_SOURCEMAPS:
            break
    return out[:_MAX_SOURCEMAPS]


def _scan_sourcemaps(engine: ScanEngine, pages: dict[str, str],
                     hits: dict[tuple[str, str], list[str]],
                     rule_by_key: dict[tuple[str, str], _Rule]) -> int:
    """Gated active pass: fetch .js.map files and scan their un-minified ``sourcesContent``.

    Minified production bundles routinely strip the string context a secret needs to be recognised;
    the sibling sourcemap often ships the original, readable source. Returns the number of maps read.
    """
    read = 0
    for map_url in _sourcemap_urls(pages):
        try:
            resp = engine.request("GET", map_url)
        except httpx.HTTPError as exc:
            logger.debug(f"secrets_scan: sourcemap {map_url} → {exc}")
            continue
        if resp is None or resp.status_code != 200:
            continue
        try:
            data = json.loads(resp.text)
        except Exception:  # noqa: BLE001 — not a JSON sourcemap
            continue
        contents = data.get("sourcesContent") if isinstance(data, dict) else None
        if not isinstance(contents, list):
            continue
        read += 1
        blob = "\n".join(c for c in contents if isinstance(c, str))
        if blob:
            _scan_text(blob, f"{map_url} (sourcemap)", hits, rule_by_key)
    return read


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    # (provider, redacted value) → sources it appeared on. Keyed on the redaction so the same secret
    # across many pages collapses to one finding, and the full value never leaves this function twice.
    hits: dict[tuple[str, str], list[str]] = {}
    rule_by_key: dict[tuple[str, str], _Rule] = {}
    inspected = 0

    for url, html in pages.items():
        if not html:
            continue
        inspected += 1
        _scan_text(html, url, hits, rule_by_key)

    # Gated active pass: only when the engine is a real active scan (not passive/safe mode) and can
    # actually make requests. The passive page scan above is always run.
    profile = getattr(engine, "profile", None)
    can_request = callable(getattr(engine, "request", None))
    if can_request and profile not in (None, "passive"):
        try:
            active = not engine.is_safe_mode()
        except AttributeError:
            active = False
        if active:
            _scan_sourcemaps(engine, pages, hits, rule_by_key)

    findings = [_finding(rule_by_key[key], key[1], urls)
                for key, urls in hits.items()]

    if findings:
        logger.warning(f"secrets_scan: {len(findings)} exposed secret(s) in client-accessible content")
        order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
        findings.sort(key=lambda f: order.get(f.severity, 9))
        return findings

    detail = (f"Inspected {inspected} crawled page(s); no exposed cloud/SaaS credentials, tokens or "
              "private keys were found in client-accessible content."
              if inspected else
              "No pages were captured in the crawl, so there was nothing to scan for secrets.")
    return [Finding(MODULE, "Secrets Exposure: None Detected", detail,
                    Severity.INFO, "", {"pages": inspected, "confidence": "high"})]
