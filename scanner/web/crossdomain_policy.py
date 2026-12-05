"""
crossdomain_policy — audit legacy cross-domain policy files for overly-permissive rules (CWE-942).

Two legacy client-runtime policy files still turn up on real targets and are routinely flagged by
ZAP and Burp:

* ``/crossdomain.xml`` — Adobe Flash / Adobe AIR cross-domain policy. A ``<allow-access-from
  domain="*">`` entry lets a SWF hosted on *any* origin read responses from this host, carrying the
  victim's cookies — a cross-origin data-theft primitive equivalent to a wildcard CORS policy.
* ``/clientaccesspolicy.xml`` — Microsoft Silverlight cross-domain policy. A ``<domain uri="*"/>``
  under ``<allow-from>`` is the Silverlight equivalent.

The existing ``dir_scan`` only reports that ``crossdomain.xml`` *exists*; nobody parses it, so a
wildcard policy left behind by a decommissioned Flash app goes unnoticed. This module fetches both
files over the engine (scope, rate-limiting and auth all apply) and parses them for the permissive
constructs below. It is **detection / posture only** — it never changes anything — and a finding is
raised only when a wildcard rule is actually present (``verified`` from the parsed rule), so a
restrictive policy is reported as INFO context rather than a problem.

Permissive constructs flagged (CWE-942, A05 Security Misconfiguration):

* crossdomain.xml ``<allow-access-from domain="*">``          — any SWF origin can read data (MEDIUM)
* crossdomain.xml ``<site-control permitted-cross-domain-policies="all">`` — any policy file trusted (MEDIUM)
* crossdomain.xml ``<allow-http-request-headers-from domain="*" headers="*">`` — any origin, any header (MEDIUM)
* clientaccesspolicy.xml ``<domain uri="*"/>``                — any Silverlight origin can read data (MEDIUM)

The XML is parsed with a tolerant regex scanner (no entity resolution), so this module can never be
turned into an XXE vector against the scanner host by a hostile response body.
"""
from __future__ import annotations

import re

import httpx
from loguru import logger

from scanner.engine import Finding, Severity, ScanEngine

MODULE = "crossdomain_policy"

_CROSSDOMAIN_PATH = "/crossdomain.xml"
_CLIENTACCESS_PATH = "/clientaccesspolicy.xml"

# Tolerant attribute scanners — case-insensitive, quote-agnostic, whitespace-tolerant. We never hand
# the body to a real XML parser (no entity resolution → no XXE against the scanner).
_ALLOW_ACCESS_RE = re.compile(
    r"<allow-access-from\b[^>]*\bdomain\s*=\s*([\"'])(?P<domain>.*?)\1", re.I | re.S)
_SITE_CONTROL_RE = re.compile(
    r"<site-control\b[^>]*\bpermitted-cross-domain-policies\s*=\s*([\"'])(?P<value>.*?)\1", re.I | re.S)
_HEADERS_FROM_RE = re.compile(
    r"<allow-http-request-headers-from\b[^>]*\bdomain\s*=\s*([\"'])(?P<domain>.*?)\1[^>]*", re.I | re.S)
_HEADERS_ATTR_RE = re.compile(r"\bheaders\s*=\s*([\"'])(?P<headers>.*?)\1", re.I | re.S)
_CA_DOMAIN_RE = re.compile(
    r"<domain\b[^>]*\buri\s*=\s*([\"'])(?P<uri>.*?)\1", re.I | re.S)


def _fetch(engine: ScanEngine, path: str) -> "httpx.Response | None":
    try:
        return engine.get(path)
    except httpx.HTTPError as exc:
        logger.debug(f"{MODULE}: {path} → {exc}")
        return None


def _looks_like_xml(resp: "httpx.Response | None", root_tag: str) -> bool:
    """A real policy file is an HTTP 200 carrying the expected root element — not a 404 or an HTML
    error page that merely returns 200."""
    if resp is None or resp.status_code != 200:
        return False
    try:
        body = resp.text
    except Exception:  # noqa: BLE001 — unreadable body is not a policy file
        return False
    return root_tag.lower() in body.lower()


def _audit_crossdomain(resp: "httpx.Response", path: str) -> list[Finding]:
    body = resp.text
    findings: list[Finding] = []

    domains = [m.group("domain").strip() for m in _ALLOW_ACCESS_RE.finditer(body)]
    wildcard = [d for d in domains if d == "*"]
    scoped = [d for d in domains if d and d != "*"]

    if wildcard:
        findings.append(Finding(
            MODULE, "Overly-Permissive Flash Cross-Domain Policy (allow-access-from domain=\"*\")",
            (f"{path} contains <allow-access-from domain=\"*\">, which lets an Adobe Flash/AIR "
             "application hosted on ANY origin read responses from this host with the victim's "
             "cookies attached. This is a cross-origin data-theft primitive equivalent to a "
             "wildcard CORS policy and is almost always a leftover from a decommissioned Flash app."),
            Severity.MEDIUM,
            "Remove crossdomain.xml entirely if no Flash/AIR client needs it, or replace the "
            "wildcard with an explicit allow-list of trusted domains.",
            {"path": path, "url": str(resp.request.url), "proof_url": str(resp.request.url),
             "policy": "crossdomain.xml", "wildcard_domains": wildcard, "scoped_domains": scoped[:10],
             "verified": True, "verification": "allow-access-from domain=\"*\" present in the policy",
             "evidence": ["<allow-access-from domain=\"*\">"], "confidence": "high"}))

    sc = _SITE_CONTROL_RE.search(body)
    if sc and sc.group("value").strip().lower() == "all":
        findings.append(Finding(
            MODULE, "Permissive Flash Meta-Policy (permitted-cross-domain-policies=\"all\")",
            (f"{path} declares <site-control permitted-cross-domain-policies=\"all\">, which trusts "
             "cross-domain policy files served from ANY path on this host (including user-uploadable "
             "locations). An attacker who can place a policy file anywhere under the host can then "
             "authorise cross-origin reads."),
            Severity.MEDIUM,
            "Set permitted-cross-domain-policies to \"master-only\" (or \"none\"), so only the "
            "root crossdomain.xml is honoured.",
            {"path": path, "url": str(resp.request.url), "proof_url": str(resp.request.url),
             "policy": "crossdomain.xml", "site_control": "all",
             "verified": True, "verification": "permitted-cross-domain-policies=\"all\"",
             "evidence": ["<site-control permitted-cross-domain-policies=\"all\">"],
             "confidence": "high"}))

    for m in _HEADERS_FROM_RE.finditer(body):
        if m.group("domain").strip() != "*":
            continue
        headers_m = _HEADERS_ATTR_RE.search(m.group(0))
        headers_val = headers_m.group("headers").strip() if headers_m else ""
        if headers_val == "*" or headers_val == "":
            findings.append(Finding(
                MODULE, "Permissive Flash Header Policy (allow-http-request-headers-from domain=\"*\")",
                (f"{path} contains <allow-http-request-headers-from domain=\"*\" headers=\"*\">, "
                 "letting a Flash client on any origin send arbitrary request headers to this host."),
                Severity.MEDIUM,
                "Restrict allow-http-request-headers-from to specific trusted domains and headers, "
                "or remove the directive.",
                {"path": path, "url": str(resp.request.url), "proof_url": str(resp.request.url),
                 "policy": "crossdomain.xml", "wildcard_headers": True,
                 "verified": True, "verification": "allow-http-request-headers-from domain=\"*\"",
                 "evidence": ["<allow-http-request-headers-from domain=\"*\" headers=\"*\">"],
                 "confidence": "high"}))
            break

    if not findings:
        # Present but restrictive (no wildcard) → recon context, not a problem.
        findings.append(Finding(
            MODULE, "Flash Cross-Domain Policy Present (restrictive)",
            (f"{path} is published and scopes access to specific domains "
             f"({', '.join(scoped[:5]) or 'none listed'}). No wildcard rule was found."),
            Severity.INFO, "",
            {"path": path, "url": str(resp.request.url), "policy": "crossdomain.xml",
             "scoped_domains": scoped[:10], "confidence": "high"}))
    return findings


def _audit_clientaccess(resp: "httpx.Response", path: str) -> list[Finding]:
    body = resp.text
    uris = [m.group("uri").strip() for m in _CA_DOMAIN_RE.finditer(body)]
    wildcard = [u for u in uris if u == "*"]
    scoped = [u for u in uris if u and u != "*"]

    if wildcard:
        return [Finding(
            MODULE, "Overly-Permissive Silverlight Cross-Domain Policy (domain uri=\"*\")",
            (f"{path} contains <domain uri=\"*\"/> under allow-from, letting a Microsoft Silverlight "
             "application on ANY origin read responses from this host with the victim's credentials. "
             "This is the Silverlight equivalent of a wildcard Flash crossdomain.xml / CORS policy."),
            Severity.MEDIUM,
            "Remove clientaccesspolicy.xml if no Silverlight client needs it, or list only the "
            "specific trusted origins under <allow-from>.",
            {"path": path, "url": str(resp.request.url), "proof_url": str(resp.request.url),
             "policy": "clientaccesspolicy.xml", "wildcard_uris": wildcard, "scoped_uris": scoped[:10],
             "verified": True, "verification": "domain uri=\"*\" present under allow-from",
             "evidence": ["<domain uri=\"*\"/>"], "confidence": "high"})]

    return [Finding(
        MODULE, "Silverlight Cross-Domain Policy Present (restrictive)",
        (f"{path} is published and scopes access to specific origins "
         f"({', '.join(scoped[:5]) or 'none listed'}). No wildcard rule was found."),
        Severity.INFO, "",
        {"path": path, "url": str(resp.request.url), "policy": "clientaccesspolicy.xml",
         "scoped_uris": scoped[:10], "confidence": "high"})]


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []

    cd = _fetch(engine, _CROSSDOMAIN_PATH)
    if _looks_like_xml(cd, "cross-domain-policy") and cd is not None:
        logger.info(f"{MODULE}: crossdomain.xml present")
        findings.extend(_audit_crossdomain(cd, _CROSSDOMAIN_PATH))

    ca = _fetch(engine, _CLIENTACCESS_PATH)
    if _looks_like_xml(ca, "access-policy") and ca is not None:
        logger.info(f"{MODULE}: clientaccesspolicy.xml present")
        findings.extend(_audit_clientaccess(ca, _CLIENTACCESS_PATH))

    return findings
