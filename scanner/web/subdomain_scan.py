"""
subdomain_scan — enumerates sub-domains (active + passive) and checks for takeover.

Two discovery sources are merged:
  • Active  — DNS-resolves each label from the wordlist (with wildcard-DNS suppression).
  • Passive — Certificate Transparency logs via crt.sh (reveals sub-domains that were never
              guessable, with no requests to the target).

A sub-domain that does NOT resolve is still interesting when it has a CNAME: the alias points at a name
that no longer exists. If whoever asks first can create that name again (a deleted Azure site, an
expired domain), the sub-domain can be taken over, so these are checked through DNS alone.

Every sub-domain that resolves is probed for the other form of takeover, where the hosting service
answers but the resource is unclaimed. To avoid false positives, it is only reported when BOTH hold:
  1. the sub-domain's DNS actually points at the suspected service (its CNAME chain matches a
     service domain such as ``*.s3.amazonaws.com`` / ``*.herokudns.com``, or its IP is in a
     service range), AND
  2. the served page carries that service's "unclaimed resource" fingerprint (S3 "NoSuchBucket",
     GitHub Pages "isn't a GitHub Pages site", …).
A generic 404 alone (e.g. an App Engine ``*.appspot.com`` page) never matches — without DNS
correlation to the service it is not a dangling third-party resource. Strong-fingerprint services
report High; services whose only fingerprint is a generic 404 (Unbounce) report Medium "verify".
Sensitive sub-domains (dev, staging, admin, vpn, git…) are flagged Low.
"""
from __future__ import annotations

import random
import re
import socket
import string
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
from loguru import logger

from config import PROJECT_ROOT, USER_AGENT, WORDLIST_SUBDOMAINS
from scanner.domains import registrable_domain
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "subdomain_scan"
_MAX_REPORTED = 30
_MAX_TAKEOVER_CHECKS = 40
_MAX_PASSIVE_NAMES = 500        # names from CT logs that are resolved
_DNS_LIFETIME = 5.0
_TAKEOVER = "T1584.001"         # ATT&CK: Compromise Infrastructure: Domains

_HOSTNAME_RE = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}")

_SENSITIVE_LABELS: dict[str, str] = {
    "dev": "development", "develop": "development", "development": "development",
    "staging": "staging", "stage": "staging", "test": "test", "testing": "test",
    "uat": "pre-production", "qa": "QA", "preprod": "pre-production",
    "admin": "admin", "administrator": "admin", "panel": "admin", "cpanel": "control panel",
    "vpn": "remote access", "remote": "remote access", "gateway": "gateway",
    "internal": "internal", "intranet": "internal", "private": "internal",
    "git": "source control", "gitlab": "source control", "jenkins": "CI/CD",
    "jira": "internal tooling", "confluence": "internal tooling", "grafana": "monitoring",
    "kibana": "monitoring", "phpmyadmin": "database admin", "db": "database",
    "backup": "backup", "old": "legacy", "legacy": "legacy", "beta": "pre-release",
}

@dataclass(frozen=True)
class _Service:
    """A takeover-prone service: its body fingerprints AND the DNS targets that prove a sub-domain
    actually points at it (a fingerprint alone is never enough — see _detect_takeover)."""
    name: str
    fingerprints: tuple[str, ...]          # lowercased body signatures of the "unclaimed" page
    cnames: tuple[str, ...]                # CNAME-chain domain suffixes owned by the service
    ips: tuple[str, ...] = ()              # stable service IPs (used when there is no CNAME)
    confidence: str = "high"              # "medium" when the only fingerprint is a generic 404

# DNS correlation is REQUIRED: a fingerprint match on a sub-domain whose DNS does not point at the
# service is treated as a generic 404, not a takeover (this is what made *.appspot.com a false positive).
_SERVICES: tuple[_Service, ...] = (
    _Service("GitHub Pages", ("there isn't a github pages site here",), ("github.io",),
             ("185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153")),
    _Service("AWS S3", ("nosuchbucket", "the specified bucket does not exist"),
             ("amazonaws.com",)),
    _Service("Heroku", ("no such app",), ("herokudns.com", "herokuapp.com", "herokussl.com")),
    _Service("Shopify", ("sorry, this shop is currently unavailable",), ("myshopify.com",)),
    _Service("Fastly", ("fastly error: unknown domain",), ("fastly.net",)),
    _Service("Surge.sh", ("project not found",), ("surge.sh",)),
    _Service("Bitbucket", ("repository not found",), ("bitbucket.io",)),
    _Service("Ghost", ("the thing you were looking for is no longer here",), ("ghost.io",)),
    _Service("Pantheon", ("the gods are wise, but do not know of the site",), ("pantheonsite.io",)),
    _Service("Tumblr", ("whatever you were looking for doesn't currently exist",),
             ("domains.tumblr.com",)),
    # Unbounce's fingerprint is a generic Apache/App-Engine 404 — only meaningful with DNS correlation,
    # and even then reported Medium "verify manually" rather than High.
    _Service("Unbounce", ("the requested url was not found on this server",),
             ("unbouncepages.com", "unbounce.com"), confidence="medium"),
    _Service("Help Scout", ("no settings were found for this company",), ("helpscoutdocs.com",)),
    _Service("Cargo", ("404 not found · cargo",), ("cargocollective.com", "cargo.site")),
    _Service("Webflow", ("the page you are looking for doesn't exist or has been moved",),
             ("webflow.io", "proxy-ssl.webflow.com")),
    # Breadth added 2026-12-20 from EdOverflow's canonical can-i-take-over-xyz fingerprints.json
    # (fetched + verified verbatim, not recalled). Only `vulnerable: true` services with BOTH a
    # concrete, distinctive body fingerprint AND a CNAME suffix are included; generic "page not found"
    # /HTTP_STATUS/NXDOMAIN-only fingerprints were deliberately left out to preserve the low-FP stance.
    _Service("HatenaBlog", ("404 blog is not found",), ("hatenablog.com",)),
    _Service("JetBrains YouTrack", ("is not a registered incloud youtrack",), ("youtrack.cloud",)),
    _Service("Readme.io", ("the creators of this project are still working on making everything perfect!",),
             ("readme.io",)),
    _Service("Uberflip", ("the url you've accessed does not provide a hub.",), ("read.uberflip.com",)),
)

# Services where a deleted resource's name stops resolving and may be created again by another customer.
_RECLAIMABLE: dict[str, str] = {
    "azurewebsites.net": "Azure App Service",
    "cloudapp.net": "Azure Cloud Services",
    "cloudapp.azure.com": "Azure public IP address",
    "trafficmanager.net": "Azure Traffic Manager",
    "azureedge.net": "Azure CDN",
    "azure-api.net": "Azure API Management",
    "azurecontainer.io": "Azure Container Instances",
    "blob.core.windows.net": "Azure Blob Storage",
    "web.core.windows.net": "Azure static website",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
}


# ---------------------------------------------------------------------------
# Resolution / sources (mockable in tests)
# ---------------------------------------------------------------------------

def _resolve(host: str) -> set[str] | None:
    try:
        return {str(info[4][0]) for info in socket.getaddrinfo(host, None)}
    except OSError:
        return None


def _load_labels() -> list[str]:
    wl = PROJECT_ROOT / WORDLIST_SUBDOMAINS
    if not wl.exists():
        logger.warning(f"subdomain_scan: wordlist not found: {wl}")
        return []
    out, seen = [], set()
    with wl.open(encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            label = line.strip().lower()
            if label and not label.startswith("#") and label not in seen:
                seen.add(label)
                out.append(label)
    return out


def _crtsh(domain: str, proxy: str | None = None) -> set[str]:
    """Passive enumeration via Certificate Transparency logs (crt.sh)."""
    subs: set[str] = set()
    try:
        resp = httpx.get(f"https://crt.sh/?q=%25.{domain}&output=json",
                         headers={"User-Agent": USER_AGENT}, timeout=20.0,
                         proxy=proxy, verify=proxy is None)
        if resp.status_code == 200:
            for entry in resp.json():
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lower().lstrip("*.")
                    # Certificates also carry e-mail addresses and free text.
                    if (name == domain or name.endswith("." + domain)) and _HOSTNAME_RE.fullmatch(name):
                        subs.add(name)
    except Exception as exc:  # noqa: BLE001 — passive source is best-effort
        logger.debug(f"subdomain_scan: crt.sh lookup failed: {exc}")
    return subs


def _fetch_body(engine: ScanEngine, host: str) -> str | None:
    for scheme in ("https", "http"):
        try:
            return engine.request("GET", f"{scheme}://{host}").text
        except (httpx.HTTPError, httpx.InvalidURL, httpx.CookieConflict):
            continue
    return None


def _missing_name(host: str) -> str | None:
    """The name that doesn't exist when looking *host* up: *host* itself, or the end of its CNAME
    chain. None when the lookup succeeds or fails for any other reason."""
    try:
        import dns.resolver
    except ImportError:
        return None
    try:
        dns.resolver.resolve(host, "A", raise_on_no_answer=False, lifetime=_DNS_LIFETIME)
    except dns.resolver.NXDOMAIN as exc:
        return str(exc.canonical_name).rstrip(".").lower()
    except Exception as exc:  # noqa: BLE001 — timeout / servfail / malformed name: nothing can be said
        logger.debug(f"subdomain_scan: lookup of {host} failed: {exc}")
    return None


def _cname_targets(host: str) -> set[str]:
    """CNAME-chain targets for *host* (lowercased, trailing dot stripped); empty on any failure.

    Used to correlate a takeover fingerprint with DNS that actually points at the suspected service —
    without this, a generic 404 from any host (e.g. App Engine) looks like a dangling third-party page.
    """
    targets: set[str] = set()
    try:
        import dns.resolver
    except Exception:  # noqa: BLE001 — dnspython missing/broken → no correlation possible
        return targets
    host_l = host.rstrip(".").lower()
    for rdtype in ("CNAME", "A"):
        try:
            ans = dns.resolver.resolve(host, rdtype, raise_on_no_answer=False)
        except Exception:  # noqa: BLE001 — NXDOMAIN / timeout / servfail
            continue
        cn = str(getattr(ans, "canonical_name", "") or "").rstrip(".").lower()
        if cn and cn != host_l:
            targets.add(cn)
        if rdtype == "CNAME":
            for rr in ans:
                try:
                    targets.add(str(rr.target).rstrip(".").lower())
                except Exception:  # noqa: BLE001
                    pass
    return targets


def _correlates(svc: _Service, cname_targets: set[str], ips: set[str]) -> str | None:
    """Return the DNS evidence (a CNAME target or IP) proving the sub-domain points at *svc*, else None."""
    for t in cname_targets:
        for c in svc.cnames:
            if t == c or t.endswith("." + c):
                return t
    for ip in ips:
        if ip in svc.ips:
            return ip
    return None


def _detect_takeover(body: str, cname_targets: set[str], ips: set[str]) -> tuple[_Service, str, str] | None:
    """Return (service, fingerprint, dns_evidence) only when DNS points at the service AND its
    unclaimed-resource fingerprint is present. A fingerprint without DNS correlation is ignored."""
    low = body.lower()
    for svc in _SERVICES:
        corr = _correlates(svc, cname_targets, ips)
        if not corr:
            continue
        sig = next((s for s in svc.fingerprints if s in low), None)
        if sig:
            return svc, sig, corr
    return None


def _dangling_alias(name: str, domain: str) -> Finding | None:
    """Report *name*, which doesn't resolve, when it is an alias of an external name that is gone."""
    target = _missing_name(name)
    if target is None or target == name or target == domain or target.endswith("." + domain):
        return None                 # no alias, or one inside the site's own zone: nobody can claim it

    evidence = [f"{name} → {target} (CNAME)", f"{target} → NXDOMAIN (does not exist)"]
    raw = {"subdomain": name, "dns_target": target, "confidence": "medium", "evidence": evidence}
    fix = f"Remove the DNS record of {name}, or create again the resource it points at."
    service = next((label for suffix, label in _RECLAIMABLE.items() if target.endswith("." + suffix)), None)
    if service:
        return Finding(
            MODULE, f"Possible Subdomain Takeover: {name} ({service})",
            f"{name} is an alias of {target}, a {service} name that no longer exists. If the provider lets "
            "another customer create it, that customer controls what your sub-domain serves. Hades did not "
            "try to: check in the provider's console whether the name is available.",
            Severity.HIGH, fix, {**raw, "service": service}, mitre=[_TAKEOVER])

    owner = registrable_domain(target)
    if owner and _missing_name(owner) == owner:
        evidence.append(f"{owner} → NXDOMAIN (domain not registered, or not delegated)")
        return Finding(
            MODULE, f"Possible Subdomain Takeover: {name} (domain {owner})",
            f"{name} is an alias of {target}, but the domain {owner} does not exist in DNS. If it is free, "
            "anyone who registers it controls what your sub-domain serves. Check its status with a registrar.",
            Severity.HIGH, fix, {**raw, "service": owner}, mitre=[_TAKEOVER])

    return Finding(
        MODULE, f"Dangling DNS Record: {name}",
        f"{name} is an alias of {target}, which no longer exists. It can be taken over if the operator of "
        f"{owner or target} lets customers choose that name.",
        Severity.LOW, fix, raw, mitre=[_TAKEOVER])


def _rand_label() -> str:
    return "".join(random.choices(string.ascii_lowercase, k=16))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    hostname = urlparse(engine.url).hostname or ""
    # None for an IP, a local name or a hosting platform's own domain: enumerating "sub-domains"
    # there would resolve and probe hosts belonging to other people.
    domain = registrable_domain(hostname)
    if domain is None:
        return [Finding(MODULE, "Subdomain Scan Skipped",
                        f"'{hostname}' has no registrable domain of its own.",
                        Severity.INFO, "", {"confidence": "high"})]

    labels = _load_labels()

    # Wildcard DNS: probe several random labels and union their answers. A single probe misses
    # CDN/round-robin wildcards that rotate IPs, which then leak guessed labels (dev, admin, git…)
    # as bogus "sensitive subdomains". A name is the wildcard if ALL its IPs are in that set.
    wildcard_ips: set[str] = set()
    for _ in range(3):
        probe = _resolve(f"{_rand_label()}.{domain}")
        if probe:
            wildcard_ips |= probe
    if wildcard_ips:
        logger.info(f"subdomain_scan: wildcard DNS for {domain} — wildcard-matching names suppressed")

    def _is_wildcard(ips: set[str]) -> bool:
        return bool(wildcard_ips) and ips <= wildcard_ips

    # --- Candidates: wordlist (active) + CT logs (passive) ---
    passive = _crtsh(domain, engine.proxy) - {domain}
    if len(passive) > _MAX_PASSIVE_NAMES:
        logger.info(f"subdomain_scan: {len(passive)} names in CT logs, resolving {_MAX_PASSIVE_NAMES}")
    candidates = dict.fromkeys([f"{label}.{domain}" for label in labels] + sorted(passive)[:_MAX_PASSIVE_NAMES])

    found: dict[str, set[str]] = {}
    with ThreadPoolExecutor(max_workers=max(engine.threads, 20)) as pool:
        for name, ips in zip(candidates, pool.map(_resolve, candidates), strict=True):
            if ips and not _is_wildcard(ips):
                found[name] = ips
            candidates[name] = ips
        unresolved = [name for name, ips in candidates.items() if ips is None]
        dangling = [f for f in pool.map(lambda name: _dangling_alias(name, domain), unresolved) if f]

    if not found:
        return dangling or [Finding(MODULE, f"Subdomain Scan: None Found ({domain})",
                        "No sub-domains resolved (active wordlist + crt.sh passive).",
                        Severity.INFO, "", {"domain": domain, "confidence": "high"})]

    names = sorted(found)
    findings: list[Finding] = [Finding(
        MODULE, f"Subdomains Discovered: {len(names)}",
        (f"{len(names)} sub-domain(s) of {domain} resolve (active + crt.sh passive): "
         + ", ".join(names[:_MAX_REPORTED]) + (" …" if len(names) > _MAX_REPORTED else "")),
        Severity.INFO, "",
        {"domain": domain, "subdomains": names[:200],
         "passive_count": len(passive), "confidence": "high"}), *dangling]

    # --- Sensitive labels ---
    for name in names:
        label = name.split(".")[0]
        if label in _SENSITIVE_LABELS:
            findings.append(Finding(
                MODULE, f"Sensitive Subdomain: {name}",
                (f"{name} ({_SENSITIVE_LABELS[label]}) is publicly resolvable "
                 f"({', '.join(sorted(found[name]))}); it widens the attack surface."),
                Severity.LOW,
                "Restrict non-public sub-domains to a VPN/allowlist and keep them patched.",
                {"subdomain": name, "category": _SENSITIVE_LABELS[label],
                 "ips": sorted(found[name]), "confidence": "high"}))

    # --- Subdomain takeover (fingerprint AND DNS correlation required; see _detect_takeover) ---
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        fetches = {pool.submit(_fetch_body, engine, name): name for name in names[:_MAX_TAKEOVER_CHECKS]}
        for fetch in as_completed(fetches):
            body = fetch.result()
            name = fetches[fetch]
            if not body:
                continue
            match = _detect_takeover(body, _cname_targets(name), found.get(name, set()))
            if not match:
                continue
            svc, sig, corr = match
            severity = Severity.HIGH if svc.confidence == "high" else Severity.MEDIUM
            caveat = ("" if svc.confidence == "high"
                      else f" Note: the {svc.name} fingerprint is a generic 404 — confirm the resource "
                           "is actually unclaimed before acting.")
            findings.append(Finding(
                MODULE, f"Possible Subdomain Takeover: {name} ({svc.name})",
                (f"{name} points at {svc.name} (DNS → {corr}) and serves {svc.name}'s unclaimed-resource "
                 f"page — the DNS record dangles at an unclaimed {svc.name} resource, so an attacker "
                 f"could register it and serve content on your sub-domain.{caveat}"),
                severity,
                (f"Remove the dangling DNS record for {name} or re-claim the {svc.name} resource. "
                 "Audit DNS for other unused records pointing at third-party services."),
                {"subdomain": name, "service": svc.name, "dns_target": corr,
                 "confidence": svc.confidence,
                 "evidence": [
                     f"{name} → {corr} (DNS points at {svc.name} infrastructure)",
                     f"served {svc.name} unclaimed-resource page (fingerprint: \"{sig}\")"]},
                mitre=[_TAKEOVER]))

    return findings
