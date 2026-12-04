"""
dns_check — queries DNS records relevant to email security and domain hygiene.

Checks MX, SPF (TXT), DMARC (_dmarc.<domain> TXT), DKIM
(default._domainkey.<domain> TXT), CAA (certificate-issuance restriction) and DNSSEC
(zone-signing via DNSKEY). Missing SPF/DMARC is Medium; missing CAA/DNSSEC is a Low hygiene gap.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import dns.resolver
import dns.exception
from loguru import logger

from scanner.engine import Finding, Severity, ScanEngine

MODULE = "dns_check"

_DKIM_SELECTOR = "default"


def _finding(
    title: str,
    description: str,
    severity: Severity,
    recommendation: str = "",
    raw: dict | None = None,
) -> Finding:
    return Finding(
        module=MODULE,
        title=title,
        description=description,
        severity=severity,
        recommendation=recommendation,
        raw=raw or {},
    )


def _resolve_txt(name: str) -> list[str]:
    """Return all TXT record strings for *name*, or [] if NXDOMAIN / no answer."""
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=10)
        return [b.decode() for rdata in answer for b in rdata.strings]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException as exc:
        logger.debug(f"dns_check: TXT lookup failed for {name}: {exc}")
        return []


def _check_mx(domain: str) -> Finding:
    try:
        answer = dns.resolver.resolve(domain, "MX", lifetime=10)
        records = sorted(
            f"{r.preference} {r.exchange.to_text(omit_final_dot=True)}"
            for r in answer
        )
        return _finding(
            "MX Records",
            f"Mail servers: {', '.join(records)}",
            Severity.INFO,
            raw={"mx": records},
        )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return _finding(
            "MX Records — Not Found",
            f"No MX records found for {domain}. The domain may not handle email.",
            Severity.INFO,
            raw={"mx": []},
        )
    except dns.exception.DNSException as exc:
        logger.debug(f"dns_check: MX lookup failed for {domain}: {exc}")
        return _finding(
            "MX Records — Lookup Error",
            f"MX query failed: {exc}",
            Severity.INFO,
            raw={"error": str(exc)},
        )


def _check_spf(domain: str) -> Finding:
    txts = _resolve_txt(domain)
    spf = [t for t in txts if t.lower().startswith("v=spf1")]
    if spf:
        record = spf[0]
        low = record.lower()
        # The trailing "all" qualifier is what matters: +all authorises ANY host to send as the
        # domain (spoofing wide open), ?all is neutral (no protection). -all/~all are the safe forms.
        if "+all" in low:
            return _finding(
                "SPF Record — Allows Any Sender (+all)",
                f"The SPF record ends with '+all', which authorises ANY server to send mail as "
                f"{domain}: {record}. This is worse than having no SPF — spoofing is explicitly allowed.",
                Severity.HIGH,
                recommendation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail).",
                raw={"spf": record, "all_qualifier": "+all"},
            )
        if "?all" in low:
            return _finding(
                "SPF Record — Neutral (?all)",
                f"The SPF record ends with '?all' (neutral): {record}. Receivers are told to accept "
                "mail from unlisted senders anyway, so it provides little anti-spoofing value.",
                Severity.LOW,
                recommendation="Use '-all' (hard fail) or '~all' (soft fail) instead of '?all'.",
                raw={"spf": record, "all_qualifier": "?all"},
            )
        return _finding(
            "SPF Record",
            f"SPF policy present: {record}",
            Severity.INFO,
            raw={"spf": record},
        )
    return _finding(
        "SPF Record — Missing",
        f"No SPF TXT record found for {domain}. Attackers can spoof email from this domain.",
        Severity.MEDIUM,
        recommendation="Add a TXT record: \"v=spf1 include:<your-mail-provider> ~all\"",
        raw={"spf": None},
    )


def _check_dmarc(domain: str) -> Finding:
    dmarc_name = f"_dmarc.{domain}"
    txts = _resolve_txt(dmarc_name)
    dmarc = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if dmarc:
        record = dmarc[0]
        m = re.search(r"\bp\s*=\s*(none|quarantine|reject)", record, re.IGNORECASE)
        policy = (m.group(1).lower() if m else "")
        if policy == "none":
            # p=none is monitoring-only: reports are collected but spoofed mail is NOT rejected.
            return _finding(
                "DMARC Policy Not Enforced (p=none)",
                f"A DMARC record exists but its policy is 'p=none' (monitor only): {record}. "
                "Receiving servers will still deliver spoofed mail — DMARC is not actually enforcing.",
                Severity.MEDIUM,
                recommendation="Once DMARC reports look clean, move to 'p=quarantine' and then 'p=reject'.",
                raw={"dmarc": record, "policy": "none"},
            )
        return _finding(
            "DMARC Record",
            f"DMARC policy present (p={policy or '?'}): {record}",
            Severity.INFO,
            raw={"dmarc": record, "policy": policy},
        )
    return _finding(
        "DMARC Record — Missing",
        f"No DMARC TXT record found at {dmarc_name}. "
        "Without DMARC, spoofed emails cannot be rejected by receiving servers.",
        Severity.MEDIUM,
        recommendation=(
            "Add a TXT record at _dmarc." + domain +
            ": \"v=DMARC1; p=reject; rua=mailto:dmarc@" + domain + "\""
        ),
        raw={"dmarc": None},
    )


def _check_dkim(domain: str) -> Finding:
    dkim_name = f"{_DKIM_SELECTOR}._domainkey.{domain}"
    txts = _resolve_txt(dkim_name)
    dkim = [t for t in txts if "v=dkim1" in t.lower() or "p=" in t.lower()]
    if dkim:
        return _finding(
            "DKIM Record",
            f"DKIM key found at {dkim_name}: {dkim[0][:80]}{'...' if len(dkim[0]) > 80 else ''}",
            Severity.INFO,
            raw={"dkim_selector": _DKIM_SELECTOR, "dkim": dkim[0]},
        )
    return _finding(
        "DKIM Record — Not Found",
        f"No DKIM TXT record found at {dkim_name} (selector: \"{_DKIM_SELECTOR}\"). "
        "Other selectors may exist; this check uses the common default selector only.",
        Severity.LOW,
        recommendation="Ensure your mail provider has published a DKIM public key for your domain.",
        raw={"dkim_selector": _DKIM_SELECTOR, "dkim": None},
    )


def _check_caa(domain: str) -> Finding:
    """CAA (RFC 8659) restricts which Certificate Authorities may issue certs for the domain.

    Without a CAA record ANY public CA will issue a certificate for the domain, so a single
    mis-issuance (or a compromised/duped CA) yields a valid cert an attacker can use for a
    machine-in-the-middle. A CAA record pins issuance to named CAs. Absence is a LOW hygiene gap.
    """
    try:
        answer = dns.resolver.resolve(domain, "CAA", lifetime=10)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        answer = []
    except dns.exception.DNSException as exc:
        logger.debug(f"dns_check: CAA lookup failed for {domain}: {exc}")
        answer = []

    records: list[str] = []
    issuers: set[str] = set()
    for rdata in answer:
        tag = rdata.tag.decode() if isinstance(getattr(rdata, "tag", b""), bytes) else str(getattr(rdata, "tag", ""))
        val = rdata.value.decode() if isinstance(getattr(rdata, "value", b""), bytes) else str(getattr(rdata, "value", ""))
        records.append(f"{getattr(rdata, 'flags', 0)} {tag} \"{val}\"")
        if tag in ("issue", "issuewild"):
            ca = val.split(";")[0].strip()
            if ca and ca != ";":
                issuers.add(ca)

    if records:
        ca_list = ", ".join(sorted(issuers)) if issuers else "issuance disallowed for all CAs"
        return _finding(
            "CAA Record",
            f"CAA policy present for {domain} (authorised CAs: {ca_list}): {'; '.join(records)}. "
            "Certificate issuance is restricted to the named authorities.",
            Severity.INFO,
            raw={"caa": records, "issuers": sorted(issuers)},
        )
    return _finding(
        "CAA Record — Missing",
        f"No CAA record found for {domain}. Any public Certificate Authority can issue a TLS "
        "certificate for this domain, widening the blast radius of a CA mis-issuance or compromise.",
        Severity.LOW,
        recommendation=(
            "Publish a CAA record pinning issuance to your CA(s), e.g. "
            f"{domain}. IN CAA 0 issue \"letsencrypt.org\" (add 'issuewild' and an 'iodef' contact)."),
        raw={"caa": None},
    )


def _check_dnssec(domain: str) -> Finding:
    """DNSSEC signs DNS answers so a resolver can detect forged/poisoned records.

    A practical passive signal is whether the zone publishes a DNSKEY. If it does, the zone is
    signed; if not, responses for the domain are unauthenticated and can be spoofed (cache
    poisoning, on-path answer forgery). Absence is a LOW defence-in-depth gap (DNSSEC is optional
    but recommended for high-value domains).
    """
    try:
        answer = dns.resolver.resolve(domain, "DNSKEY", lifetime=10)
        keys = list(answer)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        keys = []
    except dns.exception.DNSException as exc:
        logger.debug(f"dns_check: DNSKEY lookup failed for {domain}: {exc}")
        keys = []

    if keys:
        return _finding(
            "DNSSEC — Signed",
            f"{domain} publishes {len(keys)} DNSKEY record(s): the zone is DNSSEC-signed, so "
            "resolvers can detect forged or tampered DNS answers.",
            Severity.INFO,
            raw={"dnssec": True, "dnskey_count": len(keys)},
        )
    return _finding(
        "DNSSEC — Not Enabled",
        f"{domain} publishes no DNSKEY record (zone not DNSSEC-signed). DNS answers for the domain "
        "are unauthenticated, so an on-path or cache-poisoning attacker can forge records "
        "(e.g. redirect mail or web traffic) without detection.",
        Severity.LOW,
        recommendation="Enable DNSSEC at your DNS provider and publish a DS record at the registrar.",
        raw={"dnssec": False},
    )


def _base_domain(hostname: str) -> str:
    """Strip a leading 'www.' label (string prefix, not characters) to get the mail domain."""
    return hostname[4:] if hostname.startswith("www.") else hostname


def run(engine: ScanEngine) -> list[Finding]:
    hostname = urlparse(engine.url).hostname or ""
    domain = _base_domain(hostname)

    if not domain:
        logger.warning("dns_check: could not extract domain from URL")
        return []

    return [
        _check_mx(domain),
        _check_spf(domain),
        _check_dmarc(domain),
        _check_dkim(domain),
        _check_caa(domain),
        _check_dnssec(domain),
    ]
