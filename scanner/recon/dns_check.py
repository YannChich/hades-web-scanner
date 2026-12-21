"""
dns_check — queries DNS records relevant to email security and domain hygiene.

Checks MX, SPF (TXT), DMARC (_dmarc.<domain> TXT), DKIM
(default._domainkey.<domain> TXT), CAA (certificate-issuance restriction) and DNSSEC
(zone-signing via DNSKEY). Missing SPF/DMARC is Medium; missing CAA/DNSSEC is a Low hygiene gap.
The posture findings carry distinct taxonomy rather than one shared tag: SPF/DMARC/DKIM are email
sender-spoofing (the module default CWE-290), CAA is certificate-issuance trust (CWE-295), and DNSSEC
is DNS-answer authenticity / on-path forgery (CWE-345, ATT&CK T1557). Also attempts a zone transfer
(AXFR) against each authoritative nameserver — a successful transfer dumps the whole zone and is a
High-severity information disclosure (CWE-200).
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import dns.exception
import dns.query
import dns.resolver
import dns.zone
from loguru import logger

from scanner.domains import registrable_domain
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "dns_check"

_DKIM_SELECTOR = "default"


def _finding(
    title: str,
    description: str,
    severity: Severity,
    recommendation: str = "",
    raw: dict | None = None,
    *,
    cwe: str = "",
    owasp: str = "",
    mitre: list[str] | None = None,
) -> Finding:
    """Build a dns_check Finding. ``cwe``/``owasp``/``mitre`` override the module-level taxonomy
    default (email-spoofing posture) for findings whose nature differs — e.g. an AXFR zone transfer
    is an information-disclosure (CWE-200), not a spoofing weakness."""
    return Finding(
        module=MODULE,
        title=title,
        description=description,
        severity=severity,
        recommendation=recommendation,
        raw=raw or {},
        cwe=cwe,
        owasp=owasp,
        mitre=mitre or [],
    )


def _query(name: str, rdtype: str) -> list | None:
    """Resolve *name*. ``[]`` means the record does not exist; ``None`` that we could not find out
    (timeout, SERVFAIL…), which must never be reported as an absence."""
    try:
        return list(dns.resolver.resolve(name, rdtype, lifetime=10))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as exc:
        logger.debug(f"dns_check: {rdtype} lookup failed for {name}: {exc}")
        return None


def _resolve_txt(name: str) -> list[str] | None:
    """TXT records of *name* (see :func:`_query` for ``[]`` vs ``None``).

    A record longer than 255 bytes is published as several strings that form one value once
    concatenated without separator (RFC 7208 §3.3): long SPF records and DKIM keys rely on it.
    """
    answer = _query(name, "TXT")
    if answer is None:
        return None
    return [b"".join(rdata.strings).decode("utf-8", "replace") for rdata in answer]


def _lookup_error(what: str, name: str, **taxonomy) -> Finding:
    return _finding(
        f"{what} — Lookup Error",
        f"The DNS query for {name} failed (timeout or server error), so its presence is unknown.",
        Severity.INFO,
        raw={"error": "lookup_failed"},
        **taxonomy,
    )


def _check_mx(domain: str) -> Finding:
    answer = _query(domain, "MX")
    if answer is None:
        return _lookup_error("MX Records", domain)
    if not answer:
        return _finding(
            "MX Records — Not Found",
            f"No MX records found for {domain}. The domain may not handle email.",
            Severity.INFO,
            raw={"mx": []},
        )
    records = sorted(f"{r.preference} {r.exchange.to_text(omit_final_dot=True)}" for r in answer)
    return _finding("MX Records", f"Mail servers: {', '.join(records)}", Severity.INFO, raw={"mx": records})


_SPF_MAX_LOOKUPS = 10


def _spf_lookups(record: str, domain: str, path: tuple[str, ...] = ()) -> int:
    """Count the DNS-querying terms a receiver evaluates for *record*, following include/redirect.

    Stops as soon as the limit is exceeded. An included record that can't be read counts for its own
    lookup only, so the result is a lower bound and never overstates the problem.
    """
    path = (*path, domain.lower())
    terms = [t.lstrip("+-~?") for t in record.lower().split()[1:]]
    has_all = "all" in terms
    count = 0
    for term in terms:
        name = re.split(r"[:=/]", term, maxsplit=1)[0]
        if name not in ("include", "redirect", "a", "mx", "ptr", "exists"):
            continue
        if name == "redirect" and has_all:           # ignored when "all" is present (RFC 7208 §6.1)
            continue
        count += 1
        target = re.split(r"[:=]", term, maxsplit=1)[-1].rstrip(".")
        # Macros (%{i}…) depend on the message, and a loop is an error of its own: don't follow them.
        if name in ("include", "redirect") and "%" not in target and target not in path:
            nested = [t for t in _resolve_txt(target) or [] if t.lower().split(" ")[0] == "v=spf1"]
            if len(nested) == 1:
                count += _spf_lookups(nested[0], target, path)
        if count > _SPF_MAX_LOOKUPS:
            break
    return count


def _check_spf(domain: str) -> Finding:
    txts = _resolve_txt(domain)
    if txts is None:
        return _lookup_error("SPF Record", domain)
    spf = [t for t in txts if t.lower().split(" ")[0] == "v=spf1"]
    if len(spf) > 1:
        return _finding(
            "SPF Record — Multiple Records (Invalid)",
            f"{domain} publishes {len(spf)} SPF records. Receivers must treat that as a permanent error "
            "(RFC 7208 §4.5), so none of them protects the domain against spoofing.",
            Severity.MEDIUM,
            recommendation="Merge the mechanisms into a single 'v=spf1 … -all' TXT record.",
            raw={"spf": spf},
        )
    if spf:
        record = spf[0]
        terms = record.lower().split()[1:]
        # The "all" mechanism decides what happens to unlisted senders: +all (or a bare "all", "+" being
        # the default qualifier) authorises ANY host, ?all is neutral. -all/~all are the safe forms.
        # A record with neither "all" nor "redirect=" is neutral too (RFC 7208 §4.7).
        qualifier = next(((t[:-3] or "+") for t in terms if t in ("all", "+all", "-all", "~all", "?all")), None)
        if qualifier == "+":
            return _finding(
                "SPF Record — Allows Any Sender (+all)",
                f"The SPF record contains 'all' with a pass qualifier, which authorises ANY server to send "
                f"mail as {domain}: {record}. This is worse than having no SPF — spoofing is explicitly "
                "allowed.",
                Severity.HIGH,
                recommendation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail).",
                raw={"spf": record, "all_qualifier": "+all"},
            )
        if qualifier == "?" or (qualifier is None and not any(t.startswith("redirect=") for t in terms)):
            how = "ends with '?all'" if qualifier else "has no 'all' mechanism"
            return _finding(
                "SPF Record — Neutral (?all)",
                f"The SPF record {how} (neutral): {record}. Receivers are told to accept "
                "mail from unlisted senders anyway, so it provides little anti-spoofing value.",
                Severity.LOW,
                recommendation="End the record with '-all' (hard fail) or '~all' (soft fail).",
                raw={"spf": record, "all_qualifier": "?all"},
            )
        lookups = _spf_lookups(record, domain)
        if lookups > _SPF_MAX_LOOKUPS:
            return _finding(
                "SPF Record — Too Many DNS Lookups",
                f"Evaluating the SPF record takes more than {_SPF_MAX_LOOKUPS} DNS lookups, includes "
                f"counted: {record}. Receivers stop there with a permanent error (RFC 7208 §4.6.4), so "
                "the policy may not be applied and legitimate mail can fail SPF.",
                Severity.MEDIUM,
                recommendation="Remove unused 'include' terms, or replace some with 'ip4:'/'ip6:' ranges.",
                raw={"spf": record, "lookups": f">{_SPF_MAX_LOOKUPS}"},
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


def _dmarc_tags(record: str) -> dict[str, str]:
    """Split a DMARC record into its ``tag=value`` pairs (lowercased, blanks dropped)."""
    pairs = (part.partition("=") for part in record.lower().split(";"))
    return {name.strip(): value.strip() for name, _, value in pairs if name.strip()}


def _check_dmarc(domain: str) -> Finding:
    dmarc_name = f"_dmarc.{domain}"
    txts = _resolve_txt(dmarc_name)
    if txts is None:
        return _lookup_error("DMARC Record", dmarc_name)
    dmarc = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if len(dmarc) > 1:
        return _finding(
            "DMARC Record — Multiple Records (Invalid)",
            f"{dmarc_name} publishes {len(dmarc)} DMARC records. Receivers then ignore them all "
            "(RFC 7489 §6.6.3), so spoofed mail is not rejected.",
            Severity.MEDIUM,
            recommendation="Keep a single 'v=DMARC1; p=…' TXT record.",
            raw={"dmarc": dmarc},
        )
    if dmarc:
        record = dmarc[0]
        tags = _dmarc_tags(record)
        policy = tags.get("p", "")
        if policy not in ("quarantine", "reject"):
            # p=none is monitoring-only: reports are collected but spoofed mail is NOT rejected. A
            # missing or misspelt policy is handled the same way by receivers.
            shown = policy or "missing"
            return _finding(
                f"DMARC Policy Not Enforced (p={shown})",
                f"A DMARC record exists but its policy is '{shown}' (monitor only at best): {record}. "
                "Receiving servers will still deliver spoofed mail — DMARC is not actually enforcing.",
                Severity.MEDIUM,
                recommendation="Once DMARC reports look clean, move to 'p=quarantine' and then 'p=reject'.",
                raw={"dmarc": record, "policy": policy},
            )
        if tags.get("sp") == "none":
            return _finding(
                "DMARC Subdomain Policy Not Enforced (sp=none)",
                f"{domain} itself is protected (p={policy}) but 'sp=none' exempts its sub-domains: "
                f"{record}. An attacker can still send mail as any-name.{domain}.",
                Severity.LOW,
                recommendation="Remove 'sp=none' so sub-domains inherit the main policy, or set 'sp=reject'.",
                raw={"dmarc": record, "policy": policy, "subdomain_policy": "none"},
            )
        return _finding(
            "DMARC Record",
            f"DMARC policy present (p={policy}): {record}",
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
    if txts is None:
        return _lookup_error("DKIM Record", dkim_name)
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
    # CAA is inherited: a CA climbs from the host towards the root and stops at the first name that
    # publishes a record set (RFC 8659 §3).
    labels = domain.split(".")
    answer: list = []
    for i in range(len(labels) - 1):
        found = _query(".".join(labels[i:]), "CAA")
        if found is None:
            return _lookup_error("CAA Record", ".".join(labels[i:]), cwe="CWE-295")
        if found:
            answer = found
            break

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

    # CAA concerns certificate-issuance trust (improper/unrestricted issuance), not email spoofing, so
    # it carries its own CWE-295 rather than the module's default CWE-290 (sender spoofing).
    if records:
        ca_list = ", ".join(sorted(issuers)) if issuers else "issuance disallowed for all CAs"
        return _finding(
            "CAA Record",
            f"CAA policy present for {domain} (authorised CAs: {ca_list}): {'; '.join(records)}. "
            "Certificate issuance is restricted to the named authorities.",
            Severity.INFO,
            raw={"caa": records, "issuers": sorted(issuers)},
            cwe="CWE-295",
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
        cwe="CWE-295",
    )


def _check_dnssec(domain: str) -> Finding:
    """DNSSEC signs DNS answers so a resolver can detect forged/poisoned records.

    A practical passive signal is whether the zone publishes a DNSKEY. If it does, the zone is
    signed; if not, responses for the domain are unauthenticated and can be spoofed (cache
    poisoning, on-path answer forgery). Absence is a LOW defence-in-depth gap (DNSSEC is optional
    but recommended for high-value domains).
    """
    keys = _query(domain, "DNSKEY")
    if keys is None:
        return _lookup_error("DNSSEC", domain, cwe="CWE-345", mitre=["T1557"])

    # DNSSEC is about the authenticity of DNS answers (forgery/cache-poisoning), an on-path/AiTM
    # concern — its own CWE-345 (Insufficient Verification of Data Authenticity) + ATT&CK T1557,
    # distinct from the module's default email-spoofing CWE-290.
    if keys:
        return _finding(
            "DNSSEC — Signed",
            f"{domain} publishes {len(keys)} DNSKEY record(s): the zone is DNSSEC-signed, so "
            "resolvers can detect forged or tampered DNS answers.",
            Severity.INFO,
            raw={"dnssec": True, "dnskey_count": len(keys)},
            cwe="CWE-345",
            mitre=["T1557"],
        )
    return _finding(
        "DNSSEC — Not Enabled",
        f"{domain} publishes no DNSKEY record (zone not DNSSEC-signed). DNS answers for the domain "
        "are unauthenticated, so an on-path or cache-poisoning attacker can forge records "
        "(e.g. redirect mail or web traffic) without detection.",
        Severity.LOW,
        recommendation="Enable DNSSEC at your DNS provider and publish a DS record at the registrar.",
        raw={"dnssec": False},
        cwe="CWE-345",
        mitre=["T1557"],
    )


_AXFR_MAX_SAMPLE = 10


def _nameservers(domain: str) -> list[str]:
    """Authoritative nameserver hostnames for *domain* (empty on any failure)."""
    return [r.target.to_text(omit_final_dot=True) if hasattr(r, "target") else str(r).rstrip(".")
            for r in _query(domain, "NS") or []]


def _attempt_axfr(ns: str, domain: str) -> list[str] | None:
    """Try a full zone transfer of *domain* from nameserver *ns*.

    Returns the transferred record names on success, None if the server refused / errored. The NS
    hostname is resolved to an IP first (dns.query.xfr needs an address). Read-only.
    """
    try:
        ns_ips = [str(a) for a in dns.resolver.resolve(ns, "A", lifetime=10)]
    except dns.exception.DNSException:
        ns_ips = [ns]
    for ip in ns_ips:
        try:
            xfr = dns.query.xfr(ip, domain, lifetime=10)
            zone = dns.zone.from_xfr(xfr)
            return sorted(name.to_text() for name in zone.nodes.keys())
        except Exception as exc:  # noqa: BLE001 — refusal/timeout/format error → this NS is not open
            logger.debug(f"dns_check: AXFR {domain} @ {ip} refused/failed: {exc}")
            continue
    return None


def _check_zone_transfer(domain: str) -> Finding:
    """A DNS zone transfer (AXFR) that any client can request dumps the ENTIRE zone — every host,
    sub-domain and internal record — in one query. It is a high-impact information disclosure that
    hands an attacker the full internal attack surface (CWE-200). This check asks each authoritative
    nameserver for the zone and reports success. Read-only recon against the target's own domain.
    """
    nameservers = _nameservers(domain)
    if not nameservers:
        return _finding(
            "Zone Transfer (AXFR) — Not Tested",
            f"No NS records resolved for {domain}, so a zone-transfer attempt was not made.",
            Severity.INFO,
            raw={"axfr": None, "nameservers": []},
        )

    for ns in nameservers:
        names = _attempt_axfr(ns, domain)
        if names is not None:
            sample = names[:_AXFR_MAX_SAMPLE]
            more = len(names) - len(sample)
            return _finding(
                "DNS Zone Transfer Allowed (AXFR)",
                f"Nameserver {ns} served a full AXFR zone transfer for {domain}, exposing all "
                f"{len(names)} record name(s) in the zone (internal hosts, sub-domains, staging/admin "
                f"endpoints). Sample: {', '.join(sample)}" + (f" … (+{more} more)" if more > 0 else "")
                + ". This is a serious information disclosure (CWE-200) — the whole attack surface "
                "is revealed in one query.",
                Severity.HIGH,
                recommendation=(
                    "Restrict AXFR on every authoritative nameserver to the specific IPs of your "
                    "secondary/slave servers (e.g. BIND 'allow-transfer { <secondaries>; };'). Public "
                    "zone transfer should be disabled entirely."),
                raw={"axfr": ns, "record_count": len(names), "sample": sample,
                     "nameservers": nameservers},
                # AXFR is information disclosure, not an email-spoofing weakness: override the
                # module default so the finding carries the correct CWE/ATT&CK.
                cwe="CWE-200",
                mitre=["T1590.002"],
            )

    return _finding(
        "Zone Transfer (AXFR) — Refused",
        f"All {len(nameservers)} authoritative nameserver(s) for {domain} refused a zone transfer "
        "(the expected, secure behaviour).",
        Severity.INFO,
        raw={"axfr": False, "nameservers": nameservers},
    )


def run(engine: ScanEngine) -> list[Finding]:
    hostname = urlparse(engine.url).hostname or ""
    # Mail policy, DNSSEC keys and name servers live at the domain's apex, not on app.example.com.
    domain = registrable_domain(hostname)
    if domain is None:
        return [_finding(
            "DNS Check Not Applicable",
            f"'{hostname}' is an IP address, a local name or a public suffix: it has no domain of its "
            "own whose email and DNS posture could be assessed.",
            Severity.INFO,
            raw={"hostname": hostname},
        )]

    return [
        _check_mx(domain),
        _check_spf(domain),
        _check_dmarc(domain),
        _check_dkim(domain),
        _check_caa(hostname),
        _check_dnssec(domain),
        _check_zone_transfer(domain),
    ]
