"""
ssl_check — inspects the TLS/SSL certificate and protocol version of the target.

Checks expiry, self-signed status, chain of trust, hostname match and issuer/subject info. A client
always negotiates the best version both sides know, so the connection used to read the certificate
says nothing about TLS 1.0/1.1 still being enabled: each legacy version is offered on its own, and
reported only when the server completes the handshake with it.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import warnings
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID
from loguru import logger

from scanner.domains import is_ip
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "ssl_check"

_TIMEOUT = 10
_LEGACY_TLS = {"TLSv1", "TLSv1.1", "SSLv2", "SSLv3"}
# (display name, version to offer) — only what the local OpenSSL build can still speak is probed.
_LEGACY_PROBES = [
    (name, version)
    for name, version, available in (
        ("TLSv1", ssl.TLSVersion.TLSv1, ssl.HAS_TLSv1),
        ("TLSv1.1", ssl.TLSVersion.TLSv1_1, ssl.HAS_TLSv1_1),
    )
    if available
]
# OpenSSL verify codes already covered by a dedicated finding: not yet valid, expired, self-signed.
_VERIFY_CODES_REPORTED_ELSEWHERE = {9, 10, 18}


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


def _get_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
    try:
        return str(name.get_attributes_for_oid(oid)[0].value)
    except IndexError:
        return ""


def _inspection_context(only: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A client context that connects to *anything*, however weak, since the point is to examine it.

    With *only*, that single protocol version is offered.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")       # modern OpenSSL otherwise refuses legacy TLS by itself
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = only or ssl.TLSVersion.MINIMUM_SUPPORTED
        if only:
            ctx.maximum_version = only
    return ctx


def _handshake(ctx: ssl.SSLContext, hostname: str, port: int) -> tuple[str, bytes]:
    """Complete a TLS handshake; return (negotiated version, peer certificate in DER)."""
    with socket.create_connection((hostname, port), timeout=_TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
            return tls.version() or "unknown", tls.getpeercert(binary_form=True) or b""


def _fetch_cert_and_protocol(hostname: str, port: int) -> tuple[x509.Certificate, str]:
    """Open a TLS connection and return the parsed cert + negotiated protocol string."""
    protocol, der = _handshake(_inspection_context(), hostname, port)
    return x509.load_der_x509_certificate(der), protocol


def _legacy_versions(hostname: str, port: int) -> list[str]:
    """Legacy protocol versions the server really accepts (a failed handshake proves nothing)."""
    accepted = []
    for name, version in _LEGACY_PROBES:
        try:
            _handshake(_inspection_context(version), hostname, port)
        except OSError as exc:               # ssl.SSLError is an OSError
            logger.debug(f"ssl_check: {hostname}:{port} did not accept {name}: {exc}")
        else:
            accepted.append(name)
    return accepted


def _check_trust(hostname: str, port: int) -> Finding | None:
    """Validate the chain the way a browser does, against the public CA bundle."""
    ctx = httpx.create_ssl_context()
    ctx.check_hostname = False               # reported separately, with the certificate's names
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT    # on since Python 3.13; stricter than browsers are
    try:
        _handshake(ctx, hostname, port)
    except ssl.SSLCertVerificationError as exc:
        if exc.verify_code in _VERIFY_CODES_REPORTED_ELSEWHERE:
            return None
        return _finding(
            "Untrusted Certificate Chain",
            f"The certificate served by {hostname}:{port} does not chain to a public CA: "
            f"{exc.verify_message}. Either the server omits an intermediate certificate (some clients "
            "fail while browsers that cached it work), or it was issued by a private CA.",
            Severity.MEDIUM,
            recommendation="Serve the full chain (leaf + intermediates), or use a publicly trusted CA if "
                           "the site is meant for the public.",
            raw={"verify_code": exc.verify_code, "verify_message": exc.verify_message,
                 "confidence": "high", "verified": True,
                 "verification": f"chain validation failed: {exc.verify_message}"},
        )
    except OSError as exc:                   # e.g. a legacy-only server: not a trust problem
        logger.debug(f"ssl_check: trust check of {hostname}:{port} inconclusive: {exc}")
    return None


def _check_expiry(cert: x509.Certificate, hostname: str) -> list[Finding]:
    findings: list[Finding] = []
    now = datetime.now(timezone.utc)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - now).days

    # Always emit an Info finding with the validity window
    findings.append(_finding(
        "SSL Certificate Validity",
        f"Valid from {not_before.strftime('%Y-%m-%d')} to {not_after.strftime('%Y-%m-%d')} "
        f"({days_left} day(s) remaining)",
        Severity.INFO,
        raw={
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_remaining": days_left,
        },
    ))

    if not_before > now:
        findings.append(_finding(
            "SSL Certificate Not Yet Valid",
            f"Certificate for {hostname} only becomes valid on {not_before.strftime('%Y-%m-%d %H:%M')} UTC. "
            "Clients reject it until then.",
            Severity.HIGH,
            recommendation="Check the server's and the issuer's clocks, or deploy the certificate later.",
            raw={"not_before": not_before.isoformat()},
        ))

    if days_left < 0:
        findings.append(_finding(
            "SSL Certificate Expired",
            f"Certificate for {hostname} expired {abs(days_left)} day(s) ago "
            f"({not_after.strftime('%Y-%m-%d')}). Browsers will block access.",
            Severity.CRITICAL,
            recommendation="Renew the SSL certificate immediately.",
            raw={"expired_days_ago": abs(days_left)},
        ))
    elif days_left < 7:
        findings.append(_finding(
            "SSL Certificate Expiring Very Soon",
            f"Certificate expires in {days_left} day(s) ({not_after.strftime('%Y-%m-%d')}).",
            Severity.HIGH,
            recommendation="Renew the SSL certificate within the next 24–48 hours.",
            raw={"days_remaining": days_left},
        ))
    elif days_left < 30:
        findings.append(_finding(
            "SSL Certificate Expiring Soon",
            f"Certificate expires in {days_left} day(s) ({not_after.strftime('%Y-%m-%d')}).",
            Severity.MEDIUM,
            recommendation="Schedule certificate renewal before expiry.",
            raw={"days_remaining": days_left},
        ))

    return findings


def _check_self_signed(cert: x509.Certificate) -> Finding | None:
    issuer_cn = _get_name_attr(cert.issuer, NameOID.COMMON_NAME)
    subject_cn = _get_name_attr(cert.subject, NameOID.COMMON_NAME)
    if cert.issuer == cert.subject:
        return _finding(
            "Self-Signed Certificate",
            f"Certificate is self-signed (issuer == subject: \"{issuer_cn or subject_cn}\"). "
            "Browsers will display a security warning.",
            Severity.LOW,
            recommendation="Replace with a certificate issued by a trusted CA (e.g. Let's Encrypt).",
            raw={"issuer": issuer_cn, "subject": subject_cn},
        )
    return None


def _check_hostname(cert: x509.Certificate, hostname: str) -> Finding | None:
    host = hostname.lower().rstrip(".")
    dns_names: list[str] = []
    ip_names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = san.get_values_for_type(x509.DNSName)
        ip_names = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass

    if not dns_names and not ip_names:
        cn = _get_name_attr(cert.subject, NameOID.COMMON_NAME)
        return _finding(
            "Certificate Has No Subject Alternative Name",
            f"The certificate only names its host in the Common Name (\"{cn}\"), which browsers have "
            f"ignored for years: they reject it for \"{hostname}\" whatever the CN says.",
            Severity.HIGH,
            recommendation="Reissue the certificate with the hostname in the SAN extension.",
            raw={"hostname": hostname, "cert_names": [cn] if cn else []},
        )

    def _matches(name: str) -> bool:
        name = name.lower().rstrip(".")
        if name.startswith("*."):            # a wildcard covers exactly one label
            return host.partition(".")[2] == name[2:]
        return name == host

    # An IP target must be listed as an IP entry; DNS names and wildcards never cover it.
    matched = str(ipaddress.ip_address(host)) in ip_names if is_ip(host) else any(map(_matches, dns_names))
    if not matched:
        names = dns_names + ip_names
        return _finding(
            "Hostname Mismatch",
            f"Certificate SANs {names} do not match hostname \"{hostname}\". "
            "Clients will reject this certificate.",
            Severity.HIGH,
            recommendation="Obtain a certificate that covers the target hostname.",
            raw={"hostname": hostname, "cert_names": names},
        )
    return None


_WEAK_SIG = {"md5", "sha1"}


def _check_signature_algorithm(cert: x509.Certificate) -> Finding | None:
    """Flag a certificate signed with a broken hash (MD5/SHA-1) — vulnerable to collision forgery
    and distrusted by modern browsers."""
    algo = cert.signature_hash_algorithm
    name = (getattr(algo, "name", "") or "").lower()
    if name in _WEAK_SIG:
        return _finding(
            f"Weak Certificate Signature Algorithm: {name.upper()}",
            f"The certificate is signed with {name.upper()}, which is cryptographically broken "
            "(practical collision attacks) and distrusted by modern browsers.",
            Severity.MEDIUM,
            recommendation="Reissue the certificate with a SHA-256 (or stronger) signature.",
            raw={"signature_algorithm": name},
        )
    return None


def _check_key_strength(cert: x509.Certificate) -> Finding | None:
    """Flag an undersized RSA/DSA public key (< 2048 bits)."""
    from cryptography.hazmat.primitives.asymmetric import dsa, rsa

    pub = cert.public_key()
    size = getattr(pub, "key_size", None)
    if isinstance(pub, (rsa.RSAPublicKey, dsa.DSAPublicKey)) and size and size < 2048:
        kind = "RSA" if isinstance(pub, rsa.RSAPublicKey) else "DSA"
        return _finding(
            f"Weak Certificate Key Size: {size}-bit {kind}",
            f"The certificate uses a {size}-bit {kind} public key. Keys below 2048 bits are "
            "considered weak and are no longer accepted by CAs or browsers.",
            Severity.HIGH,
            recommendation="Reissue the certificate with at least a 2048-bit RSA key, or a 256-bit "
                           "ECDSA key.",
            raw={"key_size": size, "key_type": kind},
        )
    return None


def _check_protocol(protocol: str, legacy: list[str]) -> Finding | None:
    """Flag TLS 1.0/1.1: High when it is the best the server offers, Medium when merely enabled."""
    if protocol in _LEGACY_TLS:
        return _finding(
            f"Legacy TLS Protocol: {protocol}",
            f"The best version the server offers is {protocol}, which is deprecated (RFC 8996) and "
            "cryptographically weak. Current browsers refuse to connect.",
            Severity.HIGH,
            recommendation="Enable TLS 1.2 and 1.3, then disable TLS 1.0 and 1.1.",
            raw={"protocol": protocol, "legacy_accepted": legacy, "verified": True,
                 "verification": f"handshake negotiated {protocol}"},
        )
    if legacy:
        names = ", ".join(legacy)
        return _finding(
            f"Legacy TLS Enabled: {names}",
            f"The server prefers {protocol} but still completes a handshake with {names}, deprecated by "
            "RFC 8996 and prohibited by PCI DSS. It keeps weak MD5/SHA-1-based handshakes reachable "
            "for outdated clients.",
            Severity.MEDIUM,
            recommendation="Disable TLS 1.0 and 1.1 on the server; require TLS 1.2 as minimum.",
            raw={"protocol": protocol, "legacy_accepted": legacy, "confidence": "high", "verified": True,
                 "verification": f"handshake completed with {names} offered alone"},
        )
    return None


def run(engine: ScanEngine) -> list[Finding]:
    parsed = urlparse(engine.url)
    hostname = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)

    if parsed.scheme != "https":
        return [_finding(
            "No TLS — Plain HTTP",
            f"{engine.url} uses HTTP; no SSL certificate to inspect.",
            Severity.HIGH,
            recommendation="Enable HTTPS and redirect all HTTP traffic to HTTPS.",
            raw={"scheme": parsed.scheme},
        )]

    if not hostname:
        logger.warning("ssl_check: could not extract hostname from URL")
        return []

    try:
        cert, protocol = _fetch_cert_and_protocol(hostname, port)
    except Exception as exc:
        logger.warning(f"ssl_check: connection failed for {hostname}:{port}: {exc}")
        return [_finding(
            "SSL Connection Failed",
            f"Could not establish TLS connection to {hostname}:{port}: {exc}",
            Severity.HIGH,
            recommendation="Verify the server is reachable and TLS is properly configured.",
            raw={"error": str(exc)},
        )]

    findings: list[Finding] = []

    # Issuer / subject info
    subject_cn = _get_name_attr(cert.subject, NameOID.COMMON_NAME)
    issuer_cn = _get_name_attr(cert.issuer, NameOID.COMMON_NAME)
    issuer_org = _get_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
    findings.append(_finding(
        "SSL Certificate Info",
        f"Subject: {subject_cn} | Issuer: {issuer_org or issuer_cn} | Protocol: {protocol}",
        Severity.INFO,
        raw={
            "subject_cn": subject_cn,
            "issuer_cn": issuer_cn,
            "issuer_org": issuer_org,
            "protocol": protocol,
            "serial": str(cert.serial_number),
        },
    ))

    findings.extend(_check_expiry(cert, hostname))

    self_signed = _check_self_signed(cert)
    if self_signed:
        findings.append(self_signed)

    hostname_mismatch = _check_hostname(cert, hostname)
    if hostname_mismatch:
        findings.append(hostname_mismatch)

    if not self_signed:
        untrusted = _check_trust(hostname, port)
        if untrusted:
            findings.append(untrusted)

    proto_finding = _check_protocol(protocol, _legacy_versions(hostname, port))
    if proto_finding:
        findings.append(proto_finding)

    sig_finding = _check_signature_algorithm(cert)
    if sig_finding:
        findings.append(sig_finding)

    key_finding = _check_key_strength(cert)
    if key_finding:
        findings.append(key_finding)

    return findings
