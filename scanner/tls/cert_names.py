"""cert_names — which hosts a certificate is valid for, by the rules browsers apply (RFC 9525)."""
from __future__ import annotations

import ipaddress

from cryptography import x509

from scanner.domains import is_ip, normalise_host


def subject_alt_names(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    """The certificate's (DNS names, IP addresses). Both empty when it has no usable SAN extension."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []
    return san.get_values_for_type(x509.DNSName), [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]


def covers(dns_names: list[str], ip_names: list[str], host: str) -> bool:
    """True when *host* is covered. A wildcard stands for exactly one label, and an IP address must be
    listed as such: DNS names and wildcards never cover it."""
    host = normalise_host(host)
    if is_ip(host):
        return str(ipaddress.ip_address(host)) in ip_names
    for name in (n.lower().rstrip(".") for n in dns_names):
        if name == host or (name.startswith("*.") and host.partition(".")[2] == name[2:]):
            return True
    return False
