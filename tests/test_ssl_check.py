"""ssl_check against real TLS servers on the loopback (each with its own certificate and settings)."""

from __future__ import annotations

import datetime
import ipaddress
import socket
import ssl
import threading
import warnings

import httpx
import pytest
from _support import ScanEngine, Severity
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from scanner.recon import ssl_check

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)
LOOPBACK = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _issue(cn="srv", sans=(LOOPBACK,), issuer=None, start=NOW - DAY, end=NOW + 90 * DAY):
    """Return (certificate, key); self-signed unless *issuer* is such a pair."""
    key = ec.generate_private_key(ec.SECP256R1())
    ca_cert, ca_key = issuer or (None, key)
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(ca_cert.subject if ca_cert else _name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(end)
        .add_extension(x509.BasicConstraints(ca=cn == "ca", path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(ca_key, hashes.SHA256()), key


@pytest.fixture
def serve(tmp_path):
    listeners = []

    def _start(cert, key, versions=(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)) -> ScanEngine:
        pem = tmp_path / "server.pem"
        pem.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            + cert.public_bytes(serialization.Encoding.PEM)
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version, ctx.maximum_version = versions
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def _loop():
            while True:
                try:
                    raw, _ = listener.accept()
                except OSError:
                    return
                try:
                    ctx.wrap_socket(raw, server_side=True).close()
                except OSError:
                    raw.close()

        threading.Thread(target=_loop, daemon=True).start()
        return ScanEngine(f"https://127.0.0.1:{listener.getsockname()[1]}", rate_delay=0)

    yield _start
    for listener in listeners:
        listener.close()


def _problems(engine) -> dict[str, Severity]:
    return {f.title: f.severity for f in ssl_check.run(engine) if f.severity != Severity.INFO}


needs_legacy = pytest.mark.skipif(not ssl_check._LEGACY_PROBES, reason="OpenSSL built without TLS 1.0/1.1")


@needs_legacy
def test_legacy_tls_is_found_behind_a_modern_default(serve):
    """Regression: only the negotiated version was looked at, so this was never reported."""
    engine = serve(*_issue(), versions=(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_3))
    (finding,) = [f for f in ssl_check.run(engine) if "Legacy" in f.title]
    assert finding.severity == Severity.MEDIUM and finding.verified
    assert finding.raw["protocol"] == "TLSv1.3"
    assert finding.raw["legacy_accepted"] == ["TLSv1", "TLSv1.1"]


@needs_legacy
def test_legacy_only_server_is_high_not_a_connection_failure(serve):
    engine = serve(*_issue(), versions=(ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1))
    problems = _problems(engine)
    assert problems["Legacy TLS Protocol: TLSv1"] == Severity.HIGH
    assert "SSL Connection Failed" not in problems


def test_modern_server_has_no_legacy_finding(serve):
    assert not any("Legacy" in title for title in _problems(serve(*_issue())))


def test_ip_target_matches_an_ip_san(serve):
    """Regression: IP entries were ignored, giving a false High 'Hostname Mismatch'."""
    assert list(_problems(serve(*_issue()))) == ["Self-Signed Certificate"]


def test_chain_from_a_private_ca(serve, monkeypatch, tmp_path):
    ca = _issue("ca", sans=())
    engine = serve(*_issue(issuer=ca))
    assert _problems(engine) == {"Untrusted Certificate Chain": Severity.MEDIUM}

    bundle = tmp_path / "ca.pem"
    bundle.write_bytes(ca[0].public_bytes(serialization.Encoding.PEM))
    monkeypatch.setattr(httpx, "create_ssl_context", lambda: ssl.create_default_context(cafile=bundle))
    assert _problems(engine) == {}  # same server, now a trusted CA


def test_certificate_not_yet_valid(serve):
    problems = _problems(serve(*_issue(start=NOW + DAY)))
    assert problems["SSL Certificate Not Yet Valid"] == Severity.HIGH


@pytest.mark.parametrize(
    ("sans", "host", "title"),
    [
        ([x509.DNSName("example.com")], "example.com", None),
        ([x509.DNSName("*.Example.com")], "WWW.example.com", None),
        ([x509.DNSName("*.example.com")], "example.com", "Hostname Mismatch"),
        ([x509.DNSName("*.example.com")], "a.b.example.com", "Hostname Mismatch"),
        ([x509.DNSName("*.0.0.1")], "127.0.0.1", "Hostname Mismatch"),  # wildcards never cover an IP
        ([x509.IPAddress(ipaddress.ip_address("2001:db8::1"))], "2001:db8:0::1", None),
        ((), "example.com", "Certificate Has No Subject Alternative Name"),
    ],
)
def test_hostname_rules(sans, host, title):
    cert, _ = _issue("example.com", sans=sans)
    finding = ssl_check._check_hostname(cert, host)
    assert (finding.title if finding else None) == title


def test_unreachable_server():
    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    engine = ScanEngine(f"https://127.0.0.1:{port}", rate_delay=0)
    assert list(_problems(engine)) == ["SSL Connection Failed"]


def test_tls_audit_uses_the_same_name_rules():
    from scanner.tls.hephaestus_tls import _hostname_matches

    ip_cert, _ = _issue()
    assert _hostname_matches(ip_cert, "127.0.0.1") is True
    assert _hostname_matches(ip_cert, "10.0.0.1") is False
    assert _hostname_matches(_issue(sans=())[0], "127.0.0.1") is None
