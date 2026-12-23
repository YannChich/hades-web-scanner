"""HTTP/2 front-end posture check (scanner/web/h2_downgrade.py), against local HTTP/2 servers."""

from __future__ import annotations

import datetime
import socket
import ssl
import threading

import pytest
from _support import ScanEngine, Severity

from scanner.web import h2_downgrade as hd

REFUSED = hd._REFUSED


class TestVerdict:
    @pytest.mark.parametrize(
        ("baseline", "probe", "expected"),
        [
            ([200, 200], [REFUSED, REFUSED], "rejected"),
            ([200, 200], [400, 400], "rejected"),
            ([405, 405], [REFUSED, 400], "rejected"),
            ([200, 200], [200, 200], "tolerated"),
            ([405, 405], [405, 405], "tolerated"),
            ([200, 200], [200, REFUSED], "inconclusive"),  # rounds disagree
            ([200, 200], [None, None], "inconclusive"),  # timeouts prove nothing
            ([200, 302], [200, 302], "inconclusive"),  # unstable baseline
            ([REFUSED, REFUSED], [REFUSED, REFUSED], "inconclusive"),  # refuses everything
            ([None, None], [200, 200], "inconclusive"),
            ([403, 403], [403, 403], "inconclusive"),  # WAF blocks every POST
            ([502, 502], [502, 502], "inconclusive"),
            ([400, 400], [400, 400], "inconclusive"),
        ],
    )
    def test_verdict(self, baseline, probe, expected):
        assert hd._verdict(baseline, probe) == expected


class TestProbeIsBenign:
    def test_body_has_the_same_length_under_every_interpretation(self):
        """The safety argument: nothing may be left over on a back-end connection."""
        target = hd._target("https://t.com/")
        headers = dict(hd._headers(target, with_te=True))
        assert int(headers["content-length"]) == len(hd._BODY)  # read by length
        assert hd._BODY.index(b"0\r\n\r\n") + 5 == len(hd._BODY)  # read as chunked: ends here too

    def test_only_the_header_under_test_differs(self):
        target = hd._target("https://t.com:8443/a?b=1")
        assert hd._headers(target, True)[:-1] == hd._headers(target, False)
        assert target.authority == "t.com:8443" and target.path == "/a?b=1"


class TestGating:
    @pytest.mark.parametrize(
        ("url", "kwargs"),
        [
            ("https://t.com", {}),  # no --exploit
            ("https://t.com", {"exploit": True, "rate_delay": 5}),  # safe mode
            ("https://t.com", {"exploit": True, "proxy": "http://127.0.0.1:8080"}),
            ("http://t.com", {"exploit": True}),  # h2 needs TLS here
        ],
    )
    def test_nothing_is_sent(self, monkeypatch, url, kwargs):
        monkeypatch.setattr(hd, "_send", lambda *a: pytest.fail("probe sent"))
        with ScanEngine(url, **{"rate_delay": 0, **kwargs}) as eng:
            assert hd.check(eng, None) == []


class TestCheckWithoutAServer:
    """The verdict → finding mapping, with the socket layer (``_send``) replaced by scripted answers."""

    def _run(self, monkeypatch, answers):
        from functools import partial

        from scanner.engine import Finding

        calls = iter(answers)
        monkeypatch.setattr(hd, "_send", lambda target, with_te: next(calls))
        with ScanEngine("https://t.com", rate_delay=0, exploit=True) as eng:
            return hd.check(eng, partial(Finding, "http2_check"))

    def test_tolerated_is_a_low_unverified_indicator(self, monkeypatch):
        # order per round: (baseline, probe); both rounds identical 200 → tolerated
        (finding,) = self._run(monkeypatch, [200, 200, 200, 200])
        assert finding.severity is Severity.LOW and "Tolerates" in finding.title
        assert finding.cwe == "CWE-444" and finding.verified is False
        assert finding.raw["h2_te_posture"] == "tolerated" and finding.raw["confidence"] == "low"
        assert finding.raw["baseline"] == ["200", "200"] and finding.raw["probe"] == ["200", "200"]

    def test_rejected_is_info(self, monkeypatch):
        (finding,) = self._run(monkeypatch, [200, hd._REFUSED, 200, 400])
        assert finding.severity is Severity.INFO and "Rejects" in finding.title
        assert finding.raw["h2_te_posture"] == "rejected" and finding.raw["confidence"] == "medium"

    def test_inconclusive_emits_nothing(self, monkeypatch):
        # baseline disagrees between rounds → no stable valid answer to compare against
        assert self._run(monkeypatch, [200, 200, 500, 200]) == []

    def test_a_single_none_answer_is_inconclusive(self, monkeypatch):
        assert self._run(monkeypatch, [None, None, None, None]) == []


@pytest.fixture(scope="module")
def server_cert(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return path


class TestAgainstLocalServer:
    """End to end over real TLS + HTTP/2 framing on the loopback."""

    @pytest.fixture
    def serve(self, server_cert):
        pytest.importorskip("h2")
        listeners = []

        def _start(validate: bool, alpn: str = "h2") -> str:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(server_cert)
            ctx.set_alpn_protocols([alpn])
            listener = socket.create_server(("127.0.0.1", 0))
            listeners.append(listener)

            def _loop():
                while True:
                    try:
                        raw, _ = listener.accept()
                    except OSError:
                        return
                    self._handle(ctx, raw, validate)

            threading.Thread(target=_loop, daemon=True).start()
            return f"https://127.0.0.1:{listener.getsockname()[1]}"

        yield _start
        for listener in listeners:
            listener.close()

    @staticmethod
    def _handle(ctx, raw, validate):
        import h2.config
        import h2.connection
        import h2.events
        import h2.exceptions

        conn = h2.connection.H2Connection(
            h2.config.H2Configuration(client_side=False, validate_inbound_headers=validate)
        )
        try:
            with ctx.wrap_socket(raw, server_side=True) as sock:
                conn.initiate_connection()
                sock.sendall(conn.data_to_send())
                while data := sock.recv(65535):
                    try:
                        events = conn.receive_data(data)
                    except h2.exceptions.ProtocolError:
                        sock.sendall(conn.data_to_send())  # GOAWAY
                        return
                    for event in events:
                        if isinstance(event, h2.events.StreamEnded):
                            conn.send_headers(event.stream_id, [(":status", "200")], end_stream=True)
                    sock.sendall(conn.data_to_send())
        except OSError:
            pass

    def _run(self, url):
        from functools import partial

        from scanner.engine import Finding

        with ScanEngine(url, rate_delay=0, exploit=True) as eng:
            return hd.check(eng, partial(Finding, "http2_check"))

    def test_compliant_front_end(self, serve):
        (finding,) = self._run(serve(validate=True))
        assert finding.severity == Severity.INFO and "Rejects" in finding.title
        assert finding.raw["baseline"] == ["200", "200"]

    def test_lenient_front_end_is_a_low_unverified_indicator(self, serve):
        (finding,) = self._run(serve(validate=False))
        assert finding.severity == Severity.LOW and "Tolerates" in finding.title
        assert finding.cwe == "CWE-444"
        assert finding.verified is False and finding.raw["confidence"] == "low"

    def test_server_without_http2_yields_nothing(self, serve):
        assert self._run(serve(validate=True, alpn="http/1.1")) == []

    def test_unreachable_server_yields_nothing(self):
        pytest.importorskip("h2")
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        assert self._run(f"https://127.0.0.1:{port}") == []
