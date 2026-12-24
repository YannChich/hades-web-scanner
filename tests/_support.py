"""Shared test helpers (transports, fakes, fixtures-free utilities).

Imported by the themed test modules; not collected by pytest itself.
"""

from __future__ import annotations

import functools  # noqa: F401
import json  # noqa: F401
import os  # noqa: F401
import re  # noqa: F401
import sys  # noqa: F401
from datetime import datetime, timedelta, timezone  # noqa: F401
from types import SimpleNamespace  # noqa: F401
from unittest.mock import MagicMock  # noqa: F401
from urllib.parse import parse_qs, urlparse  # noqa: F401

import httpx
import pytest  # noqa: F401

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from scanner.engine import Finding, ScanEngine, Severity  # noqa: E402,F401
from scanner.output.scorer import calculate_score  # noqa: E402,F401

# Aliases some original call sites used.
_functools = functools
_NS = SimpleNamespace
_re_domxss = re


class MockTransport(httpx.BaseTransport):
    """Routes requests to a URL-keyed response dict."""

    def __init__(
        self,
        responses: dict[str, httpx.Response],
        default_status: int = 404,
    ) -> None:
        self._responses = responses
        self._default = default_status

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        # Exact match
        if url in self._responses:
            return self._responses[url]
        # Prefix match (catches injected query strings that share a base path)
        for key, resp in self._responses.items():
            if url.startswith(key):
                return resp
        return httpx.Response(self._default, text="")


def _make_finding(severity: Severity, module: str = "test", **raw) -> Finding:
    return Finding(
        module=module,
        title="Test finding",
        description="",
        severity=severity,
        raw=raw,
    )


class _FakeCrawlEngine:
    def __init__(self, pages: dict[str, str]) -> None:
        from scanner.crawler import CrawlResult

        self.url = "https://t"
        self._cr = CrawlResult(pages=pages)

    def get_crawl(self):
        return self._cr

    def get_scripts(self):
        return {}

    def get_source_maps(self):
        return []

    def get_js_endpoints(self):
        from scanner.js_endpoints import collect_js_endpoints

        return collect_js_endpoints(self)

    def get_graphql_ops(self):
        from scanner.js_endpoints import collect_graphql_ops

        return collect_graphql_ops(self)


_REFLECTED_PAGE = (
    '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">\n'
    '<html><!-- InstanceBegin template="/Templates/Main.dwt.asp" -->\n'
    '<head><!-- InstanceBeginEditable name="doctitle" --><title>acuforum login</title>\n'
    '<!-- InstanceEndEditable --></head><body>\n'
    '<a href="./Login.asp?RetURL=http%3A%2F%2F169%2E254%2E169%2E254%2Flatest%2Fmeta%2Ddata%2F">login</a>\n'
    '</body><!-- InstanceEnd --></html>'
)

_REAL_AWS_META = "ami-id\nami-launch-index\nhostname\ninstance-id\nlocal-ipv4\npublic-keys/\n"


def _resp(text: str, status: int = 200):
    return type("_R", (), {"text": text, "status_code": status})()


_MOCK_KEV = {
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-23017",
            "vendorProject": "nginx",
            "product": "nginx",
            "vulnerabilityName": "nginx DNS Resolver Off-by-One",
            "dateAdded": "2022-02-10",
            "dueDate": "2022-03-03",
            "requiredAction": "Apply updates.",
            "shortDescription": "nginx resolver bug.",
        }
    ]
}

_MOCK_EPSS = "#model_version:v2024\ncve,epss,percentile\nCVE-2021-23017,0.91,0.99\nCVE-0000-0001,0.02,0.10\n"

_MOCK_NVD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-23017",
                "published": "2021-05-25T00:00:00",
                "lastModified": "2021-06-01T00:00:00",
                "descriptions": [{"lang": "en", "value": "off-by-one in the nginx resolver"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N"}, "baseSeverity": "CRITICAL"}
                    ]
                },
                "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                                        "vulnerable": True,
                                        "versionStartIncluding": "0.6.18",
                                        "versionEndExcluding": "1.21.0",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
    ]
}


class _FakeF:
    def __init__(self, vector: str) -> None:
        self.raw = {"cvss_vector": vector}


class _FakePageEval:
    def __init__(self, hits):
        self._hits = hits

    def evaluate(self, expr):
        return self._hits


def _inj_engine(base_url, transport, param_url):
    from scanner.crawler import CrawlResult

    eng = ScanEngine(base_url, rate_delay=0)
    eng.get_crawl = MagicMock(return_value=CrawlResult(parametrised_urls=[param_url]))
    eng._client = httpx.Client(transport=transport, follow_redirects=False, verify=False)
    return eng


class _All404(httpx.BaseTransport):
    def handle_request(self, request):
        return httpx.Response(404, text="nope")


_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/></port>
      <port protocol="tcp" portid="6379"><state state="open"/>
        <service name="redis" product="Redis key-value store" version="6.0.16"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/>
        <service name="https"/></port>
    </ports>
    <os><osmatch name="Linux 5.4"/></os>
  </host>
</nmaprun>"""

_GOBUSTER_OUT = """/admin                (Status: 301) [Size: 234] [--> /admin/]
/images               (Status: 200) [Size: 1234]
/.git                 (Status: 200) [Size: 92]
/server-status        (Status: 403) [Size: 300]
"""


def _html(body: str) -> httpx.Response:
    return httpx.Response(200, text=f"<html><body>{body}</body></html>", headers={"content-type": "text/html"})


def _make_jwt(payload: dict, secret: str = "secret", alg: str = "HS256") -> str:
    import base64
    import hashlib
    import hmac
    import json as _json

    def b64(d):
        return base64.urlsafe_b64encode(_json.dumps(d).encode()).rstrip(b"=").decode()

    signing = f'{b64({"alg": alg, "typ": "JWT"})}.{b64(payload)}'
    if alg == "none":
        return signing + "."
    h = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), signing.encode(), h).digest()).rstrip(b"=").decode()
    return f"{signing}.{sig}"


def _rsa_jwks_and_token():
    """Build (jwks_json, rs256_token): an RSA keypair published as a JWKS plus an RS256 token.

    Generated once (cached) so the suite pays the RSA key-gen cost a single time.
    """
    import base64 as _b64
    import json as _json

    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nums = key.public_key().public_numbers()

    def b64u_int(i: int) -> str:
        b = i.to_bytes((i.bit_length() + 7) // 8, "big")
        return _b64.urlsafe_b64encode(b).rstrip(b"=").decode()

    jwks = _json.dumps(
        {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "n": b64u_int(nums.n), "e": b64u_int(nums.e)}]}
    )

    def b64u(d) -> str:
        return _b64.urlsafe_b64encode(_json.dumps(d).encode()).rstrip(b"=").decode()

    token = f'{b64u({"alg": "RS256", "typ": "JWT"})}.{b64u({"role": "admin"})}.AAAAsignatureAAAA'
    return jwks, token


def _att(result):
    return _NS(status=_NS(name="COMPLETED"), result=result)


def _cipher(name, anon=False, ks=256, eph=None):
    return _NS(cipher_suite=_NS(name=name, openssl_name=name, is_anonymous=anon, key_size=ks), ephemeral_key=eph)


def _ciphers(specs):
    return _att(_NS(accepted_cipher_suites=[_cipher(*s) if isinstance(s, tuple) else _cipher(s) for s in specs]))


class _RecordTransport(httpx.BaseTransport):
    """Mock transport that records every request (prefix-matched responses)."""

    def __init__(self, responses: dict):
        self.responses = responses
        self.requests: list = []

    def handle_request(self, request: httpx.Request):
        self.requests.append(request)
        u = str(request.url)
        for key, resp in self.responses.items():
            if u.startswith(key):
                return resp
        return httpx.Response(404, text="")


class _FreshTransport(httpx.BaseTransport):
    """Builds a FRESH response per call (so self-baseline re-fetches work); handler(url) -> body|None."""

    def __init__(self, handler):
        self.handler = handler

    def handle_request(self, request: httpx.Request):
        body = self.handler(str(request.url))
        return httpx.Response(404, text="") if body is None else httpx.Response(200, html=body)


def main_login_flags_registered() -> bool:
    import main

    ns = main.build_parser().parse_args(
        ["--url", "https://x", "--login-url", "/login", "--login-data", "u=a&p=b", "--login-check", "Logout"]
    )
    return ns.login_url == "/login" and ns.login_data == "u=a&p=b" and ns.login_check == "Logout"


class _CountingTransport(httpx.BaseTransport):
    """Counts requests per URL; returns a fixed status (default 200 'ok')."""

    def __init__(self, status: int = 200):
        self.status = status
        self.count: dict[str, int] = {}

    def handle_request(self, request: httpx.Request):
        u = str(request.url)
        self.count[u] = self.count.get(u, 0) + 1
        return httpx.Response(self.status, text="ok")


class _BoomTransport(httpx.BaseTransport):
    """Simulates an unreachable host (connection refused)."""

    def handle_request(self, request: httpx.Request):
        raise httpx.ConnectError("connection refused")


class _HPPReflect(httpx.BaseTransport):
    """Reflect a duplicated parameter according to *policy*: first|last|both|concat|none."""

    def __init__(self, param: str, policy: str) -> None:
        self.param, self.policy = param, policy

    def handle_request(self, request):
        from urllib.parse import parse_qsl, urlparse

        vals = [v for k, v in parse_qsl(urlparse(str(request.url)).query, keep_blank_values=True) if k == self.param]
        if len(vals) < 2 or self.policy == "none":
            return httpx.Response(200, text="<html>no reflection</html>")
        a, b = vals[0], vals[1]
        if self.policy == "first":
            shown = a
        elif self.policy == "last":
            shown = b
        elif self.policy == "concat":
            shown = f"{a},{b}"
        else:  # both
            shown = f"{a} and {b}"
        return httpx.Response(200, text=f"<html>value={shown}</html>")


class _CacheTransport(httpx.BaseTransport):
    """Return a configured (headers, body) for the root, and optionally a deception body for .css."""

    def __init__(
        self,
        root_headers,
        root_body="<html>account page for alice</html>",
        css_body=None,
        css_ctype="text/html",
        css_status=200,
    ):
        self.root_headers = root_headers
        self.root_body = root_body
        self.css_body = css_body
        self.css_ctype = css_ctype
        self.css_status = css_status

    def handle_request(self, request):
        path = urlparse(str(request.url)).path
        if path.endswith(".css"):
            if self.css_body is None:
                return httpx.Response(404, text="not found")
            return httpx.Response(self.css_status, text=self.css_body, headers={"content-type": self.css_ctype})
        return httpx.Response(200, text=self.root_body, headers=self.root_headers)


class _FakeField:
    def __init__(self, page, name="comment"):
        self._page, self._name = page, name

    def get_attribute(self, attr):
        return self._name if attr in ("name", "id") else None

    def fill(self, value):
        if self._page.vulnerable:
            self._page._capture(value)  # the sink runs the payload

    def evaluate(self, script):  # _submit() form-submit helper
        return True

    def press(self, key):
        pass


class _FakePage:
    def __init__(self, vulnerable=True, num_fields=1, prefix=""):
        self.vulnerable = vulnerable
        self.num_fields = num_fields
        self.prefix = prefix  # how a captured token is recorded ("" or "ALERT:")
        self._hits: list[str] = []
        self.last_url = ""

    def _capture(self, text):
        from urllib.parse import unquote

        # The real browser URL-decodes before the sink runs; decode so a token isn't fused with a
        # neighbouring %27/%22 hex digit.
        for tok in _re_domxss.findall(r"(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])", unquote(text or "")):
            self._hits.append(self.prefix + tok)

    def goto(self, url, timeout=None, wait_until=None):
        self.last_url = url
        if self.vulnerable:
            self._capture(url)

    def wait_for_timeout(self, ms):
        pass

    def evaluate(self, expr):
        return list(self._hits) if "__hadesxss_hits" in expr else None

    def query_selector_all(self, selector):
        return [_FakeField(self) for _ in range(self.num_fields)]

    def close(self):
        pass


class _FakeContext:
    def __init__(self, page_factory):
        self._pf = page_factory

    def new_page(self):
        return self._pf()

    def add_init_script(self, script):
        pass
