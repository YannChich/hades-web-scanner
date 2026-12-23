"""subdomain_scan: aliases of names that no longer exist, and the sources it reads names from."""
from __future__ import annotations

import dns.exception
import dns.message
import dns.resolver
import dns.rrset
import httpx
import pytest
from _support import ScanEngine, Severity

from scanner.web import subdomain_scan

GONE = "NXDOMAIN"


@pytest.fixture
def zone(monkeypatch):
    """A fake DNS: ``{name: IP | alias | GONE}``; a name that is not listed does not exist."""
    def install(records: dict[str, str], labels=(), ct=()):
        def resolve(host, rdtype="A", **_):
            query = dns.message.make_query(host, "A")
            response = dns.message.make_response(query)
            name = host
            while records.get(name, GONE) != GONE:
                value = records[name]
                kind = "A" if value[0].isdigit() else "CNAME"
                response.answer.append(dns.rrset.from_text(
                    f"{name}.", 60, "IN", kind, value if kind == "A" else f"{value}."))
                if kind == "A":
                    return dns.resolver.Answer(query.question[0].name, 1, 1,
                                               dns.message.from_wire(response.to_wire()))
                name = value
            response.set_rcode(3)
            response = dns.message.from_wire(response.to_wire())      # as received from a server
            qname = query.question[0].name
            raise dns.resolver.NXDOMAIN(qnames=[qname], responses={qname: response})

        def getaddrinfo(host):
            try:
                return {str(rr) for rr in resolve(host)}
            except dns.resolver.NXDOMAIN:
                return None

        monkeypatch.setattr(dns.resolver, "resolve", resolve)
        monkeypatch.setattr(subdomain_scan, "_resolve", getaddrinfo)
        monkeypatch.setattr(subdomain_scan, "_load_labels", lambda: list(labels))
        monkeypatch.setattr(subdomain_scan, "_crtsh", lambda domain, proxy=None: set(ct))
        monkeypatch.setattr(subdomain_scan, "_fetch_body", lambda engine, host: None)
        return subdomain_scan.run(ScanEngine("https://example.com", rate_delay=0))
    return install


class TestDanglingAlias:
    def test_deleted_cloud_resource(self, zone):
        finding, = zone({"shop.example.com": "shop-prod.azurewebsites.net"}, ct=["shop.example.com"])
        assert finding.severity is Severity.HIGH and finding.mitre == ["T1584.001"]
        assert finding.raw["service"] == "Azure App Service" and not finding.verified
        assert finding.raw["evidence"] == [
            "shop.example.com → shop-prod.azurewebsites.net (CNAME)",
            "shop-prod.azurewebsites.net → NXDOMAIN (does not exist)"]

    def test_end_of_a_chain_is_what_matters(self, zone):
        finding, = zone({"cdn.example.com": "x.partner.org", "x.partner.org": "x.trafficmanager.net"},
                        labels=["cdn"])
        assert finding.raw["dns_target"] == "x.trafficmanager.net"

    def test_missing_domain(self, zone):
        finding, = zone({"blog.example.com": "blog.old-agency.net"}, labels=["blog"])
        assert finding.severity is Severity.HIGH and finding.raw["service"] == "old-agency.net"

    def test_unknown_service_whose_domain_exists_is_low(self, zone):
        finding, = zone({"help.example.com": "acme.vendor.net", "vendor.net": "203.0.113.4"}, labels=["help"])
        assert finding.severity is Severity.LOW and finding.title == "Dangling DNS Record: help.example.com"

    def test_alias_inside_the_same_zone_is_not_reported(self, zone):
        finding, = zone({"a.example.com": "b.example.com"}, labels=["a"])
        assert "None Found" in finding.title

    def test_reported_along_with_live_names(self, zone):
        findings = zone({"www.example.com": "203.0.113.4", "old.example.com": "old.cloudapp.net"},
                        labels=["www", "old", "nothing"])
        assert [f.raw.get("service") for f in findings if f.severity is Severity.HIGH] == ["Azure Cloud Services"]
        assert findings[0].raw["subdomains"] == ["www.example.com"]

    @pytest.mark.parametrize("error", [dns.exception.Timeout(), dns.resolver.NoNameservers(), ValueError("bad")])
    def test_failed_lookup_proves_nothing(self, monkeypatch, error):
        def resolve(*_, **__):
            raise error

        monkeypatch.setattr(dns.resolver, "resolve", resolve)
        assert subdomain_scan._missing_name("shop.example.com") is None


class TestSources:
    def test_certificate_names_are_cleaned(self, monkeypatch):
        entries = [{"name_value": "*.dev.example.com\nWWW.example.com"}, {"name_value": "admin@example.com"},
                   {"name_value": "it@corp.example.com"}, {"name_value": "a b.example.com"},
                   {"name_value": "evil-example.com"}, {"other": 1}]
        monkeypatch.setattr(httpx, "get", lambda *_, **__: httpx.Response(200, json=entries))
        assert subdomain_scan._crtsh("example.com") == {"dev.example.com", "www.example.com"}

    @pytest.mark.parametrize("response", [httpx.Response(502), httpx.Response(200, text="<html>busy</html>")])
    def test_unavailable_certificate_logs(self, monkeypatch, response):
        monkeypatch.setattr(httpx, "get", lambda *_, **__: response)
        assert subdomain_scan._crtsh("example.com") == set()

    def test_wordlist(self, monkeypatch, tmp_path):
        monkeypatch.setattr(subdomain_scan, "PROJECT_ROOT", tmp_path)
        monkeypatch.setattr(subdomain_scan, "WORDLIST_SUBDOMAINS", "words.txt")
        assert subdomain_scan._load_labels() == []
        (tmp_path / "words.txt").write_text("# comment\nWWW\nwww\n\napi\n")
        assert subdomain_scan._load_labels() == ["www", "api"]

    def test_cname_targets(self, monkeypatch):
        def resolve(host, rdtype, **_):
            if rdtype == "A":
                raise dns.resolver.NXDOMAIN
            message = dns.message.make_response(dns.message.make_query(host, "CNAME"))
            message.answer.append(dns.rrset.from_text(f"{host}.", 60, "IN", "CNAME", "Acme.GitHub.io."))
            message = dns.message.from_wire(message.to_wire())
            return dns.resolver.Answer(message.question[0].name, 5, 1, message)

        monkeypatch.setattr(dns.resolver, "resolve", resolve)
        assert subdomain_scan._cname_targets("docs.example.com") == {"acme.github.io"}
