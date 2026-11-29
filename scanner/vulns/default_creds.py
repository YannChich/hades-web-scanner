"""
default_creds — advisory detection of services that ship with well-known default credentials.

This module is deliberately NON-INTRUSIVE: it fingerprints management interfaces
(phpMyAdmin, Tomcat Manager, Jenkins, Grafana, GitLab, Adminer, …) by their pages/realms
and reports the *documented* default credentials for manual verification. It never submits
login attempts — actively trying credentials against a third party is intrusive and may be
illegal. Findings are Medium: a prompt to confirm the defaults were changed.
"""
from __future__ import annotations

import difflib
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

import httpx
from loguru import logger

from scanner.engine import Finding, Severity, ScanEngine

MODULE = "default_creds"

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


@dataclass(frozen=True)
class _Service:
    name: str
    path: str               # path that identifies the service
    signature: str          # case-insensitive substring (in body or WWW-Authenticate)
    defaults: str           # documented default credentials
    login_url: str          # where an operator would log in


_SERVICES: list[_Service] = [
    _Service("phpMyAdmin",      "/phpmyadmin/",       "phpmyadmin",        "root / (empty)", "/phpmyadmin/"),
    _Service("Adminer",         "/adminer.php",       "adminer",           "(server-dependent)", "/adminer.php"),
    _Service("Tomcat Manager",  "/manager/html",      "tomcat",            "tomcat/tomcat, admin/admin", "/manager/html"),
    _Service("Jenkins",         "/login",             "jenkins",           "(no default; check setup wizard)", "/login"),
    _Service("Grafana",         "/login",             "grafana",           "admin/admin", "/login"),
    _Service("Kibana",          "/app/kibana",        "kibana",            "elastic/changeme", "/login"),
    _Service("GitLab",          "/users/sign_in",     "gitlab",            "root/5iveL!fe (old installs)", "/users/sign_in"),
    _Service("WordPress",       "/wp-login.php",      "wordpress",         "admin/admin (if unchanged)", "/wp-login.php"),
    _Service("Jenkins script",  "/script",            "jenkins",           "(no default; check setup wizard)", "/script"),
    _Service("RabbitMQ",        "/",                  "rabbitmq",          "guest/guest", "/"),
    _Service("PgAdmin",         "/pgadmin4",          "pgadmin",           "(set at install)", "/pgadmin4"),
    _Service("Portainer",       "/",                  "portainer",         "admin/(set on first run)", "/"),
    # Monitoring / dashboards
    _Service("Zabbix",          "/zabbix/",           "zabbix",            "Admin/zabbix", "/zabbix/"),
    _Service("Cacti",           "/cacti/",            "cacti",             "admin/admin", "/cacti/"),
    _Service("Nagios",          "/nagios/",           "nagios",            "nagiosadmin/(set at install)", "/nagios/"),
    _Service("Netdata",         "/",                  "netdata",           "(no authentication by default)", "/"),
    _Service("Prometheus",      "/graph",             "prometheus",        "(no authentication by default)", "/graph"),
    # CI/CD, code & quality
    _Service("SonarQube",       "/",                  "sonarqube",         "admin/admin", "/sessions/new"),
    _Service("Harbor",          "/account/sign-in",   "harbor",            "admin/Harbor12345", "/account/sign-in"),
    _Service("Keycloak",        "/admin/",            "keycloak",          "admin/admin (set at bootstrap)", "/admin/"),
    # Data platforms & object stores
    _Service("MinIO Console",   "/minio",             "minio",             "minioadmin/minioadmin", "/minio"),
    _Service("Mongo Express",   "/",                  "mongo express",     "admin/pass", "/"),
    _Service("Apache Solr",     "/solr/",             "solr",              "(no authentication by default)", "/solr/"),
    _Service("Couchbase",       "/ui/index.html",     "couchbase",         "Administrator/(set at setup)", "/ui/index.html"),
    _Service("phpPgAdmin",      "/phppgadmin/",       "phppgadmin",        "(PostgreSQL role credentials)", "/phppgadmin/"),
    # Data/workflow tooling
    _Service("Jupyter",         "/tree",              "jupyter",           "(token-based; no password by default)", "/login"),
    _Service("Apache Airflow",  "/home",              "airflow",           "airflow/airflow", "/login/"),
    # App servers & appliances
    _Service("Oracle WebLogic", "/console",           "weblogic",          "weblogic/(set at install)", "/console"),
    _Service("Webmin",          "/",                  "webmin",            "root/(system root password)", "/"),
    _Service("pfSense",         "/",                  "pfsense",           "admin/pfsense", "/"),
    _Service("Splunk",          "/en-US/account/login", "splunk",          "admin/changeme", "/en-US/account/login"),
]


def _title(text: str) -> str:
    m = _TITLE_RE.search(text or "")
    return (m.group(1) if m else "").lower()


def _sig_in_headers(resp: httpx.Response, sig: str) -> bool:
    for h in ("www-authenticate", "server", "x-powered-by", "set-cookie"):
        if sig in resp.headers.get(h, "").lower():
            return True
    return False


def _matches(resp: httpx.Response, svc: _Service, home_text: str) -> bool:
    """Fingerprint *svc* in *resp*, guarding against the two common false positives:

    * a site that merely *mentions* the product name somewhere in its homepage body, and
    * a path that does not exist and was routed back to the homepage / a soft-404 page.
    """
    sig = svc.signature.lower()
    # WWW-Authenticate realm is an unambiguous signal at any status.
    if sig in resp.headers.get("www-authenticate", "").lower():
        return True
    if resp.status_code not in (200, 401, 403):
        return False

    # Services whose probe path is the site root: the homepage IS the response, so a bare body-substring
    # match would fire on any page that name-drops the product. Require a strong location (the <title>
    # or a response header) instead.
    if svc.path == "/":
        return sig in _title(resp.text) or _sig_in_headers(resp, sig)

    # Path-specific services: reject a response that just routed back to the homepage / soft-404.
    if home_text and difflib.SequenceMatcher(None, resp.text[:6000], home_text[:6000]).ratio() > 0.9:
        return False
    return sig in resp.text.lower() or _sig_in_headers(resp, sig)


def _probe(engine: ScanEngine, svc: _Service, home_text: str) -> _Service | None:
    try:
        resp = engine.get(svc.path)
    except httpx.HTTPError as exc:
        logger.debug(f"default_creds: {svc.path} → {exc}")
        return None
    return svc if _matches(resp, svc, home_text) else None


def run(engine: ScanEngine) -> list[Finding]:
    # Deduplicate probe paths (several services share '/').
    seen_paths: set[str] = set()
    to_probe: list[_Service] = []
    for svc in _SERVICES:
        if svc.path not in seen_paths or svc.signature not in {s.signature for s in to_probe}:
            seen_paths.add(svc.path)
            to_probe.append(svc)

    # Homepage baseline — lets the probe reject paths that just route back to the home/soft-404 page.
    try:
        home_text = engine.get().text
    except httpx.HTTPError:
        home_text = ""

    detected: list[_Service] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_probe, engine, s, home_text): s for s in to_probe}
        for future in as_completed(futures):
            result = future.result()
            if result:
                detected.append(result)

    if not detected:
        return [Finding(MODULE, "Default Credentials: No Known Services Detected",
                        "No management interface with documented default credentials was fingerprinted.",
                        Severity.INFO, "", {"confidence": "high"})]

    findings: list[Finding] = []
    for svc in detected:
        full_url = engine.url.rstrip("/") + svc.login_url
        findings.append(Finding(
            module=MODULE,
            title=f"Default-Credential Risk: {svc.name}",
            description=(f"A {svc.name} interface was detected at {full_url}. Documented default "
                         f"credentials for {svc.name}: {svc.defaults}. This scan does NOT attempt to "
                         "log in — verify manually that the defaults have been changed."),
            severity=Severity.MEDIUM,
            recommendation=(f"Confirm {svc.name} is not using default credentials, enforce strong "
                            "unique passwords + MFA, and restrict the interface to a private network."),
            raw={"service": svc.name, "url": full_url, "default_credentials": svc.defaults,
                 "confidence": "medium"},
        ))
    return findings
