"""
debug_endpoints — detect exposed debug / management / monitoring endpoints.

Frameworks ship powerful introspection and management surfaces that are meant for localhost or a
protected network but are routinely left reachable in production. They leak configuration, secrets,
internal state — and some (a Werkzeug console, an Actuator heap dump) hand an attacker credentials or
code execution outright. This module probes a curated list of these endpoints and confirms each hit by
a **content signature**, never by status code alone, so a catch-all 200 page cannot false-positive.

Covered:
  * **Spring Boot Actuator** — ``/actuator`` (and legacy root): ``env`` (config/secrets), ``heapdump``
    (a full memory dump — detected by a HEAD, never downloaded), ``beans`` / ``mappings`` /
    ``threaddump`` (internal state), ``health`` (informational).
  * **phpinfo()** — the full PHP configuration page (paths, extensions, env).
  * **Werkzeug / Flask debugger** — the interactive traceback console (code execution if reached).
  * **Django** — a ``DEBUG = True`` error page (settings, SQL, traceback) via a benign 404 probe.
  * **Laravel Telescope / Debugbar**, **Rails** ``/rails/info`` routes, **Apache** ``/server-status``,
    and a **Prometheus** ``/metrics`` endpoint.

Detection only: it performs ordinary GET/HEAD requests (subject to the engine's scope rules) and never
sends a payload or triggers an action. Secrets found in a body are never echoed into evidence.
"""
from __future__ import annotations

import re
import secrets as _secrets
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Callable, Optional

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "debug_endpoints"


def _phpinfo_match(body: str) -> bool:
    """phpinfo() confirmation — tighter than a bare "php version" substring (which a changelog or a
    footer can carry). Require the phpinfo() marker, or "php version" together with a signature only
    the real phpinfo table has."""
    low = body.lower()
    if "phpinfo()" in low:
        return True
    return "php version" in low and any(s in low for s in (
        "zend engine", "php credits", "configuration file (php.ini)", "$_server[", "php license",
        'class="e">', "this program is free software"))


@dataclass(frozen=True)
class _Probe:
    path: str
    name: str
    severity: Severity
    # ALL of `needs_all` and (if given) ANY of `needs_any` must appear in the body (case-folded).
    needs_all: tuple[str, ...] = ()
    needs_any: tuple[str, ...] = ()
    impact: str = ""
    method: str = "GET"          # HEAD for the heap dump (never download it)
    # When set, this predicate decides the match instead of needs_all/needs_any (for signatures that
    # need boolean logic a simple substring list can't express, e.g. phpinfo()).
    predicate: Optional[Callable[[str], bool]] = None


_PROBES: list[_Probe] = [
    # ── Spring Boot Actuator (2.x under /actuator, 1.x at the root) ──
    _Probe("/actuator", "Spring Boot Actuator", Severity.LOW,
           needs_all=("_links",), needs_any=("actuator", "health", "self"),
           impact="the Actuator management surface is enabled and browsable"),
    _Probe("/actuator/env", "Spring Boot Actuator /env", Severity.HIGH,
           needs_all=("propertysources",),
           impact="application configuration is exposed and often contains secrets "
                  "(DB passwords, API keys) in property sources"),
    _Probe("/env", "Spring Boot Actuator /env (legacy)", Severity.HIGH,
           needs_all=("propertysources",),
           impact="legacy Actuator config endpoint exposes property sources (often with secrets)"),
    _Probe("/actuator/beans", "Spring Boot Actuator /beans", Severity.MEDIUM,
           needs_all=("beans",), needs_any=("scope", "type", "dependencies"),
           impact="the full Spring bean graph is exposed (internal structure / attack surface)"),
    _Probe("/actuator/mappings", "Spring Boot Actuator /mappings", Severity.MEDIUM,
           needs_any=("dispatcherservlet", "\"mappings\"", "handlermapping"),
           impact="every request mapping is exposed (hidden routes / internal endpoints)"),
    _Probe("/actuator/threaddump", "Spring Boot Actuator /threaddump", Severity.MEDIUM,
           needs_any=("threadname", "stacktrace", "\"threads\""),
           impact="a full thread/stack dump is exposed (internal state)"),
    _Probe("/actuator/httpexchanges", "Spring Boot Actuator /httpexchanges", Severity.HIGH,
           needs_all=("exchanges",), needs_any=("\"request\"", "timetaken", "\"uri\""),
           impact="recent HTTP exchanges are exposed — request/response headers can leak session "
                  "cookies and Authorization tokens"),
    _Probe("/actuator/httptrace", "Spring Boot Actuator /httptrace", Severity.HIGH,
           needs_all=("traces",), needs_any=("\"request\"", "timetaken", "\"headers\""),
           impact="recent HTTP traces are exposed — request/response headers can leak session cookies "
                  "and Authorization tokens"),
    _Probe("/actuator/configprops", "Spring Boot Actuator /configprops", Severity.MEDIUM,
           needs_any=("configurationproperties", "\"contexts\""),
           impact="resolved configuration properties are exposed (internal settings, sometimes secrets)"),
    _Probe("/actuator/loggers", "Spring Boot Actuator /loggers", Severity.LOW,
           needs_any=("configuredlevel", "\"loggers\""),
           impact="the logging configuration is exposed and may be writable (log tampering)"),
    _Probe("/actuator/health", "Spring Boot Actuator /health", Severity.INFO,
           needs_all=("status",), needs_any=("\"up\"", "\"down\"", "components"),
           impact="the health endpoint is reachable (usually benign, but confirms Actuator is on)"),
    _Probe("/actuator/jolokia", "Jolokia (Actuator)", Severity.HIGH,
           needs_all=("\"request\"", "\"value\"", "\"agent\""),
           impact="Jolokia exposes JMX over HTTP — MBean access can escalate to remote code execution"),
    _Probe("/jolokia", "Jolokia", Severity.HIGH,
           needs_all=("\"request\"", "\"value\"", "\"agent\""),
           impact="Jolokia exposes JMX over HTTP — MBean access can escalate to remote code execution"),
    # ── phpinfo() ──
    _Probe("/phpinfo.php", "phpinfo()", Severity.HIGH, predicate=_phpinfo_match,
           impact="the full PHP configuration is exposed (paths, extensions, environment, secrets)"),
    _Probe("/info.php", "phpinfo()", Severity.HIGH, predicate=_phpinfo_match,
           impact="the full PHP configuration is exposed (paths, extensions, environment)"),
    _Probe("/phpinfo", "phpinfo()", Severity.HIGH, predicate=_phpinfo_match,
           impact="the full PHP configuration is exposed (paths, extensions, environment)"),
    # ── Symfony web profiler ──
    _Probe("/_profiler", "Symfony Web Profiler", Severity.HIGH,
           needs_all=("symfony",), needs_any=("profiler", "web debug toolbar", "sf-toolbar"),
           impact="the Symfony profiler exposes requests, config, env vars and tokens"),
    # ── Go net/http/pprof + expvar ──
    _Probe("/debug/pprof/", "Go pprof", Severity.MEDIUM,
           needs_all=("pprof",), needs_any=("goroutine", "types of profiles available",
                                            "full goroutine stack dump", "/debug/pprof/heap"),
           impact="Go pprof exposes profiling data (heap, goroutine stacks) — memory/state disclosure"),
    _Probe("/debug/vars", "Go expvar", Severity.MEDIUM,
           needs_all=("memstats",), needs_any=("cmdline", "\"alloc\"", "\"gc"),
           impact="Go expvar exposes runtime variables (command line, memory stats)"),
    # ── Laravel ──
    _Probe("/telescope/requests", "Laravel Telescope", Severity.HIGH,
           needs_any=("telescope",),
           impact="Laravel Telescope (requests, queries, secrets, sessions) is exposed"),
    _Probe("/_debugbar/open", "Laravel Debugbar", Severity.MEDIUM,
           needs_any=("phpdebugbar", "debugbar"),
           impact="Laravel Debugbar is exposed (queries, request data, app internals)"),
    # ── Rails ──
    _Probe("/rails/info/routes", "Rails /rails/info/routes", Severity.MEDIUM,
           needs_all=("helper",), needs_any=("http verb", "path", "controller#action"),
           impact="the full Rails route table is exposed (hidden endpoints)"),
    # ── Apache status ──
    _Probe("/server-status", "Apache mod_status", Severity.MEDIUM,
           needs_any=("apache server status",),
           impact="mod_status exposes live requests, client IPs and server internals"),
    # ── Prometheus metrics ──
    _Probe("/metrics", "Prometheus /metrics", Severity.MEDIUM,
           needs_all=("# help", "# type"),
           impact="a Prometheus metrics endpoint exposes internal operational data"),
]

# Werkzeug interactive debugger signature — code execution if reachable.
_WERKZEUG_RE = re.compile(r"werkzeug debugger|the debugger caught an exception|__debugger__", re.I)
# Django DEBUG=True error page signature.
_DJANGO_DEBUG_RE = re.compile(
    r"you'?re seeing this error because you have.{0,40}debug\s*=\s*true"
    r"|using the urlconf defined in|djangotemplates|django version", re.I)


def _match(body: str, probe: _Probe) -> bool:
    if probe.predicate is not None:
        return probe.predicate(body)
    low = body.lower()
    if probe.needs_all and not all(s in low for s in probe.needs_all):
        return False
    if probe.needs_any and not any(s in low for s in probe.needs_any):
        return False
    return bool(probe.needs_all or probe.needs_any)


def _finding(name: str, path: str, severity: Severity, impact: str,
             evidence: list[str]) -> Finding:
    return Finding(
        module=MODULE,
        title=f"Exposed Debug/Management Endpoint: {name}",
        description=(f"The endpoint '{path}' is publicly reachable and responded with content "
                     f"characteristic of {name}: {impact}. Reported on a content-signature match "
                     "(not status alone); any secrets in the response are NOT included in this report."),
        severity=severity,
        recommendation=("Do not expose debug/management/monitoring endpoints to untrusted networks. "
                        "Disable them in production (or bind them to localhost / a protected management "
                        "port), require authentication and authorization, and remove phpinfo/debug "
                        "pages. For Spring Boot, restrict management.endpoints.web.exposure and never "
                        "enable env/heapdump publicly; run Flask/Django with debug off in production."),
        raw={"endpoint": path, "service": name, "confidence": "high", "evidence": evidence},
    )


def _probe_one(engine: ScanEngine, probe: _Probe, home_text: str) -> Finding | None:
    try:
        if probe.method == "HEAD":
            resp = engine.head(probe.path)
        else:
            resp = engine.get(probe.path)
    except httpx.HTTPError as exc:
        logger.debug(f"debug_endpoints: {probe.path} → {exc}")
        return None
    if resp.status_code != 200 or ev.is_block_page(resp):
        return None
    try:
        body = resp.text
    except Exception:  # noqa: BLE001
        body = ""
    # Guard: a response that just routed back to the homepage / soft-404 page is not the endpoint.
    if home_text and SequenceMatcher(None, body[:6000], home_text[:6000]).ratio() > 0.9:
        return None
    if not _match(body, probe):
        return None
    evidence = ev.from_response(resp, indicator=f"{probe.name} signature matched at {probe.path}")
    return _finding(probe.name, probe.path, probe.severity, probe.impact, evidence)


def _check_heapdump(engine: ScanEngine) -> Finding | None:
    """Spring Boot heap dump: a full memory image (credentials, tokens). Confirmed with a HEAD so the
    (potentially huge) body is never downloaded."""
    for path in ("/actuator/heapdump", "/heapdump"):
        try:
            resp = engine.head(path)
        except httpx.HTTPError:
            continue
        if resp.status_code != 200:
            continue
        ctype = resp.headers.get("content-type", "").lower()
        disp = resp.headers.get("content-disposition", "").lower()
        if ("octet-stream" in ctype or "heapdump" in disp or ".hprof" in disp
                or "application/vnd" in ctype):
            evidence = [ev.request_line(resp),
                        ev.note(f"HEAD {path} → 200, content-type {ctype or '?'} "
                                "(memory dump; body not downloaded)")]
            return _finding("Spring Boot Actuator /heapdump", path, Severity.CRITICAL,
                            "a full JVM heap dump is downloadable — it typically contains credentials, "
                            "tokens and session data in memory", evidence)
    return None


def _check_werkzeug_django(engine: ScanEngine, home_text: str) -> list[Finding]:
    """Detect a Werkzeug interactive debugger or a Django DEBUG=True error page via a benign request to
    a path that should not exist (so any debug error page is the app's, not our doing)."""
    findings: list[Finding] = []
    probe_path = f"/hades-debug-{_secrets.token_hex(4)}"
    try:
        resp = engine.get(probe_path)
    except httpx.HTTPError:
        return findings
    try:
        body = resp.text
    except Exception:  # noqa: BLE001
        return findings
    if ev.is_block_page(resp):
        return findings
    if _WERKZEUG_RE.search(body):
        findings.append(_finding(
            "Werkzeug / Flask debugger", probe_path, Severity.CRITICAL,
            "the interactive Werkzeug debugger is enabled — it exposes source, local variables and an "
            "evaluation console that can lead to remote code execution",
            ev.from_response(resp, indicator="Werkzeug interactive debugger signature")))
    elif _DJANGO_DEBUG_RE.search(body) and ("traceback" in body.lower() or "request method" in body.lower()
                                            or "debug = true" in body.lower()):
        findings.append(_finding(
            "Django DEBUG=True error page", probe_path, Severity.HIGH,
            "Django is running with DEBUG=True — error pages leak settings, installed apps, SQL and "
            "full tracebacks",
            ev.from_response(resp, indicator="Django debug error-page signature")))
    return findings


def run(engine: ScanEngine) -> list[Finding]:
    # Homepage baseline to reject endpoints that merely route back to the home/soft-404 page.
    try:
        home_text = engine.get().text
    except httpx.HTTPError:
        home_text = ""

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(getattr(engine, "threads", 8) or 8, 10))) as pool:
        futures = [pool.submit(_probe_one, engine, p, home_text) for p in _PROBES]
        futures.append(pool.submit(_check_heapdump, engine))
        for fut in as_completed(futures):
            try:
                result = fut.result()
            except Exception as exc:  # noqa: BLE001 — one probe must never abort the module
                logger.debug(f"debug_endpoints: probe failed: {exc}")
                result = None
            if result:
                findings.append(result)

    findings.extend(_check_werkzeug_django(engine, home_text))

    # De-duplicate by (service, severity) — several phpinfo paths can match the same page.
    seen: set[tuple[str, str]] = set()
    unique: list[Finding] = []
    for f in findings:
        key = (f.raw.get("service", ""), f.severity.value)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    if unique:
        logger.info(f"debug_endpoints: {len(unique)} exposed debug/management endpoint(s)")
        return unique
    return [Finding(MODULE, "Debug/Management Endpoints: None Exposed",
                    "Probed common debug, management and monitoring endpoints (Spring Actuator, "
                    "phpinfo, Werkzeug/Django debug, Telescope, Rails info, server-status, metrics); "
                    "none were reachable with a confirming content signature.",
                    Severity.INFO, "", {"probes": len(_PROBES) + 3, "confidence": "high"})]
