"""
error_disclosure — passive detection of verbose errors, stack traces and debug pages (CWE-209).

A framework that returns an uncaught-exception page in production leaks exactly the information an
attacker wants for the next step: absolute file-system paths, framework and language versions, source
fragments, SQL, internal class/module names and sometimes connection strings or secrets. OWASP calls
this *Improper Error Handling / Generation of Error Message Containing Sensitive Information*
(CWE-209), part of A05 Security Misconfiguration.

This module is **passive and detection-only**: it inspects the HTML Hades already fetched during the
crawl and never sends a request or tries to *trigger* an error. Each signature group needs several
corroborating markers to fire (a page that merely contains the word "exception" is not enough), so a
normal page or a styled, generic error page does not false-positive. Evidence is a short, sanitised
snippet around the first match — never the full dump.
"""
from __future__ import annotations

import re

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "error_disclosure"

_SNIPPET_WINDOW = 180      # chars of context captured around the first match (sanitised)
_MAX_PAGES_LISTED = 6      # cap the example URLs listed in one finding's evidence


class _Sig:
    """One framework/category signature: a set of regex markers and how many must co-occur."""

    def __init__(self, key: str, label: str, severity: Severity, markers: list[str],
                 need: int, anchor: str, remediation: str) -> None:
        self.key = key
        self.label = label
        self.severity = severity
        self.need = need
        self.anchor = anchor                 # a marker used to locate the snippet window
        self.remediation = remediation
        self.patterns = [re.compile(m, re.IGNORECASE) for m in markers]
        self._anchor_re = re.compile(anchor, re.IGNORECASE)

    def matches(self, html: str) -> bool:
        hits = sum(1 for p in self.patterns if p.search(html))
        return hits >= self.need

    def snippet(self, html: str) -> str:
        m = self._anchor_re.search(html) or (self.patterns[0].search(html))
        if not m:
            return ""
        start = max(0, m.start() - 20)
        return html[start:start + _SNIPPET_WINDOW]


# Ordered, framework-specific signatures. Each needs ``need`` distinct markers to co-occur so a lone
# keyword never fires. Severity reflects how much a leak of this shape typically exposes.
_SIGNATURES: list[_Sig] = [
    _Sig("python", "Python Traceback", Severity.MEDIUM,
         [r"Traceback \(most recent call last\)",
          r'File "[^"]+", line \d+',
          r"\bin <module>\b",
          r"(?:Error|Exception):"],
         need=2, anchor=r"Traceback \(most recent call last\)",
         remediation="Disable DEBUG in production (Flask DEBUG=False / Django DEBUG=False) and return a "
                     "generic error page; log the traceback server-side only."),
    _Sig("werkzeug", "Werkzeug / Flask Interactive Debugger", Severity.HIGH,
         [r"Werkzeug Debugger",
          r"werkzeug\.debug",
          r"The debugger caught an exception",
          r"console-pin|__traceback__|traceback\.sample"],
         need=2, anchor=r"Werkzeug Debugger",
         remediation="Never run with the Werkzeug/Flask debugger (DEBUG mode) in production — it allows "
                     "arbitrary code execution via the debug console. Set DEBUG=False."),
    _Sig("dotnet", ".NET Unhandled Exception (Yellow Screen of Death)", Severity.MEDIUM,
         [r"Server Error in '.*' Application",
          r"Stack Trace:",
          r"System\.(?:Web|Data|Exception|NullReferenceException)",
          r"Microsoft \.NET Framework Version",
          r"&lt;customErrors mode|customErrors mode"],
         need=2, anchor=r"Server Error in '.*' Application",
         remediation='Set <customErrors mode="On"/> (or RemoteOnly) and <compilation debug="false"/> in '
                     "web.config so detailed errors are never shown to remote users."),
    _Sig("java", "Java / Servlet Stack Trace", Severity.MEDIUM,
         [r"\bat (?:java|javax|jakarta|org\.springframework|com\.)[\w.$]+\([\w.]+\.java:\d+\)",
          r"(?:java|javax|jakarta)\.[\w.]+(?:Exception|Error)\b",
          r"org\.apache\.(?:catalina|coyote|jasper|tomcat)",
          r"Exception in thread",
          r"root cause|HTTP Status 500"],
         need=2, anchor=r"\bat (?:java|javax|jakarta|org\.springframework|com\.)",
         remediation="Configure a generic <error-page> in web.xml / Spring Boot "
                     "server.error.include-stacktrace=never, and disable stack traces in responses."),
    _Sig("php", "PHP Error / Warning Disclosure", Severity.LOW,
         [r"<b>(?:Warning|Fatal error|Parse error|Notice|Deprecated)</b>:",
          r"(?:Warning|Fatal error|Parse error|Notice):",
          r" in (?:/[^ ]+|[A-Za-z]:\\[^ ]+) on line \d+",
          r"Stack trace:|#\d+ /[^ ]+\(\d+\):",
          r"Xdebug|Call Stack"],
         need=2, anchor=r"(?:Warning|Fatal error|Parse error|Notice):",
         remediation="Set display_errors=Off in php.ini for production and log errors to a file "
                     "(log_errors=On); return a generic error page instead."),
    _Sig("rails", "Ruby on Rails Exception Page", Severity.MEDIUM,
         [r"(?:ActionController|ActiveRecord|ActionView|NoMethodError|RuntimeError)::?",
          r"app/(?:controllers|models|views)/[\w/]+\.rb:\d+",
          r"Extracted source \(around line",
          r"Rails\.root|config/routes\.rb"],
         need=2, anchor=r"Extracted source \(around line",
         remediation="Set config.consider_all_requests_local = false in production.rb so Rails shows "
                     "the public 500 page instead of the developer exception view."),
    _Sig("node", "Node.js / Express Stack Trace", Severity.MEDIUM,
         [r"\bat [\w.$\[\] <>]+ \(?/?[\w./-]+\.js:\d+:\d+\)?",
          r"node_modules/[\w./-]+",
          r"(?:ReferenceError|TypeError|SyntaxError|Error): .+\n?\s*at ",
          r"at Object\.<anonymous>|at Module\._compile|process\._tickCallback"],
         need=2, anchor=r"node_modules/",
         remediation="In Express set NODE_ENV=production and a custom error handler that responds with a "
                     "generic message; never send err.stack to the client."),
    _Sig("sql", "Database Engine Error Disclosure", Severity.MEDIUM,
         [r"You have an error in your SQL syntax",
          r"Warning: (?:mysqli?|pg|oci|sqlsrv)_",
          r"\bSQLSTATE\[",
          r"\bORA-\d{5}\b",
          r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark",
          r"PostgreSQL query failed|psql: error|SQLException"],
         need=2, anchor=r"(?:SQL syntax|SQLSTATE\[|ORA-\d{5})",
         remediation="Use parameterised queries and catch database exceptions; never surface the raw "
                     "driver error to the client (it aids SQL injection and leaks schema/DSN details)."),
]


def _finding(sig: _Sig, pages: list[str], snippet: str) -> Finding:
    examples = pages[:_MAX_PAGES_LISTED]
    more = len(pages) - len(examples)
    evidence = [ev.note(f"{sig.label} on {len(pages)} page(s)")]
    evidence += [ev.note(f"page: {u}") for u in examples]
    if more > 0:
        evidence.append(ev.note(f"… and {more} more"))
    if snippet:
        evidence.append(ev.note(f"leak: {snippet}"))
    return Finding(
        module=MODULE,
        title=f"Verbose Error Disclosure: {sig.label}",
        description=(
            f"A {sig.label} was returned in the page body on {len(pages)} crawled page(s). Verbose "
            "error output discloses internals an attacker reuses for the next step — absolute file "
            "paths, framework/language versions, source fragments, SQL and internal class/module "
            "names (CWE-209). Detection is passive: Hades found this in already-fetched HTML and did "
            "not trigger the error."),
        severity=sig.severity,
        recommendation=sig.remediation,
        raw={"category": sig.key, "pages": len(pages), "examples": examples,
             "confidence": "high", "evidence": evidence},
    )


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    # category key → list of page URLs where it was seen; keep the first snippet per category.
    hits: dict[str, list[str]] = {}
    snippets: dict[str, str] = {}

    for url, html in pages.items():
        if not html:
            continue
        for sig in _SIGNATURES:
            if sig.matches(html):
                hits.setdefault(sig.key, []).append(url)
                if sig.key not in snippets:
                    snippets[sig.key] = ev.note(sig.snippet(html))

    by_key = {s.key: s for s in _SIGNATURES}
    findings = [_finding(by_key[key], urls, snippets.get(key, ""))
                for key, urls in hits.items()]

    if findings:
        logger.info(f"error_disclosure: {len(findings)} verbose-error categor(ies) across the crawl")
        # Most severe first for stable rendering.
        order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
        findings.sort(key=lambda f: order.get(f.severity, 9))
        return findings

    inspected = sum(1 for h in pages.values() if h)
    return [Finding(MODULE, "Verbose Error Disclosure: None Detected",
                    f"Inspected {inspected} crawled page(s); no framework stack traces, debug pages or "
                    "verbose error output were found in the response bodies.",
                    Severity.INFO, "", {"pages": inspected, "confidence": "high"})]
