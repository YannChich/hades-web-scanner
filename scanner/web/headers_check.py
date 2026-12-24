"""
headers_check — audits HTTP security response headers.

Covers the core security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy), the modern cross-origin isolation headers
(COOP/COEP/CORP), and information-disclosure headers (Server, X-Powered-By, version
leaks). CSP is parsed directive-by-directive and HSTS is analysed for max-age,
includeSubDomains and preload. Cross-header logic adjusts severities (e.g. a CSP
frame-ancestors directive covers a missing X-Frame-Options).
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.csp import Policy, meta_policies, parse_policies, sources
from scanner.engine import Finding, ScanEngine, Severity
from scanner.html_attrs import attr

MODULE = "headers_check"

_HSTS_MIN = 31536000  # 1 year


# ---------------------------------------------------------------------------
# Finding helpers
# ---------------------------------------------------------------------------

def _f(title: str, description: str, severity: Severity, recommendation: str,
       header: str, value: str | None, confidence: str = "high", cwe: str = "", **extra) -> Finding:
    raw: dict[str, Any] = {"header": header, "value": value, "confidence": confidence}
    raw.update(extra)
    # Evidence is the exact header state that triggered the finding (present+value, or absent).
    raw.setdefault("evidence", [f"response header '{header}': {ev.note(value)[:160]}" if value
                                else f"response header '{header}': absent"])
    return Finding(module=MODULE, title=title, description=description,
                   severity=severity, recommendation=recommendation, cwe=cwe, raw=raw)


def _present(label: str, header: str, value: str) -> Finding:
    shown = value[:120] + ("…" if len(value) > 120 else "")
    return _f(f"{label}: Present", f"{label} is set: {shown}", Severity.INFO, "",
              header, value, confidence="high")


def _missing(label: str, header: str, severity: Severity, rec: str) -> Finding:
    return _f(f"{label}: Missing", f"The {label} header is absent from the response.",
              severity, rec, header, None)


# ---------------------------------------------------------------------------
# Content-Security-Policy — deep analysis
# ---------------------------------------------------------------------------

# Hosts that serve a copy of AngularJS or a JSONP endpoint: allowlisting one in script-src lets an
# attacker run arbitrary script *within* an otherwise strict-looking policy. Each comes with the paths of
# such files, because a source limited to another path is safe: Google's own reCAPTCHA instructions ask
# for ``https://www.google.com/recaptcha/``. With no known path, only the whole host is flagged.
# Kept to a focused, well-established set, in line with Google's CSP Evaluator.
_CSP_BYPASSES: dict[str, tuple[str, ...]] = {
    "ajax.googleapis.com": ("/ajax/libs/angularjs/1.8.2/angular.min.js",),
    "cdnjs.cloudflare.com": ("/ajax/libs/angular.js/1.8.2/angular.min.js",),
    "cdn.jsdelivr.net": ("/npm/angular@1.8.2/angular.min.js",),
    "unpkg.com": ("/angular@1.8.2/angular.min.js",),
    "gstatic.com": ("/fsn/angular_js-bundle1.js",),
    "www.gstatic.com": ("/fsn/angular_js-bundle1.js",),
    "yandex.st": ("/angularjs/1.2.16/angular-cookies.min.js",),
    "yastatic.net": ("/angularjs/1.2.23/angular.min.js",),
    "ajax.aspnetcdn.com": (), "ajax.microsoft.com": (),
    "www.google.com": ("/complete/search", "/tools/feedback/escalation-options"),
    "www.googleapis.com": ("/customsearch/v1",),
    "maps.googleapis.com": ("/maps/api/js/geophotoservice.getmetadata",),
    "accounts.google.com": ("/o/oauth2/revoke",),
    "apis.google.com": (),
    "googletagmanager.com": ("/gtm/js",),
    "www.googletagmanager.com": ("/gtm/js",),
    "api.vk.com": ("/method/wall.get",),
}


def _csp_host_of(source: str) -> str | None:
    """Normalise a CSP source expression to a bare host, or None if it is a keyword/scheme/non-host.

    ``'self'`` / ``'nonce-…'`` / ``https:`` / ``data:`` / ``*`` all return None; a real host source
    (``https://ajax.googleapis.com/x``, ``*.googleapis.com``, ``cdn.jsdelivr.net:443``) returns its
    lowercased host with any scheme, path, port and leading wildcard label stripped.
    """
    s = source.strip().lower()
    if not s or s.startswith("'") or s == "*":
        return None
    if "://" in s:                       # https://host/path → host/path
        s = s.split("://", 1)[1]
    elif s.startswith("//"):             # scheme-relative //host
        s = s[2:]
    elif s.endswith(":") and "/" not in s and "." not in s:
        return None                      # bare scheme source such as https: / data: / blob:
    s = s.split("/", 1)[0]               # drop any path
    if s.startswith("*."):               # *.googleapis.com → compare on the parent domain
        s = s[2:]
    s = s.split(":", 1)[0]               # drop a :port
    return s or None


def _csp_path_of(source: str) -> str:
    """The path a CSP host source is limited to, or '' when it covers the whole host."""
    path = source.partition("://")[2] or source.removeprefix("//")
    path = path.partition("/")[2]
    return f"/{path}" if path else ""


def _csp_bypassable_sources(script_src: list[str]) -> list[str]:
    """Return the allowlisted sources that cover a known AngularJS copy or JSONP endpoint."""
    def reaches(source: str, host: str, gadgets: tuple[str, ...]) -> bool:
        allowed = _csp_host_of(source)
        if not allowed:
            return False
        wildcard = "*." in source
        if not (host.endswith("." + allowed) if wildcard else host == allowed):
            return False
        path = _csp_path_of(source)
        # A path ending with a slash covers what is below it; any other names one file.
        return not path or any(g.startswith(path) if path.endswith("/") else g == path for g in gadgets) \
            or (bool(gadgets) and "angular" in path)

    return [src for src in script_src
            if any(reaches(src, host, gadgets) for host, gadgets in _CSP_BYPASSES.items())]


_Weakness = tuple[Severity, str, str]


def _script_weaknesses(policy: Policy) -> list[_Weakness] | None:
    """What a policy lets through as script, or None when it doesn't control scripts at all."""
    elements = sources(policy, "script-src-elem", "script-src", "default-src")
    handlers = sources(policy, "script-src-attr", "script-src", "default-src")
    evals = sources(policy, "script-src", "default-src")
    if elements is None:
        return None
    out: list[_Weakness] = []

    def add(label: str, rec: str) -> None:
        out.append((Severity.MEDIUM, label, rec))

    def allows_inline(source_list: list[str]) -> bool:
        # A nonce, a hash or 'strict-dynamic' makes browsers ignore 'unsafe-inline', which strict
        # policies keep on purpose for the oldest ones.
        return "'unsafe-inline'" in source_list and not _is_strict(source_list)

    if allows_inline(elements) or allows_inline(handlers or []):
        add("script-src allows 'unsafe-inline'",
            "Remove 'unsafe-inline' from script-src; use nonces or hashes for inline scripts.")
    if "'unsafe-eval'" in (evals or []):
        add("script-src allows 'unsafe-eval'",
            "Remove 'unsafe-eval'; avoid eval()/new Function() and dynamic code.")
    if "'strict-dynamic'" in elements:
        return out                       # browsers ignore every host and scheme of the list
    if {"*", "http://*", "https://*"} & set(elements):
        add("script-src is wildcard (*)",
            "Replace '*' with an explicit allowlist of trusted script origins.")
    if "https:" in elements or "http:" in elements:
        add("script-src allows a scheme-wide source (https:/http:)",
            "A scheme source like 'https:' lets ANY host over that scheme serve scripts — replace it "
            "with an explicit host allowlist.")
    if "data:" in elements:
        add("script-src allows data: URIs",
            "Remove data: from script-src — it enables trivial XSS payloads.")
    bypassable = _csp_bypassable_sources(elements)
    if bypassable:
        shown = ", ".join(bypassable[:4]) + ("…" if len(bypassable) > 4 else "")
        add("script-src allowlists a JSONP/AngularJS-capable host",
            f"The script-src allowlist includes bypassable source(s) ({shown}): these origins host "
            "JSONP endpoints or a copy of AngularJS, so an attacker can execute arbitrary script "
            "even though 'unsafe-inline' is absent. Drop them and switch to a nonce/hash with "
            "'strict-dynamic', which ignores the host allowlist in modern browsers.")
    return out


def _is_strict(source_list: list[str]) -> bool:
    """True when scripts are controlled by a nonce, a hash or 'strict-dynamic'."""
    return any(s == "'strict-dynamic'" or s.startswith(("'nonce-", "'sha")) for s in source_list)


def _other_weaknesses(policy: Policy) -> list[_Weakness]:
    """The protections one policy doesn't provide, scripts and styles aside."""
    out: list[_Weakness] = []
    if "default-src" not in policy:
        out.append((Severity.MEDIUM, "no default-src fallback",
                    "Add a restrictive default-src (e.g. default-src 'self') as a fallback for unset "
                    "directives."))
    if "form-action" not in policy:
        out.append((Severity.LOW, "no form-action directive",
                    "Add form-action 'self' so forms cannot be made to submit to an attacker-controlled "
                    "endpoint."))
    if sources(policy, "object-src", "default-src") not in ([], ["'none'"]):
        out.append((Severity.LOW, "object-src is not 'none'",
                    "Set object-src 'none' to block plugins (Flash/Java) used in some XSS vectors."))
    if "base-uri" not in policy:
        out.append((Severity.LOW, "no base-uri directive",
                    "Add base-uri 'none' (or 'self') to prevent <base> tag injection."))
    if "frame-ancestors" not in policy:
        out.append((Severity.LOW, "no frame-ancestors directive",
                    "Add frame-ancestors 'none' or 'self' to defend against clickjacking via CSP."))
    return out


def _common_weaknesses(per_policy: list[list[_Weakness]]) -> list[_Weakness]:
    """The weaknesses every policy shares: one that a single policy closes is closed."""
    if not per_policy:
        return []
    first, *others = per_policy
    return [w for w in first if all(w[1] in {label for _, label, _ in other} for other in others)]


def _csp_weaknesses(value: str, meta: list[Policy] | None = None) -> list[_Weakness]:
    """Return every weakness in a CSP value as ``(severity, label, recommendation)`` tuples. *meta* holds
    the policies the page itself adds with <meta> tags.

    Pure analysis with no Finding construction, so the same logic can back both the enforcing-policy
    audit (``_check_csp``) and the Report-Only/enforcing split comparison (``_check_csp_report_only_split``).
    """
    policies = parse_policies(value) + (meta or [])
    out = _common_weaknesses([w for w in map(_script_weaknesses, policies) if w is not None])
    styles = [s for s in (sources(p, "style-src", "default-src") for p in policies) if s is not None]
    if styles and all("'unsafe-inline'" in s and not _is_strict(s) for s in styles):
        out.append((Severity.LOW, "style-src allows 'unsafe-inline'",
                    "Avoid 'unsafe-inline' in style-src; prefer nonces/hashes for inline styles."))
    out += _common_weaknesses([_other_weaknesses(p) for p in policies])

    # Trusted Types — the modern DOM-XSS sink defence (`require-trusted-types-for 'script'`). Only
    # surfaced when the policy ALREADY invests in strong script control (a nonce/hash or
    # 'strict-dynamic' script-src and no MEDIUM-severity weakness so far), so a site that has clearly
    # hardened its CSP is nudged toward the one DOM-XSS hardening it still lacks. Deliberately low-FP:
    # never fires on a weak or absent CSP, where the bigger script-src gaps dominate the report.
    strict = any(_is_strict(sources(p, "script-src-elem", "script-src", "default-src") or []) for p in policies)
    enforced = any("'script'" in p.get("require-trusted-types-for", []) for p in policies)
    if strict and not enforced and not any(sev is Severity.MEDIUM for sev, _, _ in out):
        out.append((Severity.LOW, "no Trusted Types enforcement",
            "The CSP has strong script control (nonce/hash or 'strict-dynamic') but does not enforce "
            "Trusted Types. Add require-trusted-types-for 'script' (and a trusted-types policy "
            "allowlist) so the browser blocks unsafe assignments to DOM-XSS sinks (innerHTML, "
            "document.write, script.src, eval) — defence-in-depth against DOM-based XSS (CWE-79)."))
    return out


def restricts_script_hosts(policies: list[Policy]) -> bool:
    """True when the policies hold scripts to a closed list of places, with no known way around it."""
    per_policy = [w for w in map(_script_weaknesses, policies) if w is not None]
    return bool(per_policy) and not _common_weaknesses(per_policy)


def _check_csp(value: str, meta: list[Policy] | None = None) -> list[Finding]:
    if value:
        findings = [_present("Content-Security-Policy", "content-security-policy", value)]
    else:
        findings = [_f("Content-Security-Policy: Set by a <meta> Tag",
                       "The page sets its Content-Security-Policy in its HTML. Browsers enforce it, but only "
                       "for what comes after the tag, and ignore frame-ancestors, sandbox and report-uri there.",
                       Severity.INFO, "Send the policy as a response header so that it covers the whole "
                       "response, frame-ancestors included.", "content-security-policy", None)]
    for sev, label, rec in _csp_weaknesses(value, meta):
        findings.append(_f(f"CSP Weakness: {label}",
                           f"Content-Security-Policy issue — {label}.",
                           sev, rec, "content-security-policy", value, weakness=label))
    return findings


def _check_csp_across_pages(engine: ScanEngine, home: list[Policy]) -> list[Finding]:
    """Crawled pages left without control over scripts although the home page has it. A policy is often
    added to one template or one server and forgotten on others, and every page shares the same origin: an
    injection in the forgotten one reaches the whole site."""
    if not restricts_script_hosts(home):
        return []                                        # the home page's own weaknesses say it already
    crawl = engine.get_crawl()
    exposed = [url for url, header in crawl.csp.items()
               if not restricts_script_hosts(parse_policies(header) + meta_policies(crawl.pages.get(url, "")))]
    if not exposed:
        return []
    evidence = [ev.note(f"{url} → {crawl.csp[url] or 'no Content-Security-Policy header'}") for url in exposed[:4]]
    return [_f("CSP: Weaker on Other Pages Than on the Home Page",
               f"The home page's Content-Security-Policy restricts scripts, but {len(exposed)} of the "
               f"{len(crawl.csp)} crawled pages have none or a weaker one. All pages share one origin, so a "
               "script injected in any of them can act on the whole site.",
               Severity.LOW,
               "Set the policy in one place that covers every response (web server, proxy or framework "
               "middleware), error pages included.",
               "content-security-policy", None, pages=exposed[:50], evidence=evidence)]


def _check_csp_report_only_split(enforcing: str, report_only: str) -> list[Finding]:
    """Flag an enforcing CSP that is materially weaker than the Report-Only CSP served alongside it.

    A frequent deployment mistake: a team authors a strong policy, runs it in
    ``Content-Security-Policy-Report-Only`` to collect violation reports, then ships a *weaker*
    policy in the enforcing ``Content-Security-Policy`` header — so the protection they tested is
    not the one browsers actually enforce. We compare the weakness sets of the two policies and
    report every protection gap the enforcing policy has but the Report-Only policy has already
    closed. Purely passive (both headers are already fetched) and low-FP: nothing is flagged unless
    the enforcing policy is strictly weaker on at least one directive.
    """
    ro_weak = {label for _, label, _ in _csp_weaknesses(report_only)}
    weaker = [(sev, label) for sev, label, _ in _csp_weaknesses(enforcing) if label not in ro_weak]
    if not weaker:
        return []
    labels = [label for _, label in weaker]
    shown = "; ".join(labels)
    # Severity tracks the worst gap, capped at LOW: this is a defence-in-depth/hygiene signal, not a
    # directly exploitable issue (the enforcing policy still provides *some* protection).
    sev = Severity.LOW if any(s is Severity.MEDIUM for s, _ in weaker) else Severity.INFO
    return [_f(
        "CSP: Enforcing Policy Weaker Than Report-Only",
        "The site sends both an enforcing Content-Security-Policy and a "
        "Content-Security-Policy-Report-Only, but the enforcing policy is materially weaker: it "
        f"carries protection gap(s) the Report-Only policy does not — {shown}. This is a common sign "
        "a stronger policy was validated in report-only mode but a weaker one was shipped for "
        "enforcement, so browsers enforce less than what was tested.",
        sev,
        "Promote the (stronger) Report-Only policy to the enforcing Content-Security-Policy header "
        "once its violation reports are clean, so the policy you validated is the one actually enforced.",
        "content-security-policy", enforcing,
        report_only=report_only, weaker_directives=labels)]


# ---------------------------------------------------------------------------
# Strict-Transport-Security — HTTPS-aware analysis
# ---------------------------------------------------------------------------

def _check_hsts(value: str, is_https: bool) -> list[Finding]:
    if not is_https:
        # An HSTS header *present* on a plain-HTTP response is silently ignored by browsers (HSTS is
        # only honoured over a secure transport, RFC 6797 §8.1) — a "looks protected but isn't"
        # misconfiguration: the operator added HSTS to the HTTP vhost and gains nothing. Call it out
        # (LOW) rather than reporting a flat "not applicable" INFO, which hides the mistake.
        if value:
            return [_f("HSTS: Present but Ignored (HTTP response)",
                       "A Strict-Transport-Security header is set on a plain-HTTP response, but browsers "
                       "ignore HSTS received over HTTP (RFC 6797 §8.1) — it only takes effect when served "
                       "over HTTPS. The header gives a false sense of protection here.",
                       Severity.LOW,
                       "Serve the site over HTTPS and send the Strict-Transport-Security header on the "
                       "HTTPS response; it has no effect on an HTTP response.",
                       "strict-transport-security", value, hsts_over_http=True)]
        return [_f("HSTS: Not Applicable (HTTP target)",
                   "Strict-Transport-Security is only honoured over HTTPS; the target was scanned over HTTP.",
                   Severity.INFO, "Serve the site over HTTPS and add HSTS there.",
                   "strict-transport-security", None)]
    if not value:
        return [_missing("Strict-Transport-Security (HSTS)", "strict-transport-security",
                         Severity.MEDIUM,
                         "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.")]

    findings = [_present("Strict-Transport-Security (HSTS)", "strict-transport-security", value)]
    low = value.lower()
    m = re.search(r"max-age\s*=\s*(\d+)", low)
    max_age = int(m.group(1)) if m else 0

    def add(sev, label, rec):
        findings.append(_f(f"HSTS Weakness: {label}",
                           f"Strict-Transport-Security issue — {label}.",
                           sev, rec, "strict-transport-security", value, weakness=label))

    if max_age == 0:
        add(Severity.MEDIUM, "max-age=0 disables HSTS",
            "max-age=0 instructs browsers to forget HSTS — set it to at least 31536000.")
    elif max_age < _HSTS_MIN:
        add(Severity.LOW, f"max-age={max_age} below recommended {_HSTS_MIN}",
            "Increase max-age to at least 31536000 (1 year).")
    if "includesubdomains" not in low:
        add(Severity.LOW, "missing includeSubDomains",
            "Add includeSubDomains so sub-domains are also forced onto HTTPS.")
    if "preload" not in low:
        add(Severity.LOW, "missing preload",
            "Add preload and submit the domain to hstspreload.org for built-in browser enforcement.")
    return findings


# ---------------------------------------------------------------------------
# Simple headers
# ---------------------------------------------------------------------------

def _check_xfo(value: str, policies: list[Policy]) -> list[Finding]:
    csp_covers = any("frame-ancestors" in policy for policy in policies)
    if not value:
        if csp_covers:
            return [_f("X-Frame-Options: Missing (covered by CSP frame-ancestors)",
                       "X-Frame-Options is absent, but CSP frame-ancestors provides clickjacking protection.",
                       Severity.INFO, "Optionally add X-Frame-Options: DENY for older browsers.",
                       "x-frame-options", None)]
        return [_missing("X-Frame-Options", "x-frame-options", Severity.MEDIUM,
                         "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or a CSP frame-ancestors directive). "
                         "The clickjacking module reports the actual exploitability.")]
    findings = [_present("X-Frame-Options", "x-frame-options", value)]
    if value.strip().lower().startswith("allow-from"):
        findings.append(_f("X-Frame-Options: Weak — ALLOW-FROM is obsolete",
                           "ALLOW-FROM is ignored by modern browsers.",
                           Severity.LOW, "Use CSP frame-ancestors instead of ALLOW-FROM.",
                           "x-frame-options", value))
    return findings


def _check_simple(label, header, value, missing_sev, missing_rec,
                  weak: tuple[str, Severity, str, str] | None = None) -> list[Finding]:
    if not value:
        return [_missing(label, header, missing_sev, missing_rec)]
    findings = [_present(label, header, value)]
    if weak:
        pattern, sev, wlabel, rec = weak
        if re.search(pattern, value, re.IGNORECASE):
            findings.append(_f(f"{label}: Weak — {wlabel}",
                               f"{label} is present but weak: {wlabel}.",
                               sev, rec, header, value, weakness=wlabel))
    return findings


# ---------------------------------------------------------------------------
# Referrer-Policy — the value browsers keep
# ---------------------------------------------------------------------------

_REFERRER_POLICIES = frozenset({
    "no-referrer", "no-referrer-when-downgrade", "same-origin", "origin", "strict-origin",
    "origin-when-cross-origin", "strict-origin-when-cross-origin", "unsafe-url",
})
# Older names that only the <meta> tag accepts.
_REFERRER_META_NAMES = {"never": "no-referrer", "default": "strict-origin-when-cross-origin",
                        "always": "unsafe-url", "origin-when-crossorigin": "origin-when-cross-origin"}


def _effective_referrer_policy(header: str, html: str) -> str:
    """The policy in force. A header may list fallbacks for older browsers, and the last value a browser
    knows wins; a valid <meta name="referrer"> then replaces it. '' when nothing valid is set."""
    known = [token for token in (t.strip().lower() for t in header.split(",")) if token in _REFERRER_POLICIES]
    policy = known[-1] if known else ""
    if "referrer" in html.lower():
        for tag in BeautifulSoup(html, "html.parser").find_all("meta"):
            if attr(tag, "name").strip().lower() == "referrer":
                value = attr(tag, "content").strip().lower()
                value = _REFERRER_META_NAMES.get(value, value)
                policy = value if value in _REFERRER_POLICIES else policy
    return policy


# ---------------------------------------------------------------------------
# Permissions-Policy — value analysis
# ---------------------------------------------------------------------------

# Powerful, privacy/security-sensitive features that should not be granted to every origin ("*").
_SENSITIVE_FEATURES: set[str] = {
    "camera", "microphone", "geolocation", "payment", "usb", "display-capture",
    "midi", "bluetooth", "serial", "hid", "gyroscope", "accelerometer", "magnetometer",
}

# One "feature=allowlist" directive, e.g. geolocation=*, camera=(), microphone=(self "https://x").
_PP_DIRECTIVE = re.compile(r"""
    ([a-z0-9-]+)        # feature name
    \s*=\s*
    ( \* | \([^)]*\) | [^,]+ )   # allowlist: *, a (…) list, or a bare token
""", re.IGNORECASE | re.VERBOSE)


def _pp_allows_all(allowlist: str) -> bool:
    """True when a Permissions-Policy allowlist grants the feature to every origin (``*``)."""
    stripped = allowlist.strip()
    if stripped == "*":
        return True
    if stripped.startswith("(") and stripped.endswith(")"):
        # A (…) list: the wildcard is a bare * token inside it.
        return "*" in stripped[1:-1].split()
    return False


def _check_permissions_policy(value: str) -> list[Finding]:
    if not value:
        return [_missing("Permissions-Policy", "permissions-policy", Severity.LOW,
                         "Add a Permissions-Policy to restrict camera, microphone, geolocation, etc.")]
    findings = [_present("Permissions-Policy", "permissions-policy", value)]

    wide_open = sorted({
        feat.lower()
        for feat, allow in _PP_DIRECTIVE.findall(value)
        if feat.lower() in _SENSITIVE_FEATURES and _pp_allows_all(allow)
    })
    if wide_open:
        feats = ", ".join(wide_open)
        findings.append(_f(
            f"Permissions-Policy: Over-permissive — {feats} allowed for all origins",
            f"Permissions-Policy grants the following powerful feature(s) to every origin ('*'): "
            f"{feats}. Any embedded third-party iframe can then use the capability on behalf of the "
            "page, defeating the point of the policy. Grant each sensitive feature only to 'self' (or a "
            "specific trusted origin), or disable it with an empty allowlist '()'.",
            Severity.MEDIUM,
            f"Restrict {feats} to 'self' or disable with '()', e.g. 'geolocation=(self), camera=()'.",
            "permissions-policy", value, weakness="feature_allowed_all_origins",
            over_permissive=wide_open))
    return findings


# ---------------------------------------------------------------------------
# Information-disclosure headers
# ---------------------------------------------------------------------------

_DISCLOSURE: list[tuple[str, str, str]] = [
    ("x-powered-by",        "X-Powered-By",        "the application framework/version"),
    ("x-aspnet-version",    "X-AspNet-Version",    "the ASP.NET runtime version"),
    ("x-aspnetmvc-version", "X-AspNetMvc-Version", "the ASP.NET MVC version"),
    ("x-generator",         "X-Generator",         "the CMS/generator and version"),
]

_VERSION_RE = re.compile(r"\d+\.\d+")

# A product token carrying a version, e.g. 'Apache/2.4.49', 'varnish/6.0' — the leak worth flagging in
# a Via header. The leading HTTP protocol version in a Via entry ('1.1 proxy') is NOT a product leak,
# so the 'HTTP' pseudonym is excluded; a bare proxy pseudonym with no version is not flagged either.
_PRODUCT_VERSION_RE = re.compile(r"\b([A-Za-z][\w.-]*)/(\d+(?:\.\d+)+)")

# CWE-200 (Exposure of Sensitive Information) is the accurate tag for a version/banner leak — a precise
# version hands an attacker a CVE shortlist — rather than the module-default CWE-693.
_DISCLOSURE_CWE = "CWE-200"


def _via_version_leak(via: str) -> str | None:
    """Return the first product/version token leaked in a Via header, ignoring the HTTP protocol
    version and bare proxy pseudonyms; None when the Via header leaks no product version."""
    for name, version in _PRODUCT_VERSION_RE.findall(via):
        if name.upper() != "HTTP":
            return f"{name}/{version}"
    return None


def _check_disclosure(headers: httpx.Headers) -> list[Finding]:
    findings: list[Finding] = []

    # Server: only a concern when it leaks a version number.
    server = headers.get("server", "")
    if server and _VERSION_RE.search(server):
        findings.append(_f("Information Disclosure: Server version",
                           f"The Server header reveals software and version: '{server}'.",
                           Severity.LOW,
                           "Suppress the version (e.g. Apache ServerTokens Prod, nginx server_tokens off).",
                           "server", server, cwe=_DISCLOSURE_CWE))

    for header, label, what in _DISCLOSURE:
        value = headers.get(header, "")
        if value:
            findings.append(_f(f"Information Disclosure: {label}",
                               f"The {label} header reveals {what}: '{value}'.",
                               Severity.LOW, f"Remove the {label} header from responses.",
                               header, value, cwe=_DISCLOSURE_CWE))

    # Via: a proxy/cache chain header. The leading token of each entry is the HTTP protocol version,
    # not a leak; flag it only when it also carries a product version (e.g. a 'varnish/6.0' pseudonym
    # or an '(Apache/2.4.49)' comment), which fingerprints the proxy/cache software for a CVE shortlist.
    via = headers.get("via", "")
    if via:
        leaked = _via_version_leak(via)
        if leaked:
            findings.append(_f("Information Disclosure: Via proxy version",
                               f"The Via header reveals a proxy/cache product and version "
                               f"('{leaked}') in the chain: '{via}'.",
                               Severity.LOW,
                               "Configure the proxy/cache to omit its version from the Via header "
                               "(e.g. a bare pseudonym without a version, or suppress Via).",
                               "via", via, cwe=_DISCLOSURE_CWE))

    xxp = headers.get("x-xss-protection", "")
    if xxp and not xxp.strip().startswith("0"):
        findings.append(_f("X-XSS-Protection: Deprecated",
                           f"X-XSS-Protection ('{xxp}') is deprecated and can introduce vulnerabilities.",
                           Severity.LOW,
                           "Set 'X-XSS-Protection: 0' and rely on a strong Content-Security-Policy instead.",
                           "x-xss-protection", xxp))
    return findings


# ``Clear-Site-Data`` directives that destroy client-side state. On a logout response these are the
# intended behaviour (see cache_audit's logout check); on a *normal* page they silently wipe the
# visitor's cache/storage/cookies on every visit — an availability/UX foot-gun (and a CSRF-adjacent
# nuisance: a cross-site navigation to the page clears a victim's local state).
_CLEAR_SITE_DATA_WIPE: tuple[str, ...] = ("*", "cache", "storage", "cookies", "executioncontexts")


def _clear_site_data_directives(value: str) -> list[str]:
    """Parse the quoted, comma-separated ``Clear-Site-Data`` directive tokens (RFC-style, lowercased)."""
    return [t.strip().strip('"').strip().lower() for t in value.split(",") if t.strip()]


def _check_clear_site_data_misuse(url: str, value: str) -> Finding | None:
    """Flag ``Clear-Site-Data`` carrying a wiping directive on a NON-logout response (INFO).

    Low-FP: nothing fires unless the header is actually present with a recognised wiping directive and
    the requested URL is not logout-like (a logout page is exactly where the header belongs, and
    cache_audit already handles its *absence* there).
    """
    if not value.strip():
        return None
    # Import here to keep one source of truth for the logout-URL discipline without a module-load cycle.
    from scanner.web.cache_audit import _is_logout_url
    if _is_logout_url(url):
        return None
    directives = _clear_site_data_directives(value)
    wiping = [d for d in directives if d in _CLEAR_SITE_DATA_WIPE]
    if not wiping:
        return None
    return _f(
        "Clear-Site-Data on a Non-Logout Response",
        f"The response carries 'Clear-Site-Data: {value.strip()[:120]}' on a page that does not look "
        "like a logout/sign-out endpoint. Clear-Site-Data tells the browser to destroy client-side "
        f"state ({', '.join(wiping)}); on a normal page this silently wipes the visitor's cache, Web "
        "Storage or cookies on every visit — an availability/UX foot-gun, and a cross-site navigation "
        "to this URL can clear a victim's local state as a nuisance. It belongs on logout only.",
        Severity.INFO,
        "Send Clear-Site-Data only from logout/account-reset responses, not from ordinary pages. If a "
        "cache bust is intended, use cache-control/versioning instead of destroying all site data.",
        "clear-site-data", value, directives=wiping)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    try:
        resp = engine.head()
        if any(h not in resp.headers for h in ("content-security-policy", "strict-transport-security")):
            resp = engine.get()
    except httpx.HTTPError as exc:
        logger.warning(f"headers_check: request failed: {exc}")
        return []

    headers = resp.headers
    is_https = urlparse(engine.url).scheme == "https"
    csp_value = headers.get("content-security-policy", "")
    try:
        html = engine.get().text
    except httpx.HTTPError:
        html = ""
    csp_meta = meta_policies(html)

    findings: list[Finding] = []

    # Content-Security-Policy. A policy sent ONLY as Report-Only is not enforced by the browser —
    # it reports violations but blocks nothing, a frequently-missed "looks protected but isn't" gap.
    csp_report_only = headers.get("content-security-policy-report-only", "")
    if csp_value or csp_meta:
        findings += _check_csp(csp_value, csp_meta)
        if csp_value and csp_report_only:
            # Both present — flag an enforcing policy weaker than the one tested in report-only mode.
            findings += _check_csp_report_only_split(csp_value, csp_report_only)
    elif csp_report_only:
        findings.append(_f(
            "Content-Security-Policy: Report-Only (not enforced)",
            "A Content-Security-Policy is present only as 'Content-Security-Policy-Report-Only'. "
            "Browsers do NOT enforce a report-only policy — it reports violations but blocks nothing, "
            "so it provides no XSS or clickjacking protection.",
            Severity.MEDIUM,
            "Once violation reports are clean, deploy the same policy as an enforcing "
            "'Content-Security-Policy' header.",
            "content-security-policy-report-only", csp_report_only))
    else:
        findings.append(_missing("Content-Security-Policy", "content-security-policy",
                                 Severity.MEDIUM,
                                 "Define a Content-Security-Policy, starting from default-src 'self'. "
                                 "Missing CSP is a defence-in-depth gap (it mitigates XSS) rather than a "
                                 "directly exploitable vulnerability."))

    findings += _check_csp_across_pages(engine, parse_policies(csp_value) + csp_meta)

    # Strict-Transport-Security
    findings += _check_hsts(headers.get("strict-transport-security", ""), is_https)

    # X-Frame-Options (CSP-aware)
    findings += _check_xfo(headers.get("x-frame-options", ""), parse_policies(csp_value))

    # X-Content-Type-Options
    findings += _check_simple(
        "X-Content-Type-Options", "x-content-type-options",
        headers.get("x-content-type-options", ""),
        Severity.MEDIUM, "Add 'X-Content-Type-Options: nosniff' to block MIME sniffing.",
        weak=(r"^(?!nosniff\s*$).+", Severity.LOW, "value is not 'nosniff'",
              "Set X-Content-Type-Options to exactly 'nosniff'."))

    # Referrer-Policy
    findings += _check_simple(
        "Referrer-Policy", "referrer-policy",
        _effective_referrer_policy(headers.get("referrer-policy", ""), html),
        Severity.LOW, "Add 'Referrer-Policy: strict-origin-when-cross-origin'.",
        weak=(r"unsafe-url|no-referrer-when-downgrade", Severity.MEDIUM, "leaks full URL cross-origin",
              "Use 'strict-origin-when-cross-origin' or stricter to avoid leaking URLs/paths."))

    # Permissions-Policy (absence + over-permissive '*' grants on sensitive features)
    findings += _check_permissions_policy(headers.get("permissions-policy", ""))

    # Cross-Origin isolation trio (COOP / COEP / CORP). These harden a page against cross-origin
    # leaks (Spectre-class side channels, cross-window references, resource hot-linking). Absence is a
    # defence-in-depth gap (LOW/INFO, not directly exploitable); an explicit 'unsafe-none' is the browser
    # default but, set deliberately, documents an opt-out of isolation, so it is flagged the same way.
    findings += _check_simple(
        "Cross-Origin-Opener-Policy", "cross-origin-opener-policy",
        headers.get("cross-origin-opener-policy", ""),
        Severity.LOW, "Add 'Cross-Origin-Opener-Policy: same-origin' to isolate your browsing context.",
        weak=(r"^\s*unsafe-none\s*$", Severity.LOW, "set to 'unsafe-none' (isolation disabled)",
              "Set 'Cross-Origin-Opener-Policy: same-origin' so cross-origin windows cannot keep a "
              "reference to your page's window object."))
    findings += _check_simple(
        "Cross-Origin-Resource-Policy", "cross-origin-resource-policy",
        headers.get("cross-origin-resource-policy", ""),
        Severity.LOW, "Add 'Cross-Origin-Resource-Policy: same-origin' to limit cross-origin embedding.")

    # COEP is advanced/optional: a missing or 'unsafe-none' value is an INFO hardening note (enabling it
    # has real compatibility cost and is not expected on most sites), not a LOW gap.
    findings += _check_simple(
        "Cross-Origin-Embedder-Policy", "cross-origin-embedder-policy",
        headers.get("cross-origin-embedder-policy", ""),
        Severity.INFO,
        "Optionally add 'Cross-Origin-Embedder-Policy: require-corp' to enable full cross-origin "
        "isolation (required for SharedArrayBuffer and precise timers).",
        weak=(r"^\s*unsafe-none\s*$", Severity.INFO, "set to 'unsafe-none' (isolation disabled)",
              "Set 'Cross-Origin-Embedder-Policy: require-corp' if you need cross-origin isolation."))

    # Information disclosure
    findings += _check_disclosure(headers)

    # Clear-Site-Data misuse on a non-logout response (passive INFO; the logout *absence* case lives
    # in cache_audit). headers_check runs against the target URL, which is normally not a logout route.
    csd = _check_clear_site_data_misuse(engine.url, headers.get("clear-site-data", ""))
    if csd is not None:
        findings.append(csd)

    return findings
