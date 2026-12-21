"""
cookie_analysis — audits Set-Cookie headers for missing security attributes.

Checks every cookie for HttpOnly, Secure, and SameSite flags. Session cookies
(identified by name heuristic) are held to a stricter standard. Returns one
Finding per problematic attribute per cookie.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "cookie_analysis"

# Names or prefixes that strongly suggest a session / auth cookie
_SESSION_PATTERNS: list[str] = [
    "sess", "session", "auth", "token", "jwt", "access",
    "phpsessid", "jsessionid", "asp.net_sessionid", "sid",
    "_rails", "laravel_session", "django_session", "connect.sid",
]


@dataclass
class _Cookie:
    name: str
    raw: str                        # full Set-Cookie header value
    attrs: dict[str, str] = field(default_factory=dict)   # lowercased attr → value
    flags: set[str] = field(default_factory=set)          # flag-only attrs (no value)

    @property
    def is_session(self) -> bool:
        name_lower = self.name.lower()
        return any(p in name_lower for p in _SESSION_PATTERNS)

    def has_flag(self, name: str) -> bool:
        return name.lower() in self.flags or name.lower() in self.attrs

    def attr_value(self, name: str) -> str:
        return self.attrs.get(name.lower(), "")


def _parse_set_cookie(header_value: str) -> _Cookie:
    """Parse a raw Set-Cookie header into a _Cookie dataclass."""
    parts = [p.strip() for p in header_value.split(";")]
    # First part is name=value
    name = parts[0].split("=", 1)[0].strip() if parts else ""

    attrs: dict[str, str] = {}
    flags: set[str] = set()

    for part in parts[1:]:
        if "=" in part:
            k, v = part.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            flags.add(part.strip().lower())

    return _Cookie(name=name, raw=header_value, attrs=attrs, flags=flags)


def _collect_cookies(resp: httpx.Response) -> list[_Cookie]:
    """Extract all Set-Cookie headers from the response."""
    cookies: list[_Cookie] = []
    # httpx stores duplicate headers; iterate raw headers to catch all Set-Cookie lines
    for header_name, header_value in resp.headers.multi_items():
        if header_name.lower() == "set-cookie":
            cookies.append(_parse_set_cookie(header_value))
    return cookies


def _check_secure(cookie: _Cookie, is_https: bool) -> Finding | None:
    if cookie.has_flag("secure"):
        return None
    # Only flag if site is HTTPS — sending a Secure-less cookie over HTTP is expected
    if not is_https:
        return None
    # A session/auth cookie leaking over HTTP enables hijacking (High); a tracking/UI cookie
    # without Secure is a minor hardening gap (Low) — rating every cookie High over-reports.
    session = cookie.is_session
    return Finding(
        module=MODULE,
        title=f"{'Session ' if session else ''}Cookie Missing Secure Flag: {cookie.name}",
        description=(
            f"Cookie '{cookie.name}' does not have the Secure flag set. "
            "It will be transmitted over unencrypted HTTP connections if the user visits the "
            "HTTP version of the site, exposing it to network interception."
            + (" This is a session/auth cookie, so interception enables session hijacking." if session else "")
        ),
        severity=Severity.HIGH if session else Severity.LOW,
        recommendation=f"Add the Secure attribute to the '{cookie.name}' Set-Cookie header.",
        raw={"cookie": cookie.name, "issue": "missing_secure", "session": session, "raw": cookie.raw,
             "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}", "no 'Secure' attribute present"]},
    )


def _check_httponly(cookie: _Cookie) -> Finding | None:
    if cookie.has_flag("httponly"):
        return None
    # Only flag session/auth cookies — tracking cookies without HttpOnly are less critical
    if not cookie.is_session:
        return None
    return Finding(
        module=MODULE,
        title=f"Session Cookie Missing HttpOnly Flag: {cookie.name}",
        description=(
            f"Session cookie '{cookie.name}' does not have the HttpOnly flag. "
            "It is accessible via JavaScript, making it vulnerable to theft through XSS attacks."
        ),
        severity=Severity.MEDIUM,
        recommendation=f"Add the HttpOnly attribute to the '{cookie.name}' Set-Cookie header.",
        raw={"cookie": cookie.name, "issue": "missing_httponly", "raw": cookie.raw,
             "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}", "no 'HttpOnly' attribute present"]},
    )


def _check_samesite(cookie: _Cookie) -> Finding | None:
    samesite = cookie.attr_value("samesite")

    if not samesite:
        # Modern browsers default to SameSite=Lax, so an absent attribute is a hardening gap, not a
        # live CSRF hole — Low for ordinary cookies, Medium for session/auth cookies.
        session = cookie.is_session
        return Finding(
            module=MODULE,
            title=f"Cookie Missing SameSite Attribute: {cookie.name}",
            description=(
                f"Cookie '{cookie.name}' has no SameSite attribute. "
                "Browsers default to 'Lax' in modern versions, but explicit absence leaves "
                "the cookie potentially exposed to cross-site request forgery on older clients."
            ),
            severity=Severity.MEDIUM if session else Severity.LOW,
            recommendation=(
                f"Add 'SameSite=Strict' or 'SameSite=Lax' to the '{cookie.name}' cookie. "
                "Use 'SameSite=None; Secure' only if cross-site access is explicitly required."
            ),
            raw={"cookie": cookie.name, "issue": "missing_samesite", "session": session, "raw": cookie.raw,
                 "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}", "no 'SameSite' attribute present"]},
        )

    if samesite.lower() == "none":
        if not cookie.has_flag("secure"):
            return Finding(
                module=MODULE,
                title=f"Cookie SameSite=None Without Secure: {cookie.name}",
                description=(
                    f"Cookie '{cookie.name}' is set to 'SameSite=None' but lacks the Secure flag. "
                    "Modern browsers will reject this cookie entirely per the SameSite=None spec."
                ),
                severity=Severity.MEDIUM,
                recommendation=(
                    f"Add the Secure flag alongside SameSite=None on '{cookie.name}', "
                    "or reconsider whether cross-site access is necessary."
                ),
                raw={"cookie": cookie.name, "issue": "samesite_none_without_secure", "raw": cookie.raw,
                     "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}",
                                  "SameSite=None without the required 'Secure' flag"]},
            )

    return None


def _check_prefix(cookie: _Cookie) -> Finding | None:
    """A `__Host-`/`__Secure-` cookie prefix is a browser-enforced contract: if the cookie does not
    meet the prefix's requirements the browser silently REJECTS it, so the protection the developer
    thought they had is simply absent. Flag cookies that use a prefix but violate its rules."""
    low = cookie.name.lower()
    if low.startswith("__host-"):
        problems: list[str] = []
        if not cookie.has_flag("secure"):
            problems.append("missing Secure")
        if cookie.attr_value("path") != "/":
            problems.append("Path is not '/'")
        if cookie.attr_value("domain"):
            problems.append("Domain attribute present (must be absent)")
        if problems:
            return Finding(
                module=MODULE,
                title=f"__Host- Cookie Prefix Requirements Violated: {cookie.name}",
                description=(
                    f"Cookie '{cookie.name}' uses the '__Host-' prefix but violates its rules "
                    f"({', '.join(problems)}). Browsers REJECT a '__Host-' cookie unless it is Secure, "
                    "has Path=/, and has NO Domain attribute — so this cookie is silently dropped and "
                    "the intended protection is absent."),
                severity=Severity.MEDIUM,
                recommendation=(f"Serve '{cookie.name}' with Secure, Path=/ and no Domain attribute, "
                                "or drop the '__Host-' prefix if those constraints are not intended."),
                raw={"cookie": cookie.name, "issue": "host_prefix_violated", "problems": problems,
                     "raw": cookie.raw,
                     "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}",
                                  f"__Host- prefix rules violated: {', '.join(problems)}"]},
            )
    elif low.startswith("__secure-"):
        if not cookie.has_flag("secure"):
            return Finding(
                module=MODULE,
                title=f"__Secure- Cookie Prefix Requirements Violated: {cookie.name}",
                description=(
                    f"Cookie '{cookie.name}' uses the '__Secure-' prefix but has no Secure flag. "
                    "Browsers REJECT a '__Secure-' cookie that is not marked Secure, so it is silently "
                    "dropped and provides no protection."),
                severity=Severity.MEDIUM,
                recommendation=f"Add the Secure flag to '{cookie.name}', or drop the '__Secure-' prefix.",
                raw={"cookie": cookie.name, "issue": "secure_prefix_violated", "raw": cookie.raw,
                     "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}",
                                  "__Secure- prefix without the required 'Secure' flag"]},
            )
    return None


def _check_domain(cookie: _Cookie, host: str) -> Finding | None:
    """Flag a session/auth cookie scoped with an explicit, broad ``Domain`` attribute.

    A cookie with *no* ``Domain`` attribute is **host-only**: the browser sends it back only to the
    exact host that set it. The moment a ``Domain`` attribute is present (RFC 6265 §5.2.3) the cookie
    is shared with that domain **and every sub-domain under it** — so a single compromised or
    attacker-registered sub-domain (``evil.example.com``) receives the victim's session cookie. For a
    session/auth cookie, host-only scoping is the safer default. This is a hardening indicator (LOW),
    not a live vulnerability; ``__Host-`` cookies are handled by the prefix check and skipped here."""
    domain = cookie.attr_value("domain").strip().lower().lstrip(".")
    if not domain:
        return None  # host-only cookie — the safe case
    if cookie.name.lower().startswith("__host-"):
        return None  # the __Host- prefix check already flags a Domain attribute on these
    if not cookie.is_session:
        return None  # broad scope on a tracking/UI cookie is negligible — keep this low-FP

    # A two-label domain (example.com) is the registrable apex: the broadest practical scope.
    registrable = domain.count(".") <= 1
    scope_note = ("the registrable domain, i.e. every sub-domain of the site"
                  if registrable else "that domain and all of its sub-domains")
    return Finding(
        module=MODULE,
        title=f"Session Cookie Scoped to a Broad Domain: {cookie.name}",
        description=(
            f"Session cookie '{cookie.name}' is sent with an explicit 'Domain={domain}' attribute, "
            f"which shares it with {scope_note}. A host-only cookie (no Domain attribute) is returned "
            "only to the exact host that set it; broadening the scope means any sub-domain — including "
            "one that is compromised, abandoned, or attacker-registered — receives the session cookie, "
            "widening the blast radius of a sub-domain takeover."
        ),
        severity=Severity.LOW,
        recommendation=(
            f"Drop the Domain attribute on '{cookie.name}' so it is host-only, unless the cookie is "
            "deliberately shared across sub-domains (e.g. single sign-on). If sharing is required, "
            "scope it as narrowly as possible and prefer the '__Host-' prefix for the primary session."
        ),
        raw={"cookie": cookie.name, "issue": "broad_domain_scope", "domain": domain,
             "registrable": registrable, "raw": cookie.raw,
             "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}",
                          f"explicit Domain={domain} broadens scope beyond the host"]},
    )


# A session/auth cookie that outlives the browser session by more than this is treated as a
# persistent cookie worth flagging (CWE-539). A short "remember me" window is a deliberate design
# choice and is not flagged, keeping this low-FP. One day in seconds.
_PERSIST_THRESHOLD = 86400


def _persist_seconds(cookie: _Cookie) -> int | None:
    """Effective lifetime of *cookie* in seconds from now, or None for a non-persistent (browser-
    session) cookie. Max-Age takes precedence over Expires (RFC 6265 §5.3)."""
    max_age = cookie.attr_value("max-age")
    if max_age:
        try:
            return int(max_age)
        except ValueError:
            return None
    expires = cookie.attr_value("expires")
    if expires:
        try:
            exp = parsedate_to_datetime(expires)
        except (TypeError, ValueError, IndexError):
            return None
        if exp is None:
            return None
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return int((exp - datetime.now(timezone.utc)).total_seconds())
    return None


def _check_persistence(cookie: _Cookie) -> Finding | None:
    """Flag a session/auth cookie persisted to disk with a long lifetime (CWE-539).

    A session cookie should be a browser-session cookie (no Max-Age/Expires) so it is dropped when the
    browser closes. A long-lived Max-Age/Expires writes it to disk, where it survives a browser restart
    and is recoverable on a shared/kiosk machine, lengthening the window for session theft.
    """
    if not cookie.is_session:
        return None
    seconds = _persist_seconds(cookie)
    if seconds is None or seconds <= _PERSIST_THRESHOLD:
        return None
    days = seconds // 86400
    lifetime = f"{days} day(s)" if days else f"{seconds} second(s)"
    return Finding(
        module=MODULE,
        title=f"Persistent Session Cookie: {cookie.name}",
        description=(
            f"The session/auth cookie '{cookie.name}' is persisted to disk with a long lifetime "
            f"(~{lifetime}) via Max-Age/Expires, rather than being a browser-session cookie that is "
            "cleared when the browser closes. A persistent session cookie survives a browser restart "
            "and can be recovered from disk on a shared or kiosk machine, widening the window for "
            "session hijacking."
        ),
        severity=Severity.LOW,
        recommendation=(
            "Issue session/auth cookies as browser-session cookies (omit Max-Age/Expires) so they are "
            "dropped when the browser closes, and keep server-side session lifetimes short. Use a "
            "persistent cookie only for an explicit, separately-scoped 'remember me' token."
        ),
        cwe="CWE-539",
        raw={"cookie": cookie.name, "issue": "persistent_session", "session": True,
             "lifetime_seconds": seconds, "raw": cookie.raw,
             "evidence": [f"Set-Cookie: {ev.note(cookie.raw)[:160]}",
                          f"effective lifetime ~{lifetime} (> {_PERSIST_THRESHOLD}s) → persisted to disk"]},
    )


# A single response that sets an unusually large cookie jar is both a session-management smell and a
# request-header-size DoS risk against the app's own upstream: the browser replays every cookie on
# every subsequent request to the host, so an oversized Cookie header can exceed common upstream
# header-size limits (nginx/Apache default to ~8 KB), yielding 400/431 errors for legitimate users.
# Passive INFO, reads only headers already fetched. Thresholds kept conservative to stay low-FP.
_MAX_COOKIES = 15
_LARGE_COOKIE_BYTES = 4096


def _cookie_value_len(cookie: _Cookie) -> int:
    """Byte length of the cookie's value (the part after ``name=`` in the first Set-Cookie segment)."""
    first = cookie.raw.split(";", 1)[0]
    _, _, value = first.partition("=")
    return len(value.strip().encode("utf-8", "replace"))


def _check_cookie_bloat(cookies: list[_Cookie]) -> Finding | None:
    """Flag a response that sets an unusually large number of cookies or an oversized cookie value."""
    count = len(cookies)
    large = [(c.name, _cookie_value_len(c)) for c in cookies
             if _cookie_value_len(c) > _LARGE_COOKIE_BYTES]
    if count <= _MAX_COOKIES and not large:
        return None

    reasons: list[str] = []
    evidence: list[str] = []
    if count > _MAX_COOKIES:
        reasons.append(f"it sets {count} cookies (more than {_MAX_COOKIES})")
        evidence.append(f"{count} Set-Cookie headers on one response")
    if large:
        shown = ", ".join(f"{n} (~{sz} B)" for n, sz in large[:4]) + ("…" if len(large) > 4 else "")
        reasons.append(f"{len(large)} cookie value(s) exceed ~{_LARGE_COOKIE_BYTES} B ({shown})")
        evidence.append(f"oversized cookie value(s): {shown}")
    return Finding(
        module=MODULE,
        title="Cookie Header Bloat",
        description=(
            "The homepage response carries an unusually heavy cookie jar: "
            + "; ".join(reasons) + ". "
            "The browser replays every cookie on each subsequent request to the host, so a bloated "
            "Cookie header can exceed common upstream header-size limits (nginx/Apache default to "
            "~8 KB), producing 400/431 errors for legitimate users; it is also a session-management "
            "smell worth reviewing."
        ),
        severity=Severity.INFO,
        recommendation=(
            "Trim the number and size of cookies set on the host: keep only what is strictly needed "
            "client-side, store bulk state server-side keyed by a small session id, and move large "
            "values out of cookies. Keep the total Cookie header well under the upstream's limit."
        ),
        raw={"issue": "cookie_bloat", "cookie_count": count,
             "large_cookies": [{"name": n, "value_bytes": sz} for n, sz in large],
             "evidence": evidence},
    )


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []

    try:
        resp = engine.get()
    except httpx.HTTPError as exc:
        logger.warning(f"cookie_analysis: request failed: {exc}")
        return []

    parsed = urlparse(engine.url)
    is_https = parsed.scheme == "https"
    host = (parsed.hostname or "").lower()
    cookies = _collect_cookies(resp)

    if not cookies:
        findings.append(Finding(
            module=MODULE,
            title="No Cookies Set",
            description="The server did not issue any Set-Cookie headers on the homepage response.",
            severity=Severity.INFO,
            recommendation="",
            raw={},
        ))
        return findings

    for cookie in cookies:
        for finding in (_check_secure(cookie, is_https), _check_httponly(cookie),
                        _check_samesite(cookie), _check_prefix(cookie),
                        _check_domain(cookie, host), _check_persistence(cookie)):
            if finding:
                findings.append(finding)

    bloat = _check_cookie_bloat(cookies)
    if bloat:
        findings.append(bloat)

    if not findings:
        findings.append(Finding(
            module=MODULE,
            title="Cookie Security Attributes: OK",
            description=(
                f"All {len(cookies)} cookie(s) have appropriate security attributes set."
            ),
            severity=Severity.INFO,
            recommendation="",
            raw={"cookie_count": len(cookies)},
        ))

    return findings
