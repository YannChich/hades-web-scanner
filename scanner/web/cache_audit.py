"""
cache_audit — are sensitive, per-user responses served *cacheable*? (+ a gated cache-deception probe)

Two related misconfigurations around HTTP caching:

* **Cacheable sensitive response** (CWE-525, *Information Exposure Through Browser/Shared Caching*):
  a response that sets a session cookie or otherwise carries per-user data should tell every cache
  not to store it (``Cache-Control: no-store`` or at least ``private``). When it is instead served
  ``public`` / with a positive ``max-age`` / with no cache directives at all, a shared cache (CDN,
  reverse proxy, corporate forward proxy) may store one user's page and hand it to the next visitor
  (MEDIUM). When the response's own headers show it was actually served from a shared cache
  (``Age: >0``, ``X-Cache: HIT``, ``CF-Cache-Status: HIT`` …) the finding is upgraded from
  "cacheable by policy" to observed proof-of-caching. A separate, lower-severity cross-check
  (WSTG-ATHN-06) catches the *browser*-cache angle:
  a response a shared cache will not store (``private`` / ``no-cache``) but that still lacks
  ``no-store`` is written to the browser's local/disk cache, so on a shared or kiosk machine the next
  user can recover the authenticated page via the Back button or the on-disk cache (LOW).

* **Web-cache deception** (the active, gated check): many CDNs cache by file extension — a request for
  ``/account/foo.css`` is treated as a static asset and cached, even if the origin ignores the suffix
  and returns the *dynamic account page*. An attacker lures a victim to such a crafted URL; the
  victim's authenticated page is then cached under a path the attacker can fetch unauthenticated.

The header audit is **passive** — it only reads the cache directives on responses Hades fetches. The
cache-deception check sends **one** extra, benign request (a path-confusion ``.css`` suffix) and is
therefore gated: it runs only when active testing is permitted (not in safe/passive mode). It never
weaponises anything — it just observes whether the origin returns the same sensitive page under a
cacheable-looking static path.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import is_safe_mode, similar

MODULE = "cache_audit"

_MAX_PAGES = 6            # cap pages fetched for the passive header audit

# A logout-like endpoint, matched on a URL's path or query. The token must stand alone (a word
# boundary / non-alphanumeric on each side) so a path like ``/blog/output`` or ``/logical`` cannot
# false-positive on the substring "log out"/"logo". Covers the common framework spellings:
# ``/logout``, ``/log-out``, ``/signout``, ``/sign-out``, ``/logoff``, Rails' ``/users/sign_out`` and
# query-driven forms (``?action=logout``, ``?do=signout``).
_LOGOUT_RE = re.compile(
    r"(?:^|[/?&=._-])(?:logout|log-out|log_out|signout|sign-out|sign_out|logoff|log-off|log_off)"
    r"(?:$|[/?&=._-]|\.php|\.aspx?|\.jsp|\.do|\.action)",
    re.IGNORECASE,
)


def _is_logout_url(url: str) -> bool:
    """True when *url*'s path or query looks like a logout / sign-out endpoint."""
    parsed = urlparse(url)
    return bool(_LOGOUT_RE.search(parsed.path) or _LOGOUT_RE.search(parsed.query))


def _find_logout_url(engine: ScanEngine) -> str | None:
    """First logout-like URL discovered during the crawl (internal links + fetched pages)."""
    crawl = engine.get_crawl()
    seen: set[str] = set()
    for u in list(getattr(crawl, "internal_links", []) or []) + list(
            (getattr(crawl, "pages", {}) or {}).keys()):
        if u in seen:
            continue
        seen.add(u)
        if _is_logout_url(u):
            return u
    return None


def _clear_site_data_values(resp: httpx.Response) -> str | None:
    """Return the ``Clear-Site-Data`` header value seen anywhere in *resp*'s redirect chain.

    A logout route commonly answers with a 302 that carries ``Clear-Site-Data`` and then redirects to
    a login page, so the directive lives on an *earlier* hop, not the final response. Scanning
    ``resp.history`` plus the final response covers both shapes. Returns the first value found, or
    ``None`` when no hop set the header."""
    for hop in list(getattr(resp, "history", []) or []) + [resp]:
        val = hop.headers.get("clear-site-data", "").strip()
        if val:
            return val
    return None


def _logout_clear_site_data_check(engine: ScanEngine) -> Finding | None:
    """Note (INFO) when a logout endpoint does not tear down client-side state via ``Clear-Site-Data``.

    ``Clear-Site-Data: "cookies", "storage"`` on a logout response tells the browser to drop the
    session cookies, Web Storage, IndexedDB and (optionally) the cache for the origin, so a logout on a
    shared or kiosk machine fully removes the authenticated state rather than leaving recoverable
    cookies/tokens behind. Its absence is a defence-in-depth gap, not a vulnerability by itself — hence
    INFO and low-FP: Hades flags it only when a logout-like endpoint actually exists and answers.

    The one bounded probe is sent **anonymously** (`request_anonymous`) so it can never terminate the
    scan's own authenticated session; a logout route sets ``Clear-Site-Data`` on its response whether
    or not the caller is logged in, so an anonymous read is sufficient to observe the header."""
    logout_url = _find_logout_url(engine)
    if logout_url is None:
        return None
    try:
        resp = engine.request_anonymous("GET", logout_url)
    except httpx.HTTPError as exc:
        logger.debug(f"cache_audit: logout probe {logout_url} → {exc}")
        return None
    if resp is None or resp.status_code >= 500 or ev.is_block_page(resp):
        return None  # a 5xx / WAF block tells us nothing about the real logout posture

    if _clear_site_data_values(resp) is not None:
        return None  # Clear-Site-Data is present — good posture, nothing to flag.

    return Finding(
        module=MODULE,
        title="Logout Does Not Emit Clear-Site-Data",
        description=(
            f"The logout-like endpoint {logout_url} responded without a 'Clear-Site-Data' header. "
            "Sending 'Clear-Site-Data: \"cookies\", \"storage\"' on the logout response instructs the "
            "browser to drop the origin's cookies, Web Storage, IndexedDB (and optionally the cache) "
            "so that logging out on a shared or kiosk machine fully tears down the authenticated state "
            "instead of leaving recoverable session cookies or tokens behind. This is a defence-in-"
            "depth hardening note — Hades read the logout response headers anonymously (no session was "
            "terminated)."),
        severity=Severity.INFO,
        recommendation=(
            'Emit \'Clear-Site-Data: "cookies", "storage"\' (add \'"cache"\' and \'"executionContexts"\' '
            "where appropriate) on the logout response, in addition to expiring the session server-side."),
        cwe="CWE-613",  # Insufficient Session Expiration (client-side teardown angle)
        raw={"url": logout_url, "issue": "logout_no_clear_site_data", "confidence": "medium",
             "evidence": ev.from_response(
                 resp, indicator="logout response carries no 'Clear-Site-Data' header")},
    )

# Cookie names that signal a session / authentication cookie (a cacheable response carrying one is the
# high-impact shape: a shared cache could serve one user's authenticated page to another).
_SESSION_COOKIE_HINTS: tuple[str, ...] = (
    "sessionid", "session_id", "session", "phpsessid", "jsessionid", "asp.net_sessionid",
    "aspsessionid", "connect.sid", "sid", "auth", "authtoken", "access_token", "jwt",
    "remember", "laravel_session", "_session", "csrftoken",
)


def _set_cookie_names(resp: httpx.Response) -> list[str]:
    """Lower-cased cookie names set by *resp* (handles multiple Set-Cookie headers)."""
    names: list[str] = []
    try:
        raw = resp.headers.get_list("set-cookie")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        v = resp.headers.get("set-cookie", "")
        raw = [v] if v else []
    for line in raw:
        if "=" in line:
            names.append(line.split("=", 1)[0].strip().lower())
    return names


def _session_cookie(resp: httpx.Response) -> str | None:
    for name in _set_cookie_names(resp):
        if any(hint in name for hint in _SESSION_COOKIE_HINTS):
            return name
    return None


def _cache_directives(resp: httpx.Response) -> set[str]:
    cc = resp.headers.get("cache-control", "").lower()
    return {d.strip() for d in cc.split(",") if d.strip()}


def _cacheable(resp: httpx.Response) -> tuple[bool, str]:
    """Would a *shared* cache be allowed to store this response? Return (cacheable, reason)."""
    directives = _cache_directives(resp)
    joined = ",".join(directives)
    # Explicit opt-outs — the correct posture for sensitive content.
    if "no-store" in directives:
        return (False, "Cache-Control: no-store")
    if "private" in directives:
        return (False, "Cache-Control: private (not stored by shared caches)")
    pragma = resp.headers.get("pragma", "").lower()
    # Explicit opt-ins / permissive directives.
    if "public" in directives:
        return (True, "Cache-Control: public")
    for d in directives:
        if d.startswith("max-age=") or d.startswith("s-maxage="):
            try:
                if int(d.split("=", 1)[1]) > 0:
                    return (True, f"Cache-Control: {d}")
            except ValueError:
                pass
    if "no-cache" in directives or pragma == "no-cache":
        # no-cache allows storage but forces revalidation — a shared cache can still hold the body.
        return (True, "Cache-Control: no-cache (stored, revalidated — body still cached)")
    if not directives and not pragma:
        return (True, "no Cache-Control / Pragma directives (heuristically cacheable)")
    return (False, joined or "non-cacheable directives")


def _observed_cached(resp: httpx.Response) -> str | None:
    """Return a short why-string if the response's OWN headers show it was served from a shared cache.

    Upgrades a 'cacheable by policy' verdict to 'observed cached' proof. Signals (RFC 7234 + common
    CDN/proxy headers), low-FP (only explicit hits / a positive Age):

    * ``Age: <n>`` with n > 0 — RFC 7234: a positive Age means a shared cache stored and aged it;
    * ``X-Cache: … HIT …`` — Varnish / CloudFront ("Hit from cloudfront");
    * ``CF-Cache-Status: HIT`` — Cloudflare;  ``X-Cache-Status: HIT`` — Nginx proxy_cache;
    * ``X-Drupal-Cache``/``X-Proxy-Cache: HIT`` and similar ``*-cache*: HIT`` vendor headers.
    """
    age = resp.headers.get("age", "").strip()
    if age.isdigit() and int(age) > 0:
        return f"Age: {age} (served from a shared cache)"
    for header in ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache", "x-drupal-cache"):
        val = resp.headers.get(header, "")
        if val and "hit" in val.lower():
            return f"{header}: {val.strip()}"
    return None


def _browser_storable(resp: httpx.Response) -> bool:
    """Would a *browser* write this response to its local cache? Only ``Cache-Control: no-store``
    reliably stops it — ``private`` still lets the browser store the body, and ``no-cache`` stores
    it (revalidated). This is the WSTG-ATHN-06 (browser-cache weakness) angle, distinct from the
    shared-cache (``_cacheable``) one."""
    return "no-store" not in _cache_directives(resp)


def _audit_response(url: str, resp: httpx.Response) -> list[Finding]:
    """Flag *resp* if it is sensitive (sets a session cookie) yet storable by a cache.

    Two complementary threat models:
    * shared cache (CDN/proxy) stores a per-user page → MEDIUM (``_cacheable``);
    * when that does not apply but the browser may still store it (``private`` / ``no-cache``) →
      LOW browser-cache weakness (WSTG-ATHN-06): on a shared/kiosk machine the next user can
      recover the authenticated page via the Back button or the on-disk cache.
    """
    cookie = _session_cookie(resp)
    if not cookie:
        return []
    cacheable, reason = _cacheable(resp)
    if cacheable:
        observed = _observed_cached(resp)
        if observed:
            # Proof: the response's own headers show it came from a shared cache.
            title = "Sensitive Response Observed Served From Shared Cache (session cookie)"
            proof = (f" The response was actually served from a shared cache ({observed}), so this is "
                     "not just a policy gap — a cached per-user response is being returned.")
            verification = f"response sets '{cookie}', is cacheable ({reason}) and was served cached ({observed})"
            indicator = f"sets session cookie '{cookie}'; {reason}; observed cached ({observed})"
        else:
            title = "Sensitive Response Served Cacheable (session cookie)"
            proof = ""
            verification = f"response sets '{cookie}' and is cacheable ({reason})"
            indicator = f"sets session cookie '{cookie}'; {reason}"
        return [Finding(
            module=MODULE,
            title=title,
            description=(f"{url} sets a session cookie ('{cookie}') but is storable by a shared cache "
                         f"({reason}). A CDN, reverse proxy or corporate forward proxy may cache this "
                         "per-user response and serve it to a different visitor, leaking the session or "
                         "the authenticated page. Detection is passive — Hades read the response's cache "
                         f"directives.{proof}"),
            severity=Severity.MEDIUM,
            recommendation=("Send 'Cache-Control: no-store' (or at least 'private, no-cache') on every "
                            "authenticated or per-user response, and set 'Vary' appropriately. Never serve "
                            "a response that sets a session cookie as cacheable 'public'."),
            raw={"url": url, "cookie": cookie, "cache_reason": reason, "confidence": "high",
                 "verified": True, "observed_cached": observed, "verification": verification,
                 "evidence": ev.from_response(resp, indicator=indicator)},
        )]
    # Not shared-cacheable, but the browser may still store the authenticated body (no `no-store`).
    if _browser_storable(resp):
        directives = ",".join(sorted(_cache_directives(resp))) or "no Cache-Control directives"
        return [Finding(
            module=MODULE,
            title="Authenticated Response Lacks 'no-store' (browser-cache weakness)",
            description=(f"{url} sets a session cookie ('{cookie}') and is not stored by shared caches, "
                         f"but it also lacks 'Cache-Control: no-store' ({directives}), so a browser will "
                         "write the authenticated page to its local/disk cache. On a shared or kiosk "
                         "machine the next user can recover it via the Back button or the on-disk cache "
                         "(WSTG-ATHN-06). Detection is passive — Hades read the response's cache "
                         "directives."),
            severity=Severity.LOW,
            recommendation=("Add 'Cache-Control: no-store' to authenticated / per-user responses; "
                            "'private' alone does not stop the browser from caching the body."),
            raw={"url": url, "cookie": cookie, "cache_directives": directives,
                 "wstg": "WSTG-ATHN-06", "browser_cache": True, "confidence": "high",
                 "verified": True,
                 "verification": f"response sets '{cookie}' and omits Cache-Control: no-store",
                 "evidence": ev.from_response(
                     resp, indicator=f"sets session cookie '{cookie}'; no 'no-store' ({directives})")},
        )]
    return []


def _deception_probe(engine: ScanEngine, url: str, base: httpx.Response) -> Finding | None:
    """One benign path-confusion request: does ``<url>/<rand>.css`` return the same sensitive page?"""
    parsed = urlparse(url)
    probe_path = f"{parsed.path.rstrip('/')}/hades{secrets.token_hex(3)}.css"
    probe_url = parsed._replace(path=probe_path).geturl()
    try:
        resp = engine.request("GET", probe_url)
    except httpx.HTTPError as exc:
        logger.debug(f"cache_audit: deception probe {probe_url} → {exc}")
        return None
    if resp is None or resp.status_code != 200 or ev.is_block_page(resp):
        return None
    try:
        base_body, probe_body = base.text, resp.text
    except Exception:  # noqa: BLE001
        return None
    # The origin must have *ignored* the .css suffix and returned the same dynamic page (not a real
    # stylesheet, not a soft-404). Require close body similarity so a generic error page doesn't fire.
    ctype = resp.headers.get("content-type", "").lower()
    if "css" in ctype:                               # a genuine stylesheet — not deception
        return None
    if not base_body or not similar(base_body, probe_body, tol=0.10):
        return None
    cacheable, reason = _cacheable(resp)
    return Finding(
        module=MODULE,
        title="Web-Cache Deception Indicator (static suffix returns dynamic page)",
        description=(f"Requesting a path-confusion URL ({probe_url}) returned the same dynamic page as "
                     f"{url} with a non-CSS content-type. A CDN that caches by '.css' extension could "
                     "store this authenticated page under an attacker-chosen static path and serve it "
                     f"to anyone ({reason}). Hades sent one benign probe and compared the bodies; it "
                     "did not attempt to poison any cache."),
        severity=Severity.MEDIUM,
        recommendation=("Make the origin reject or 404 unknown static-looking paths instead of serving "
                        "the dynamic page, and configure the CDN to cache by content-type / explicit "
                        "rules rather than by URL extension. Send 'Cache-Control: no-store' on "
                        "authenticated responses."),
        raw={"url": url, "probe": probe_url, "cache_reason": reason, "confidence": "medium",
             "verified": True, "verification": "path-confusion .css suffix returned the same dynamic page",
             "evidence": ev.from_response(resp, indicator="static .css suffix returned the dynamic page")},
    )


def _candidate_urls(engine: ScanEngine) -> list[str]:
    crawl = engine.get_crawl()
    urls: list[str] = [engine.url]
    for u in list(getattr(crawl, "parametrised_urls", []) or []):
        if u not in urls:
            urls.append(u)
    for u in list((getattr(crawl, "pages", {}) or {}).keys()):
        if u not in urls:
            urls.append(u)
        if len(urls) >= _MAX_PAGES:
            break
    return urls[:_MAX_PAGES]


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []
    deception_base: tuple[str, httpx.Response] | None = None

    for url in _candidate_urls(engine):
        try:
            resp = engine.request("GET", url)
        except httpx.HTTPError as exc:
            logger.debug(f"cache_audit: GET {url} → {exc}")
            continue
        if resp is None:
            continue
        findings.extend(_audit_response(url, resp))
        # Remember the first session-cookie page as the deception-probe base.
        if deception_base is None and _session_cookie(resp):
            deception_base = (url, resp)

    # Gated active check: one path-confusion probe against a sensitive page.
    if deception_base is not None and not is_safe_mode(engine) and engine.profile != "passive":
        url, base = deception_base
        f = _deception_probe(engine, url, base)
        if f:
            findings.append(f)

    # Passive hardening note: a logout endpoint that doesn't emit Clear-Site-Data (one bounded,
    # anonymous probe — never terminates the scan's own session).
    csd = _logout_clear_site_data_check(engine)
    if csd is not None:
        findings.append(csd)

    if findings:
        logger.info(f"cache_audit: {len(findings)} caching issue(s)")
        return findings

    return [Finding(MODULE, "Cache Posture: No Sensitive Response Served Cacheable",
                    "No fetched response both set a session cookie and was storable by a shared cache; "
                    "no web-cache-deception indicator was observed. Cache posture looks sound for the "
                    "pages checked.", Severity.INFO, "",
                    {"pages_checked": len(_candidate_urls(engine)), "confidence": "high"})]
