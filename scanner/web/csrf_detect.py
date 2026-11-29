"""
csrf_detect — flag state-changing HTML forms that ship without an anti-CSRF token.

Cross-Site Request Forgery (CWE-352) lets an attacker's page make a victim's browser submit a
*state-changing* request to a site the victim is logged into — the request rides the victim's
ambient session cookie, so the server cannot tell it apart from a genuine action. The standard
server-side defence is a per-session (or per-request) **synchroniser token**: a secret hidden field
the attacker cannot read or guess, which the server verifies on submit.

This module is **detection only**. It never submits a form. It reads the forms Hades already
discovered during the crawl and reports every *state-changing* form (``method="post"``) whose field
set contains no recognisable anti-CSRF token as a CSRF **indicator**. It never mutates state and never
replays a request.

False positives are kept low by three rules:

* **Only POST forms.** A ``GET`` form does not change state, so a missing token is not a CSRF gap.
* **Token recognised by name.** The field set is matched against the token names used by the common
  frameworks (Django ``csrfmiddlewaretoken``, Laravel ``_token``, Rails ``authenticity_token``,
  ASP.NET ``__RequestVerificationToken``, WordPress ``_wpnonce``, Magento ``form_key``,
  SharePoint ``__REQUESTDIGEST`` …) plus a generic ``csrf``/``xsrf``/``forgery`` substring match.
* **SameSite corroboration.** A modern browser's default ``SameSite=Lax`` already blocks the
  cross-site top-level POST most CSRF relies on, so a tokenless form is reported ``LOW`` by default;
  it is upgraded to ``MEDIUM`` only when a session cookie is served **explicitly** ``SameSite=None``
  (cross-site sending re-enabled), which restores the classic, clearly-exploitable CSRF shape.

Reported as an indicator rather than a verified finding: Hades sees the token is absent, which is a
real posture weakness, but cannot *prove* exploitability without forging a cross-site request against
a live session (out of scope for a detection scan).
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "csrf_detect"

# ── Anti-CSRF token recognition ────────────────────────────────────────────
# A form is considered protected when any field name contains one of these substrings (case-folded).
# Kept to names that are unambiguously anti-CSRF / anti-forgery tokens across the common frameworks,
# so an unrelated field (an API "token", a "nonce" used for something else) does not silence a real gap.
_TOKEN_SUBSTRINGS: tuple[str, ...] = (
    "csrf",                 # generic + Django csrfmiddlewaretoken, Flask-WTF csrf_token, Spring _csrf
    "xsrf",                 # Angular/axios XSRF-TOKEN style
    "forgery",              # ASP.NET __RequestVerificationToken / anti-forgery
    "verificationtoken",    # ASP.NET __RequestVerificationToken (alt spelling)
    "authenticity_token",   # Rails
    "wpnonce",              # WordPress _wpnonce
    "requestdigest",        # SharePoint __REQUESTDIGEST
    "request_digest",
    "form_key",             # Magento
    "form_build_id",        # Drupal (form_build_id + form_token)
)
# Exact field names that are anti-CSRF tokens but too short to match a safe substring.
_TOKEN_EXACT: frozenset[str] = frozenset({"_token", "__csrf", "form_token", "_csrf_token"})

# ── Session-cookie recognition (for SameSite corroboration) ─────────────────
_SESSION_COOKIE_SUBSTRINGS: tuple[str, ...] = (
    "session", "sess", "sid", "auth", "token", "login", "jsessionid", "phpsessid",
    "asp.net", "aspxauth", "connect.sid", "laravel_session", "_session",
)


def _form_has_token(field_names: "set[str]") -> bool:
    """True when the form's field set contains a recognisable anti-CSRF token field."""
    for name in field_names:
        low = name.lower()
        if low in _TOKEN_EXACT:
            return True
        if any(sub in low for sub in _TOKEN_SUBSTRINGS):
            return True
    return False


def _is_auth_form(field_names: "set[str]") -> bool:
    """Heuristic: does the form look like a login / credential form (CSRF here = login CSRF)."""
    return any(
        any(p in name.lower() for p in ("password", "passwd", "pwd", "pass"))
        for name in field_names
    )


def _parse_samesite_sessions(resp: "httpx.Response | None") -> "dict[str, str]":
    """Map each session-like cookie's name → its SameSite value ('none'/'lax'/'strict'/'' if absent).

    Reads the raw ``Set-Cookie`` headers (httpx drops the SameSite attribute from its cookie jar), so
    we parse them ourselves. Only cookies whose name looks session/auth-related are returned — those
    are the ones whose cross-site sending actually enables CSRF.
    """
    out: dict[str, str] = {}
    if resp is None:
        return out
    try:
        raw_cookies = resp.headers.get_list("set-cookie")
    except Exception:  # noqa: BLE001 — no multi-value accessor / unreadable headers
        single = resp.headers.get("set-cookie", "") if hasattr(resp, "headers") else ""
        raw_cookies = [single] if single else []
    for raw in raw_cookies:
        if not raw or "=" not in raw:
            continue
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        low_name = name.lower()
        if not any(sub in low_name for sub in _SESSION_COOKIE_SUBSTRINGS):
            continue
        samesite = ""
        for attr in parts[1:]:
            if attr.lower().startswith("samesite"):
                _, _, val = attr.partition("=")
                samesite = val.strip().lower()
                break
        out[name] = samesite
    return out


def _origin(url: str) -> str:
    try:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}" if p.netloc else url
    except Exception:  # noqa: BLE001
        return url


def _finding(action: str, source_url: str, is_auth: bool,
             unsafe_same_site: "list[str]") -> Finding:
    """Build the CSRF indicator finding for one tokenless POST form."""
    # SameSite=None on a session cookie re-enables the cross-site request CSRF relies on → the classic,
    # clearly-exploitable shape. Otherwise the browser default (Lax) blunts most cross-site POSTs, so
    # the missing token is a weaker, defence-in-depth gap.
    severity = Severity.MEDIUM if unsafe_same_site else Severity.LOW
    kind = "login/credential" if is_auth else "state-changing"
    where = f"{action} (found on {source_url})" if source_url and source_url != action else action

    extra = ""
    if unsafe_same_site:
        extra = (f" A session cookie is served with SameSite=None "
                 f"({', '.join(unsafe_same_site)}), so the browser will attach it to a cross-site "
                 f"POST — the missing token leaves this form open to classic CSRF.")
    else:
        extra = (" Modern browsers default session cookies to SameSite=Lax, which blocks the "
                 "cross-site top-level POST most CSRF relies on; the missing token is still a "
                 "defence-in-depth gap (older browsers, GET-exposed actions, or SameSite=None set later).")

    login_note = ""
    if is_auth:
        login_note = (" This looks like a login form: without a token it is exposed to *login CSRF* "
                      "(an attacker logs the victim into an attacker-controlled account).")

    evidence = ev.from_parts("POST", _origin(action) or action, "form",
                             indicator=f"POST form action='{action}' has no anti-CSRF token field")
    if unsafe_same_site:
        evidence.append(ev.note(f"session cookie SameSite=None: {', '.join(unsafe_same_site)}"))

    return Finding(
        module=MODULE,
        title=f"Missing Anti-CSRF Token on {kind.title()} Form",
        description=(f"The {kind} form submitting to '{action}' carries no recognisable anti-CSRF "
                     f"token (synchroniser token) in its fields.{login_note}{extra} Reported as an "
                     "indicator — Hades did not submit or replay the form."),
        severity=severity,
        recommendation=("Add a per-session (or per-request) anti-CSRF token as a hidden field and "
                        "verify it server-side on every state-changing request; most frameworks ship "
                        "this (Django csrf, Rails authenticity_token, Laravel @csrf, ASP.NET "
                        "AntiForgeryToken). As defence in depth, serve session cookies with "
                        "SameSite=Lax or Strict and scope cookies tightly."),
        raw={"action": action, "source_url": source_url, "auth_form": is_auth,
             "samesite_none_cookies": unsafe_same_site, "confidence": "medium",
             "evidence": evidence},
    )


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []

    crawl = engine.get_crawl()
    forms = list(getattr(crawl, "forms", []) or [])

    # Session-cookie SameSite posture from the homepage response (corroboration only).
    try:
        home = engine.get()
    except httpx.HTTPError as exc:
        logger.debug(f"csrf_detect: homepage fetch for cookie posture failed → {exc}")
        home = None
    session_same_site = _parse_samesite_sessions(home)
    unsafe_same_site = [name for name, val in session_same_site.items() if val == "none"]

    post_forms = [f for f in forms if (getattr(f, "method", "") or "").lower() == "post"]
    reported_actions: set[str] = set()

    for form in post_forms:
        field_names = set((getattr(form, "fields", {}) or {}).keys())
        if _form_has_token(field_names):
            continue
        action = getattr(form, "action", "") or ""
        # One finding per distinct action target — a form repeated across pages is one gap.
        if action in reported_actions:
            continue
        reported_actions.add(action)
        findings.append(_finding(action, getattr(form, "source_url", "") or "",
                                 _is_auth_form(field_names), unsafe_same_site))

    if findings:
        logger.info(f"csrf_detect: {len(findings)} form(s) missing an anti-CSRF token")
        return findings

    # Nothing actionable — report the posture so the module's coverage is visible.
    if not post_forms:
        detail = ("No state-changing (POST) HTML forms were discovered during the crawl, so there is "
                  "no CSRF token gap to report.")
    else:
        detail = (f"All {len(post_forms)} discovered POST form(s) carry a recognisable anti-CSRF "
                  "token field. No CSRF token-absence indicator found.")
    return [Finding(MODULE, "CSRF Token Posture: No Gap Detected", detail, Severity.INFO, "",
                    {"post_forms": len(post_forms), "forms_total": len(forms), "confidence": "high"})]
