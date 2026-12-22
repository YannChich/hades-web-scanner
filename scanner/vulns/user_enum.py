"""
user_enum — detect a username / account-enumeration oracle on login and password-reset flows.

An authentication flow *enumerates* accounts when its response lets an attacker tell a **valid**
username/email apart from an invalid one — a different error message ("unknown user" vs "wrong
password"), a different HTTP status, a different response length, or a different response time. With
that oracle an attacker builds a list of real accounts to feed into password-spraying, credential
stuffing or targeted phishing. OWASP files it under WSTG-IDNT-04 / WSTG-ATHN-03; the weakness is
CWE-204 *Observable Response Discrepancy* (A07:2021 Identification and Authentication Failures).

This module is **detection-first and conservative**:

* It only runs outside safe/passive mode (it submits a small number of requests) and spends a tiny,
  capped request budget.
* It submits **benign, clearly-invalid credentials** — a random non-existent identity (the control)
  versus a few very common candidate identities (``admin``, ``administrator``, ``test``). It never
  submits a real password: the login probe always carries a random throwaway password, so no account
  is ever authenticated and the attempt simply fails. Password-reset probes send no password at all.
* A finding is raised **only** when a candidate's response differs **reliably** from the control —
  the difference must reproduce on a second, independent submission, the two control submissions must
  agree with each other first (so a naturally dynamic page can't false-positive), and the submitted
  identity value is stripped from the body before lengths are compared (so a page that merely echoes
  the username back can't be mistaken for an oracle).

It never brute-forces, never submits a real password, and never performs account actions — it is a
detection indicator, MEDIUM severity.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.html_attrs import attr

MODULE = "user_enum"

_MAX_FORMS = 3                 # cap auth forms probed per scan
_LEN_TOLERANCE = 24            # body-length delta (chars) below which two responses are "same size"
_PROBE_TIMEOUT = 10.0

# Common candidate identities likely to exist on *some* target; paired against a random control.
_CANDIDATES = ("admin", "administrator", "test")

_IDENTITY_NAME_RE = re.compile(r"user|email|login|account|mail|ident|uid|phone", re.IGNORECASE)
_RESET_HINT_RE = re.compile(r"reset|forgot|recover|lost.?pass", re.IGNORECASE)


@dataclass
class _AuthForm:
    action: str
    method: str
    fields: dict[str, str]          # name -> default value
    identity_field: str             # the username/email field we vary
    password_field: str             # "" for reset forms (no password)
    kind: str                       # "login" | "reset"
    source_url: str


def _classify_forms(page_url: str, html: str) -> list[_AuthForm]:
    """Return the login / password-reset forms on *html* (with field types resolved)."""
    out: list[_AuthForm] = []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:  # noqa: BLE001
        return out
    base_netloc = urlparse(page_url).netloc

    for form in soup.find_all("form"):
        action = urljoin(page_url, attr(form, "action") or page_url)
        if urlparse(action).netloc and urlparse(action).netloc != base_netloc:
            continue
        method = (attr(form, "method") or "post").lower()

        fields: dict[str, str] = {}
        password_field = ""
        identity_field = ""
        for inp in form.find_all(["input", "textarea"]):
            name = attr(inp, "name")
            if not name:
                continue
            itype = (attr(inp, "type") or "text").lower()
            if itype in ("submit", "button", "image", "reset", "file"):
                continue
            if itype == "hidden":
                fields[name] = attr(inp, "value")
                continue
            if itype == "password":
                password_field = password_field or name
                fields[name] = attr(inp, "value")
                continue
            # text / email / tel / search → a candidate identity field
            fields[name] = attr(inp, "value")
            if not identity_field and (itype == "email" or _IDENTITY_NAME_RE.search(name)):
                identity_field = name

        if not identity_field or not fields:
            continue

        form_text = f"{action} {' '.join(fields)} {form.get_text(' ', strip=True)[:300]}"
        if password_field:
            out.append(_AuthForm(action, method, fields, identity_field, password_field,
                                 "login", page_url))
        elif _RESET_HINT_RE.search(form_text):
            out.append(_AuthForm(action, method, fields, identity_field, "", "reset", page_url))
    return out


def _submit(engine: ScanEngine, form: _AuthForm, identity: str) -> httpx.Response | None:
    """Submit *form* with *identity* in the identity field and a throwaway password (login only)."""
    data = dict(form.fields)
    data[form.identity_field] = identity
    if form.password_field:
        data[form.password_field] = f"Hx-{secrets.token_hex(8)}"   # random, never a real password
    try:
        if form.method == "get":
            return engine.request("GET", form.action, params=data,
                                  timeout=_PROBE_TIMEOUT, follow_redirects=False)
        return engine.request("POST", form.action, data=data,
                              timeout=_PROBE_TIMEOUT, follow_redirects=False)
    except Exception as exc:  # noqa: BLE001 — a failed probe is simply no signal
        logger.debug(f"user_enum: submit to {form.action} failed: {exc}")
        return None


def _signature(resp: httpx.Response, identity: str) -> tuple[int, int]:
    """(status, body-length with the submitted identity stripped out) — the oracle fingerprint.

    Stripping *identity* defeats the commonest false positive: a page that echoes the submitted
    username back, so a longer username alone would otherwise look like a response difference.
    """
    body = resp.text or ""
    body = body.replace(identity, "")
    return resp.status_code, len(body)


def _same(a: tuple[int, int], b: tuple[int, int]) -> bool:
    """True when two signatures are indistinguishable (same status, near-identical size)."""
    return a[0] == b[0] and abs(a[1] - b[1]) <= _LEN_TOLERANCE


def _probe_form(engine: ScanEngine, form: _AuthForm) -> tuple[str, tuple[int, int], tuple[int, int]] | None:
    """Return (candidate, control_sig, candidate_sig) for a reliably-differing candidate, else None."""
    ctrl_id_1 = f"nx-{secrets.token_hex(6)}@example.invalid"
    ctrl_id_2 = f"nx-{secrets.token_hex(6)}@example.invalid"
    r1 = _submit(engine, form, ctrl_id_1)
    r2 = _submit(engine, form, ctrl_id_2)
    if r1 is None or r2 is None:
        return None
    sig_c1 = _signature(r1, ctrl_id_1)
    sig_c2 = _signature(r2, ctrl_id_2)
    # The two non-existent controls must agree, or the endpoint is too dynamic to read an oracle from.
    if not _same(sig_c1, sig_c2):
        logger.debug(f"user_enum: {form.action} control responses unstable; skipping")
        return None
    control = sig_c1

    for cand in _CANDIDATES:
        ident = f"{cand}@{urlparse(form.action).netloc}" if "@" in form.fields.get(form.identity_field, "") or form.identity_field.lower().endswith(("email", "mail")) else cand
        first = _submit(engine, form, ident)
        if first is None:
            continue
        sig1 = _signature(first, ident)
        if _same(sig1, control):
            continue                       # no differential for this candidate
        # Reconfirm: the difference must reproduce on an independent submission.
        second = _submit(engine, form, ident)
        if second is None:
            continue
        sig2 = _signature(second, ident)
        if _same(sig2, control) or not _same(sig1, sig2):
            continue                       # one-off jitter, not a stable oracle
        return cand, control, sig1
    return None


def run(engine: ScanEngine) -> list[Finding]:
    crawl = engine.get_crawl()
    pages = getattr(crawl, "pages", {}) or {}

    auth_forms: list[_AuthForm] = []
    seen_actions: set[tuple[str, str]] = set()
    for url, html in pages.items():
        if not html:
            continue
        for af in _classify_forms(url, html):
            key = (af.action, af.kind)
            if key in seen_actions:
                continue
            seen_actions.add(key)
            auth_forms.append(af)

    if not auth_forms:
        return [Finding(
            MODULE, "User Enumeration: No Auth Forms Found",
            "No login or password-reset forms were discovered in the crawl, so there was no "
            "authentication flow to test for a username-enumeration oracle.",
            Severity.INFO, "", {"forms": 0, "confidence": "high"})]

    if engine.is_safe_mode():
        logger.info(f"user_enum: {len(auth_forms)} auth form(s) found; probe skipped (safe mode)")
        return [Finding(
            MODULE, "User Enumeration: Not Probed (Safe Mode)",
            f"Found {len(auth_forms)} authentication form(s) but safe/passive mode is active, so the "
            "enumeration probe (which submits benign invalid credentials) was skipped.",
            Severity.INFO, "", {"forms": len(auth_forms), "confidence": "high"})]

    findings: list[Finding] = []
    for form in auth_forms[:_MAX_FORMS]:
        result = _probe_form(engine, form)
        if result is None:
            continue
        cand, control, cand_sig = result
        evidence = [
            ev.note(f"{form.kind} form: {form.method.upper()} {form.action}"),
            ev.note(f"non-existent control → HTTP {control[0]}, body ~{control[1]} chars"),
            ev.note(f"candidate '{cand}' → HTTP {cand_sig[0]}, body ~{cand_sig[1]} chars "
                    "(reproduced on a second submission)"),
        ]
        diff = "status code" if control[0] != cand_sig[0] else "response length"
        findings.append(Finding(
            MODULE,
            f"Username Enumeration Oracle on {form.kind.title()} Form",
            (f"The {form.kind} form at {form.action} returns a reliably different response ({diff}) "
             f"for a common account identity ('{cand}') than for a clearly non-existent one. The "
             "difference reproduced on an independent submission and the control responses were "
             "stable, so this is a username/account-enumeration oracle (CWE-204): an attacker can "
             "confirm which accounts exist and feed the list into password-spraying, credential "
             "stuffing or targeted phishing. The submitted identity was stripped from the body before "
             "comparison, so this is not a mere username echo. Hades never submitted a real "
             "password."),
            Severity.MEDIUM,
            "Return an identical response (message, status, and timing) whether or not the account "
            "exists — e.g. a generic 'if that account exists, we've sent an email' for password reset "
            "and a single 'invalid username or password' for login. Rate-limit and add CAPTCHA/"
            "lockout to blunt bulk enumeration.",
            {"form": form.action, "kind": form.kind, "candidate": cand, "difference": diff,
             "control_sig": list(control), "candidate_sig": list(cand_sig),
             "confidence": "high", "verified": True,
             "verification": f"stable, reproduced {diff} differential vs a non-existent control",
             "evidence": evidence}))

    if findings:
        logger.info(f"user_enum: enumeration oracle on {len(findings)} form(s)")
        return findings

    return [Finding(
        MODULE, "User Enumeration: No Oracle Detected",
        f"Probed {min(len(auth_forms), _MAX_FORMS)} authentication form(s); each returned an "
        "indistinguishable response for existing-looking and non-existent identities, so no "
        "username-enumeration oracle was observed.",
        Severity.INFO, "", {"forms": len(auth_forms), "confidence": "medium"})]
