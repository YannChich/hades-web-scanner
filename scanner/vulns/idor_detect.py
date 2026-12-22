"""
idor_detect — Insecure Direct Object Reference (IDOR) / Broken Object Level Authorization (BOLA).

Hades finds object-reference inputs (integer / UUID / hex ids in URL parameters and path segments
whose name looks like an object reference) and tests two access-control failures:

  * **Horizontal enumeration (IDOR):** tampering the id returns a *different but valid* object — the
    app may be serving another user's record without an ownership check.
  * **Missing access control (BOLA):** when scanning with a session (``--login-url``), the same object
    is *also* returned to an anonymous client — it isn't protected by the login at all.

It is **JSON/API-aware** (compares object schemas + values, not just HTML text) and **calibrates to
each page's own variability** (a self-baseline "noise floor") so dynamic pages don't cause false
positives. Read-only GETs only, volume-capped, threaded, skipped in safe mode. Each finding carries a
clickable proof URL and a copy-paste ``curl`` PoC. Detection-only — nothing is modified.

**Gated active confirmation** (``--exploit`` + a session): a default run stops at the heuristic
"possible IDOR" above. When — and only when — the operator sets ``--exploit`` *and* a session is
established (``--login-url``), an enumeration hit is actively confirmed by re-requesting the very same
neighbouring object id **without** the scan session: if the anonymous client is denied (login wall /
401 / 403 / a different page) while our authenticated session reads it, the cross-object access is
*scoped to the session* — a genuine IDOR, not a public resource. Only then is the finding upgraded to
``verified`` (HIGH, confidence high) and the differential (both responses) written to ``loot/`` as
proof. A public object that anonymous clients also read is left as the unverified indicator — never
fabricated into a confirmation. This never modifies any object; it only re-reads them.
"""
from __future__ import annotations

import difflib
import json
import random
import re
import string
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from functools import partial
from typing import Any, TypeGuard
from urllib.parse import parse_qs, urlparse, urlunparse

import httpx
from loguru import logger

from scanner.engine import Finding, ScanEngine, Severity
from scanner.vulns._common import get, inject_param, is_safe_mode

MODULE = "idor_detect"

# Shared remediation for both access-control findings (BOLA + IDOR enumeration). The core fix is the
# same: a per-request authorization check that ties the authenticated principal to the specific object.
_RECOMMENDATION = (
    "Enforce an object-level authorization check on every request: verify that the authenticated "
    "principal is allowed to access THIS specific object (not merely that they are logged in), and "
    "deny by default. Do not rely on the identifier being secret or hard to guess. Prefer indirect "
    "references (a per-user/per-session map from an opaque handle to the real id) and return 404/403 "
    "for objects the caller may not see. Add automated access-control tests so a missing check is "
    "caught in CI."
)

# Param / path-collection names that commonly carry an owned object reference (gate + confidence).
_ID_NAMES = {
    "id", "uid", "userid", "user_id", "user", "users", "account", "accountid", "accounts", "acct",
    "order", "orderid", "orders", "oid", "doc", "docid", "document", "documents", "file", "fileid",
    "files", "pid", "num", "number", "no", "invoice", "invoices", "key", "profile", "profiles",
    "customer", "customers", "cid", "item", "items", "record", "records", "rid", "ref", "object",
    "msg", "message", "messages", "ticket", "tickets", "report", "reports", "note", "notes",
    "comment", "comments", "group", "groups", "team", "teams", "project", "projects",
    # APIs, commerce & bookings — high-value owned objects
    "payment", "payments", "paymentid", "transaction", "transactions", "tx", "booking", "bookings",
    "reservation", "reservations", "subscription", "subscriptions", "address", "addresses", "card",
    "cards", "cart", "cartid", "session", "sid", "post", "posts", "entry", "entries", "node",
}

_INT_RE = re.compile(r"^\d{1,12}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")

_MAX_LOCI = 12
_MAX_PROBES = 5
_MAX_WORKERS = 8
_MIN_BODY = 64          # smaller than a real object; compact JSON objects are allowed separately


@dataclass
class _Ref:
    label: str
    base_url: str
    value: str
    build: Callable[[str], str]   # build a URL with a replacement reference value
    is_int: bool
    name_hint: bool               # the param/collection name looks like an object reference


def _rand(n: int = 8) -> str:
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text or "")[:6000]


def _ratio(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, _norm(a), _norm(b)).ratio()


def _looks_like_login(text: str) -> bool:
    t = (text or "").lower()
    return ('type="password"' in t or "type='password'" in t
            or ("sign in" in t and "password" in t) or ("log in" in t and "password" in t))


# ---------------------------------------------------------------------------
# Response comparison (JSON-aware) — the heart of the accuracy work
# ---------------------------------------------------------------------------

def _json_body(resp: httpx.Response | None):
    """Parse a response as JSON, or None if it isn't JSON."""
    if resp is None:
        return None
    body = resp.text or ""
    if "json" not in resp.headers.get("content-type", "").lower() and body.lstrip()[:1] not in ("{", "["):
        return None
    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return None


def _flatten(obj, prefix: str = ""):
    """Yield (path, leaf_value) pairs so two JSON objects can be compared by shape and by values."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _flatten(v, f"{prefix}.{k}" if prefix else str(k))
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:60]):
            yield from _flatten(v, f"{prefix}[{i}]")
    else:
        yield (prefix, obj)


def _json_sim(a, b) -> tuple[float, float]:
    """(structure_similarity, value_similarity) of two parsed JSON bodies, each in 0..1."""
    fa, fb = dict(_flatten(a)), dict(_flatten(b))
    ka, kb = set(fa), set(fb)
    if not ka and not kb:
        return 1.0, 1.0
    structure = len(ka & kb) / max(len(ka | kb), 1)
    shared = ka & kb
    value = (sum(1 for k in shared if fa[k] == fb[k]) / len(shared)) if shared else 0.0
    return structure, value


def _same_object(a: httpx.Response, b: httpx.Response) -> bool:
    """Do two responses represent essentially the SAME object? (used for the BOLA check)."""
    ja, jb = _json_body(a), _json_body(b)
    if ja is not None and jb is not None:
        s, v = _json_sim(ja, jb)
        return s >= 0.7 and v >= 0.9
    return _ratio(a.text, b.text) >= 0.9


def _different_valid_object(base: httpx.Response, other: httpx.Response, noise: float) -> bool:
    """Is *other* a DIFFERENT but valid object of the same type as *base*? (the IDOR signal).

    JSON: same schema, different values. HTML: similar enough to be the same template, but more
    different than the page's own self-variation (*noise*) — so dynamic pages don't false-positive.
    """
    jb, jo = _json_body(base), _json_body(other)
    if jb is not None and jo is not None:
        s, v = _json_sim(jb, jo)
        return s >= 0.6 and v < 0.9
    upper = min(0.985, noise - 0.02) if noise < 1.0 else 0.985
    return 0.5 <= _ratio(base.text, other.text) < upper


def _value_kind(value: str) -> tuple[bool, bool]:
    """(is_object_ref, is_integer) for a parameter/segment value."""
    if _INT_RE.match(value) and value != "0":
        return True, True
    if _UUID_RE.match(value) or _HEX_RE.match(value):
        return True, False
    return False, False


def _meaningful(resp: httpx.Response | None, soft404: str) -> TypeGuard[httpx.Response]:
    """A real object response: 200, with content, and not the catch-all/soft-404 page."""
    if resp is None or resp.status_code != 200:
        return False
    if _json_body(resp) is not None:
        return len((resp.text or "").strip()) >= 8          # any non-empty JSON object
    if len(resp.text) < _MIN_BODY:
        return False
    return not (soft404 and _ratio(resp.text, soft404) > 0.9)


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def _discover(engine: ScanEngine) -> list[_Ref]:
    crawl = engine.get_crawl()
    param_urls = list(crawl.parametrised_urls)
    if urlparse(engine.url).query:
        param_urls.insert(0, engine.url)
    refs: list[_Ref] = []
    seen: set[str] = set()

    for url in param_urls:
        for param, vals in parse_qs(urlparse(url).query, keep_blank_values=True).items():
            value = vals[0] if vals else ""
            ref_ok, is_int = _value_kind(value)
            if not ref_ok or f"param:{param}" in seen:
                continue
            seen.add(f"param:{param}")
            refs.append(_Ref(
                label=f"URL parameter '{param}'", base_url=url, value=value, is_int=is_int,
                name_hint=param.lower() in _ID_NAMES,
                build=partial(inject_param, url, param),
            ))

    for url in param_urls + list(crawl.internal_links):
        parsed = urlparse(url)
        parts = parsed.path.split("/")
        for i, seg in enumerate(parts):
            ref_ok, is_int = _value_kind(seg)
            if not ref_ok or f"path:{parsed.path}:{i}" in seen:
                continue
            seen.add(f"path:{parsed.path}:{i}")
            collection = parts[i - 1] if i > 0 else ""

            def _build(v: str, parts=parts, i=i, parsed=parsed) -> str:
                new = list(parts)
                new[i] = v
                return urlunparse(parsed._replace(path="/".join(new)))

            refs.append(_Ref(
                label=f"path segment after '/{collection}/'" if collection else "path segment",
                base_url=url, value=seg, is_int=is_int,
                name_hint=collection.lower() in _ID_NAMES, build=_build,
            ))
        if len(refs) >= _MAX_LOCI * 3:
            break

    # Only id-like references are probed (keeps catalogue params out of the noise).
    refs.sort(key=lambda r: not r.name_hint)
    return [r for r in refs if r.name_hint][:_MAX_LOCI]


def _int_neighbours(value: str) -> list[str]:
    n = int(value)
    out: list[str] = []
    for c in (n + 1, n - 1, n + 2, 1, max(n // 2, 1)):
        if c >= 0 and str(c) != value and str(c) not in out:
            out.append(str(c))
    return out[:_MAX_PROBES]


def _ctype(resp: httpx.Response) -> str:
    return (resp.headers.get("content-type", "").split(";")[0] or "?")


# ---------------------------------------------------------------------------
# Gated active confirmation (--exploit + a session)
# ---------------------------------------------------------------------------

def active_idor_confirmation_enabled(engine: ScanEngine) -> bool:
    """True iff gated active IDOR confirmation is both authorised and possible.

    Requires active mode (``--exploit``) AND an established session (``authenticated``), and never
    fires in safe mode. Without a session there is no "with vs without session" differential to
    confirm, so the gate stays closed and the default detection behaviour is unchanged.
    """
    if is_safe_mode(engine):
        return False
    if not getattr(engine, "exploit", False):
        return False
    return bool(getattr(engine, "authenticated", False))


def _confirm_cross_object(engine: ScanEngine, ref: _Ref, nv: str,
                          authed: httpx.Response, soft404: str, loot) -> tuple[str, str] | None:
    """Re-fetch the neighbour object id WITHOUT the scan session and confirm a session-scoped read.

    *authed* is the authenticated response for the neighbour id (already a different valid object).
    If the anonymous client is denied or served something different, the cross-object access is proven
    to be scoped to our session — a genuine IDOR. If the anonymous client reads the same object, the
    resource is simply public and we do NOT claim a confirmation. Returns ``(note, loot_path)`` on a
    real confirmation, else ``None``.
    """
    neighbour_url = ref.build(nv)
    try:
        anon = engine.request_anonymous("GET", neighbour_url)
    except Exception:  # noqa: BLE001 — a failed anon fetch simply means "no confirmation"
        return None

    anon_ok = _meaningful(anon, soft404) and not _looks_like_login(anon.text)
    if anon_ok and _same_object(anon, authed):
        return None                      # resource is public → not a session-scoped cross-object read

    if anon is None:
        why = "no response"
    elif _looks_like_login(anon.text):
        why = "login page"
    elif anon.status_code != 200:
        why = f"HTTP {anon.status_code}"
    elif not _meaningful(anon, soft404):
        why = "catch-all / empty page"
    else:
        why = "a different page"

    note = (f"actively confirmed: neighbour object {nv} is readable with the scan session but NOT "
            f"anonymously ({why}) — a session-scoped cross-object read")

    def _dump(tag: str, resp: httpx.Response | None) -> str:
        if resp is None:
            return f"--- {tag} ---\nGET {neighbour_url}\nno response\n"
        return (f"--- {tag} ---\nGET {neighbour_url}\n"
                f"HTTP {resp.status_code}  [{_ctype(resp)}]  {len(resp.text)} bytes\n"
                f"{(resp.text or '')[:2000]}\n")

    proof = ("=== Hades — gated active IDOR confirmation ===\n"
             f"locus            : {ref.label}\n"
             f"your object      : {ref.value}\n"
             f"neighbour object : {nv}\n"
             f"neighbour URL    : {neighbour_url}\n\n"
             + _dump("WITH scan session (authenticated)", authed) + "\n"
             + _dump("WITHOUT session (anonymous)", anon)
             + "\nConclusion: the authenticated session read another object that an anonymous client "
               "cannot — object-level authorization is missing (IDOR / BOLA, CWE-639 / CWE-284).\n")

    loot_path = ""
    if loot is not None:
        try:
            from scanner.db.db_security import _save_evidence  # local import avoids an import cycle
            host = urlparse(neighbour_url).hostname or "target"
            loot_path = _save_evidence(loot, f"idor_{host}_{ref.value}_to_{nv}.txt", proof)
        except Exception as exc:  # noqa: BLE001 — loot is best-effort, never fatal to the finding
            logger.debug(f"idor_detect: could not write loot: {exc}")

    return note, loot_path


# ---------------------------------------------------------------------------
# The two checks
# ---------------------------------------------------------------------------

def _check_missing_authz(engine: ScanEngine, ref: _Ref, base: httpx.Response, soft404: str):
    """When authenticated: is the same object also served to an anonymous client? (BOLA)."""
    if not getattr(engine, "authenticated", False):
        return None
    try:
        anon = engine.request_anonymous("GET", ref.base_url)
    except Exception:  # noqa: BLE001
        return None
    if not _meaningful(anon, soft404) or _looks_like_login(anon.text):
        return None                                  # anon hit the login wall → access IS controlled
    if not _same_object(anon, base):
        return None                                  # anon got something different → controlled
    return Finding(
        module=MODULE,
        title=f"Broken access control — object served without a session ({ref.label})",
        description=(f"The object at {ref.base_url} is returned to an anonymous client (no cookie or "
                     f"token), essentially identically to the authenticated response — it is not "
                     f"protected by the login. Confirm the object should require authentication."),
        severity=Severity.HIGH,
        recommendation=_RECOMMENDATION,
        poc=f'curl -sk "{ref.base_url}"   # returns the object with no session/token',
        raw={"url": ref.base_url, "proof_url": ref.base_url, "param": ref.label, "confidence": "high",
             "evidence": [
                 f"authenticated and anonymous requests return the same object [{_ctype(anon)}]",
                 f"anonymous response: {anon.status_code}, {len(anon.text)} bytes",
             ],
             "exploitation": [
                 {"step": 1, "description": "Re-fetch the object with no cookie/token to confirm unauthenticated access.",
                  "command": f'curl -sk "{ref.base_url}"'},
                 {"step": 2, "description": "Replay it from a clean browser/incognito to prove the access-control gap.",
                  "command": f'curl -sk -A "Mozilla/5.0" "{ref.base_url}"'}]},
    )


def _check_enumeration(engine: ScanEngine, ref: _Ref, base: httpx.Response, soft404: str, loot=None):
    """Tampering an integer id returns a different but valid object (IDOR).

    By default this is a heuristic "possible IDOR" indicator. With ``--exploit`` + a session it is
    actively confirmed by re-reading the neighbour object anonymously (see ``_confirm_cross_object``);
    a real session-scoped read upgrades the finding to ``verified`` and writes proof to ``loot/``.
    """
    if not ref.is_int:
        return None
    base_login = _looks_like_login(base.text)
    noise = _self_noise(engine, ref, base)
    gated = active_idor_confirmation_enabled(engine)
    for nv in _int_neighbours(ref.value):
        resp = get(engine, ref.build(nv))
        if not _meaningful(resp, soft404):
            continue
        if _looks_like_login(resp.text) and not base_login:
            continue
        if _different_valid_object(base, resp, noise):
            is_json = _json_body(resp) is not None
            how = ("a different JSON object (same schema, different values)" if is_json
                   else "a different object in the same page template")

            # Gated active confirmation: only an authorised run with a session attempts it.
            verified, verification, loot_path = False, "", ""
            if gated:
                confirmed = _confirm_cross_object(engine, ref, nv, resp, soft404, loot)
                if confirmed:
                    verified = True
                    verification, loot_path = confirmed

            title = (f"Confirmed IDOR — {ref.label} exposes other objects (id {ref.value} → {nv})"
                     if verified
                     else f"Possible IDOR — {ref.label} exposes other objects (id {ref.value} → {nv})")
            description = (
                f"Changing the id from {ref.value} to {nv} returns {how}; "
                + ("the scan session read it while an anonymous client could not — object-level "
                   "authorization is missing (confirmed cross-object read)."
                   if verified
                   else "the app may lack an ownership check. Verify the two objects belong to "
                        "different users."))

            evidence = [
                f"id {ref.value} → {nv}: 200 OK [{_ctype(resp)}] — a distinct valid object",
                ("JSON schema matches, values differ" if is_json
                 else f"page self-variation (noise) baseline {noise:.2f}"),
            ]
            if verified:
                evidence.append("anonymous re-request of the SAME neighbour object was denied/"
                                "different — the cross-object read is scoped to the scan session")

            raw: dict[str, Any] = {"url": ref.build(nv), "proof_url": ref.build(nv), "param": ref.label,
                   "confidence": "high" if verified else "medium",
                   "evidence": evidence,
                   "exploitation": [
                       {"step": 1, "description": f"Confirm the cross-object read (you are {ref.value}, this is {nv}).",
                        "command": f'curl -sk "{ref.build(nv)}"'},
                       {"step": 2, "description": f"Harvest the full range by fuzzing the {ref.label} value.",
                        "command": f'ffuf -w <(seq 1 1000) -u "{ref.build(nv)}"   # replace the id with FUZZ'}]}
            if verified:
                raw["verified"] = True
                raw["verification"] = verification
                raw["active_confirmed"] = True
                if loot_path:
                    raw["loot"] = loot_path

            return Finding(
                module=MODULE, title=title, description=description, severity=Severity.HIGH,
                recommendation=_RECOMMENDATION,
                poc=f'curl -sk "{ref.build(nv)}"   # object {nv} (you are {ref.value})',
                verified=verified, verification=verification, raw=raw,
            )
    return None


def _self_noise(engine: ScanEngine, ref: _Ref, base: httpx.Response) -> float:
    """How much the *same* object's response varies between two fetches (1.0 = perfectly stable).

    JSON is compared structurally, so it needs no text-noise floor (returns 1.0). For HTML, a second
    fetch of the base URL measures the page's own churn (timestamps/tokens/ads) so dynamic pages
    aren't mistaken for "different objects".
    """
    if _json_body(base) is not None:
        return 1.0
    try:
        base2 = engine.request("GET", ref.base_url)
        return _ratio(base.text, base2.text)
    except Exception:  # noqa: BLE001 — mocks/streamed bodies can't be re-read; fall back to no floor
        return 1.0


def _check_locus(engine: ScanEngine, ref: _Ref, soft404: str, loot=None) -> Finding | None:
    base = get(engine, ref.base_url)
    if not _meaningful(base, soft404):
        return None
    return (_check_missing_authz(engine, ref, base, soft404)
            or _check_enumeration(engine, ref, base, soft404, loot))


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        logger.debug("idor_detect: safe mode — skipping active access-control probes")
        return []

    refs = _discover(engine)
    if not refs:
        return []

    # Soft-404 / catch-all baseline: a random path that should not exist.
    soft404 = ""
    sresp = get(engine, f"{engine.url}/hades_idor_{_rand()}")
    if sresp is not None:
        soft404 = sresp.text

    # Warm the anonymous client once (single-threaded) so the per-locus threads never race to build it.
    if getattr(engine, "authenticated", False):
        try:
            engine.request_anonymous("GET", engine.url)
        except Exception:  # noqa: BLE001
            pass

    # Gated active confirmation writes proof to loot/<host>_<ts>/ — created once per run, only when
    # authorised. A default (detection-only) run never creates it.
    loot = None
    if active_idor_confirmation_enabled(engine):
        try:
            from scanner.db.db_security import _loot_dir  # local import avoids an import cycle
            loot = _loot_dir(engine)
        except Exception as exc:  # noqa: BLE001 — loot is best-effort, never fatal
            logger.debug(f"idor_detect: could not create loot dir: {exc}")

    findings: list[Finding] = []
    seen_titles: set[str] = set()
    workers = max(1, min(getattr(engine, "threads", 4) or 4, len(refs), _MAX_WORKERS))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_check_locus, engine, ref, soft404, loot) for ref in refs]
        for fut in as_completed(futures):
            try:
                finding = fut.result()
            except Exception as exc:  # noqa: BLE001 — one locus must never abort the module
                logger.debug(f"idor_detect: locus failed: {exc}")
                finding = None
            if finding and finding.title not in seen_titles:
                seen_titles.add(finding.title)
                findings.append(finding)

    if findings:
        logger.info(f"idor_detect: {len(findings)} access-control finding(s)")
    return findings
