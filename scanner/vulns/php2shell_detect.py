"""
php2shell_detect — version-based assessment of CVE-2026-109618 ("PHP2Shell") and its sibling
CVE-2026-109619.

PHP2Shell is a pair of critical, unauthenticated remote code-execution bugs in the PHP interpreter's
core request handling (Zend engine), disclosed 2026-10-21, CVSS v4.0 9.2 (Critical), added to the CISA
KEV catalog on 2026-10-26 and exploited in the wild:

  * **CVE-2026-109618 — "RCE via OOM corruption".** PHP uses ``longjmp()`` to abort a request on an
    out-of-memory condition; some contexts leave request memory uninitialised, which cleanup code then
    treats as valid (use-after-free / uninitialised state in ``_zend_hash_str_add_or_update_i()``). A
    single unauthenticated HTTP request whose field name is sized to exceed ``memory_limit`` can
    trigger it. Any PHP script that serves a request is in scope.
  * **CVE-2026-109619 — "RCE via stale global state".** Stale global state persisting between requests
    on a reused worker. Fixed in the SAME releases.

Both are fixed together, per branch:
    8.2.x → 8.2.35   |   8.3.x → 8.3.36   |   8.4.x → 8.4.27   |   8.5.x → 8.5.12
Older branches (7.4 / 8.0 / 8.1 and earlier) are also affected; PHP published source backports but no
upstream fixed version number — confirm your distribution's patched build.

Detection here is **version-based**: PHP commonly exposes its version over HTTP (default
``expose_php=On`` → ``X-Powered-By: PHP/8.3.2``, or a ``Server`` header, or ``PHP Version`` in an error/
phpinfo page). Hades reads that, parses it and compares against the fixed releases. It is passive —
it never sends the oversized request that would trigger the bug. When no version is exposed it says so
rather than guessing (a ``PHPSESSID`` cookie confirms PHP is present but not its version).
"""
from __future__ import annotations

import re
import secrets

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "php2shell_detect"
CVE = "CVE-2026-109618"
SIBLING = "CVE-2026-109619"

# Branch (major, minor) → first fixed version. A version below its branch fix is vulnerable.
_FIXED: dict[tuple[int, int], tuple[int, int, int]] = {
    (8, 2): (8, 2, 35),
    (8, 3): (8, 3, 36),
    (8, 4): (8, 4, 27),
    (8, 5): (8, 5, 12),
}

# PHP version leaks over HTTP: X-Powered-By / Server "PHP/8.3.2", or "PHP Version 8.3.2" in phpinfo/
# error pages.
_HEADER_VER_RE = re.compile(r"php/(\d+\.\d+\.\d+)", re.I)
_BODY_VER_RE = re.compile(r"php(?:\s+version|/)\s*(\d+\.\d+\.\d+)", re.I)


def _pad(t: tuple[int, ...]) -> tuple[int, int, int]:
    p = list(t[:3]) + [0] * (3 - len(t[:3]))
    return (p[0], p[1], p[2])


def _parse_php_version(s: str) -> tuple[int, int, int] | None:
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", s.strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _assess(ver: tuple[int, int, int]) -> tuple[str, tuple[int, int, int] | None]:
    """Return (verdict, fixed_version). verdict ∈ vulnerable | patched | affected_backport | eol |
    unlisted."""
    branch = (ver[0], ver[1])
    fix = _FIXED.get(branch)
    if fix is not None:
        return ("vulnerable", fix) if _pad(ver) < _pad(fix) else ("patched", fix)
    # Older branches: affected per the advisory, but no upstream fixed version number is published.
    if ver[0] == 7 or branch in {(8, 0), (8, 1)}:
        return ("affected_backport", None)
    if ver[0] < 7:
        return ("eol", None)
    return ("unlisted", None)         # 8.6+, 9.x … newer than the listed affected branches


def _dotted(t: tuple[int, int, int]) -> str:
    return ".".join(str(p) for p in t)


# ---------------------------------------------------------------------------
# HTTP version collection
# ---------------------------------------------------------------------------

def _versions_from_headers(resp: httpx.Response | None) -> list[str]:
    if resp is None:
        return []
    out: list[str] = []
    for h in ("x-powered-by", "server"):
        val = resp.headers.get(h, "")
        if val:
            out += _HEADER_VER_RE.findall(val)
    return out


def _has_php_cookie(resp: httpx.Response | None) -> bool:
    if resp is None:
        return False
    try:
        cookies = "; ".join(resp.headers.get_list("set-cookie"))
    except Exception:  # noqa: BLE001
        cookies = resp.headers.get("set-cookie", "")
    return "phpsessid=" in (cookies or "").lower()


def _collect(engine: ScanEngine) -> tuple[list[tuple[str, str]], bool]:
    """Return (list of (version, source), php_present_without_version)."""
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    php_cookie = False

    def _add(vers: list[str], source: str) -> None:
        for v in vers:
            if v not in seen:
                seen.add(v)
                found.append((v, source))

    try:
        home = engine.get()
        _add(_versions_from_headers(home), "X-Powered-By/Server header")
        _add(_BODY_VER_RE.findall((home.text or "")[:60_000]), "homepage body/phpinfo")
        php_cookie = php_cookie or _has_php_cookie(home)
    except httpx.HTTPError:
        pass

    try:
        err = engine.get(f"/hades-php2s-{secrets.token_hex(4)}.php")
        _add(_versions_from_headers(err), "X-Powered-By/Server header")
        _add(_BODY_VER_RE.findall((err.text or "")[:60_000]), "error page")
        php_cookie = php_cookie or _has_php_cookie(err)
    except httpx.HTTPError:
        pass

    try:
        for text in (getattr(engine.get_crawl(), "pages", {}) or {}).values():
            _add(_BODY_VER_RE.findall((text or "")[:60_000]), "crawled page")
    except Exception:  # noqa: BLE001
        pass

    return found, php_cookie


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

_IMPACT = (
    f"PHP2Shell ({CVE}, with its sibling {SIBLING}) is a pair of unauthenticated remote code-execution "
    "bugs in PHP's core request handling (Zend engine): a single remote HTTP request can corrupt "
    "request memory and lead to code execution as the web/worker user, before any application "
    "authentication runs. CVSS v4.0 9.2 (Critical); on the CISA KEV catalogue and exploited in the "
    "wild. Reaching reliable RCE needs an ASLR bypass, which raises attack complexity but does not make "
    "the host safe."
)
_RECO = (
    "Upgrade PHP to the fixed release for its branch — 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12 — and RESTART "
    "the PHP workers / PHP-FPM / web server (a running process keeps the vulnerable code). Patching is "
    "the only complete fix and it covers both CVE-2026-109618 and CVE-2026-109619. Interim hardening: "
    "cap request/body size at the reverse proxy and container memory, and for the sibling bug set "
    "session.upload_progress.enabled=0 (and fatal_error_backtraces=0 on PHP 8.5). Also set "
    "expose_php=Off so the version is not advertised (defence in depth, not a fix)."
)


def _finding(version: str, ver: tuple[int, int, int], source: str,
             verdict: str, fix: tuple[int, int, int] | None) -> Finding:
    if verdict == "vulnerable" and fix is not None:
        detail = f"below the fixed {_dotted(fix)} for its branch, so it is vulnerable"
        extra = ""
    elif verdict == "affected_backport":
        detail = ("on an older PHP branch that the advisory marks affected but for which no upstream "
                  "fixed version number was published")
        extra = (" Confirm your distribution's backported patch — the upstream version number may be "
                 "unchanged.")
    else:  # eol
        detail = "an end-of-life PHP branch that is unsupported and almost certainly affected"
        extra = " This PHP is past end-of-life and should be upgraded regardless of this CVE."

    severity = Severity.LOW if verdict == "eol" else Severity.HIGH
    return Finding(
        module=MODULE,
        title=f"PHP2Shell ({CVE}): {'vulnerable' if verdict != 'eol' else 'end-of-life'} PHP {version}",
        description=(f"PHP runtime version '{version}' was observed over HTTP (via {source}) and is "
                     f"{detail}. {_IMPACT}{extra} This is a version-based assessment from an HTTP "
                     "version leak — Hades did not send the triggering request."),
        severity=severity,
        recommendation=_RECO,
        cvss=9.2,
        raw={"cve": CVE, "sibling_cve": SIBLING, "php_version": version, "verdict": verdict,
             "fixed_version": _dotted(fix) if fix else None, "source": source,
             "confidence": "high" if verdict == "vulnerable" else "medium", "verified": False,
             "evidence": [ev.note(f"PHP version '{version}' leaked via {source}"),
                          ev.note(f"{version} is {detail}"),
                          ev.note("fixed branches: 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12; restart workers "
                                  "after patching — covers CVE-2026-109618 and CVE-2026-109619")]},
    )


def run(engine: ScanEngine) -> list[Finding]:
    collected, php_cookie = _collect(engine)

    assessed: list[tuple[str, str]] = []
    findings: list[Finding] = []
    for version, source in collected:
        ver = _parse_php_version(version)
        if ver is None:
            continue
        verdict, fix = _assess(ver)
        assessed.append((version, verdict))
        if verdict in ("vulnerable", "affected_backport", "eol"):
            findings.append(_finding(version, ver, source, verdict, fix))

    if findings:
        logger.info(f"php2shell_detect: {len(findings)} affected PHP version(s)")
        # One finding per distinct version is enough; de-dupe by (version, verdict).
        seen: set[tuple[str, str]] = set()
        unique: list[Finding] = []
        for f in findings:
            key = (f.raw.get("php_version", ""), f.raw.get("verdict", ""))
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique

    if assessed:
        shown = ", ".join(f"{v} ({verdict})" for v, verdict in assessed[:6])
        return [Finding(
            MODULE, f"PHP2Shell ({CVE}): PHP Version Not in Affected Range",
            f"PHP version(s) observed over HTTP are not below the fixed releases for {CVE}: {shown}. "
            "Fixed branches: 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12.",
            Severity.INFO, "Keep PHP patched and restart workers after any update.",
            {"cve": CVE, "assessed": [{"version": v, "verdict": verdict} for v, verdict in assessed],
             "confidence": "high"})]

    if php_cookie:
        return [Finding(
            MODULE, f"PHP2Shell ({CVE}): PHP Present but Version Not Exposed",
            "A PHPSESSID cookie shows the target runs PHP, but no version was exposed over HTTP, so "
            f"Hades cannot assess {CVE}. Determine the exact PHP version (it is often hidden with "
            "expose_php=Off) and compare against 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12.",
            Severity.INFO, "Identify the PHP version on the host and patch per the advisory.",
            {"cve": CVE, "php_detected": True, "confidence": "medium"})]

    return [Finding(
        MODULE, f"PHP2Shell ({CVE}): No PHP Version Exposed Over HTTP",
        "No PHP runtime version (or PHP marker) was exposed in any HTTP response. If the target runs "
        f"PHP, assess {CVE} with host-level version inventory against the fixed releases "
        "(8.2.35 / 8.3.36 / 8.4.27 / 8.5.12).",
        Severity.INFO, "Inventory the PHP version on the host and patch per the advisory.",
        {"cve": CVE, "confidence": "high"})]
