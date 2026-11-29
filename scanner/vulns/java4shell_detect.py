"""
java4shell_detect — version-based assessment of CVE-2026-114938 ("Java4Shell").

Despite the Log4Shell-echoing nickname, CVE-2026-114938 is **not** a library/JNDI RCE: it is a
memory-corruption bug in the HotSpot JVM's AVX-512-optimised Base64 decode routine (an unauthenticated
out-of-bounds heap write from crafted Base64 input — DoS first, memory disclosure possible, reliable
RCE hard). Two consequences shape this module:

  * It is **not remotely fingerprintable** by banners, headers or endpoints — the vulnerable code is in
    the runtime, not an HTTP-visible component. So detection here is strictly **version-based**: Hades
    assesses it only when the Java runtime version happens to leak over HTTP (a Tomcat ``X-Powered-By``
    with ``Java/17.0.x``, a ``Server`` header, or a JDK build string in an error/stack-trace page).
  * It is **hardware-gated**: only x86-64 CPUs with AVX-512 VBMI (Intel Ice Lake+, AMD Zen 4+) are
    exploitable. Hades cannot see the CPU over HTTP, so a version match is reported as *potentially*
    vulnerable, to be confirmed by host-level inventory.

Affected / fixed Java versions (per the CrowdStrike advisory, fixes released 2026-11-17):
    17: 17.0.6 .. 17.0.21   → fixed 17.0.21.1
    21: up to 21.0.13       → fixed 21.0.13.1
    25: up to 25.0.5        → fixed 25.0.5.1
    27: up to 27.0.1        → fixed 27.0.1.1
Standard Java 8 and 11 are NOT affected (only the Oracle Java 8 Performance Pack build 8u511b33-perf).

Detection / passive only: Hades reads HTTP responses it already has (homepage, a benign 404 probe, and
crawl pages) and never sends an exploit payload.
"""
from __future__ import annotations

import re
import secrets

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "java4shell_detect"
CVE = "CVE-2026-114938"

# Per-major-line affected window. `min` None = from the start of the line; `max_vuln` is the last
# vulnerable version (inclusive); `fix` is the patched release. Tuples are compared padded to 4 parts.
_AFFECTED: dict[int, dict] = {
    17: {"min": (17, 0, 6), "max_vuln": (17, 0, 21), "fix": "17.0.21.1"},
    21: {"min": None,       "max_vuln": (21, 0, 13), "fix": "21.0.13.1"},
    25: {"min": None,       "max_vuln": (25, 0, 5),  "fix": "25.0.5.1"},
    27: {"min": None,       "max_vuln": (27, 0, 1),  "fix": "27.0.1.1"},
}

# Version-string sources that leak a JVM version over HTTP.
#  - Server / X-Powered-By headers: "... Java/17.0.10", Tomcat "(Apache Tomcat/9.0.50 Java/1.8.0_131)"
_HEADER_VER_RE = re.compile(r"java/(\d+(?:\.\d+){1,3}(?:_\d+)?)", re.I)
#  - JDK/JRE build strings in error pages / stack traces:
#    "OpenJDK Runtime Environment (build 17.0.10+7)", "jdk-17.0.10", "JRE (17.0.10)"
_BUILD_VER_RE = re.compile(
    r"(?:openjdk|java(?:\(tm\))?|hotspot|jre|jdk)[^0-9]{0,40}?(?:build\s+|[-/(])"
    r"(\d+(?:\.\d+){1,3}(?:_\d+)?)", re.I)


def _pad(t: tuple[int, ...]) -> tuple[int, int, int, int]:
    p = list(t[:4]) + [0] * (4 - len(t[:4]))
    return (p[0], p[1], p[2], p[3])


def _parse_java_version(s: str) -> "tuple[int, ...] | None":
    """Parse a Java version string into an int tuple, normalising the legacy 1.8.0_x scheme to 8."""
    s = s.strip()
    m = re.match(r"1\.(\d+)\.(\d+)(?:_(\d+))?$", s)
    if m:                                             # 1.8.0_131 → (8, 0, 131)
        return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    m = re.match(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:_(\d+))?$", s)
    if not m:
        return None
    parts = [int(g) for g in m.groups() if g is not None]
    return tuple(parts) if parts else None


def _assess(ver: tuple[int, ...]) -> tuple[str, str]:
    """Return (verdict, detail). verdict ∈ vulnerable | patched | not_affected | unlisted."""
    major = ver[0]
    spec = _AFFECTED.get(major)
    if spec is None:
        if major in (8, 11):
            return ("not_affected", "standard Java 8/11 is not affected by CVE-2026-114938 (only the "
                                    "Oracle Java 8 Performance Pack build 8u511b33-perf)")
        return ("unlisted", f"Java {major} is not in the published affected lines (17, 21, 25, 27)")
    mn = spec["min"]
    mx = spec["max_vuln"]
    v = _pad(ver)
    in_range = (mn is None or v >= _pad(mn)) and v <= _pad(mx)
    if in_range:
        return ("vulnerable", f"within the affected range for Java {major}; fixed in {spec['fix']}")
    return ("patched", f"outside the affected range for Java {major} (fixed in {spec['fix']})")


def _dotted(ver: tuple[int, ...]) -> str:
    return ".".join(str(p) for p in ver)


# ---------------------------------------------------------------------------
# HTTP version collection
# ---------------------------------------------------------------------------

def _versions_from_headers(resp: "httpx.Response | None") -> list[str]:
    if resp is None:
        return []
    out: list[str] = []
    for h in ("server", "x-powered-by", "x-java-version", "x-runtime"):
        val = resp.headers.get(h, "")
        if val:
            out += _HEADER_VER_RE.findall(val)
    return out


def _versions_from_body(text: str) -> list[str]:
    if not text:
        return []
    # Bound the scan to keep large pages cheap; build strings appear in stack traces near the top.
    return _BUILD_VER_RE.findall(text[:60_000])


def _collect(engine: ScanEngine) -> list[tuple[str, str]]:
    """Return de-duplicated (version_string, source) pairs leaked over HTTP."""
    found: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(vers: list[str], source: str) -> None:
        for v in vers:
            if v not in seen:
                seen.add(v)
                found.append((v, source))

    # Homepage headers + body.
    try:
        home = engine.get()
        _add(_versions_from_headers(home), "Server/X-Powered-By header")
        _add(_versions_from_body(home.text), "homepage body/stack trace")
    except httpx.HTTPError:
        pass

    # A benign non-existent path often elicits a stack-trace error page that names the JDK build.
    try:
        err = engine.get(f"/hades-j4s-{secrets.token_hex(4)}")
        _add(_versions_from_headers(err), "Server/X-Powered-By header")
        _add(_versions_from_body(err.text), "error-page stack trace")
    except httpx.HTTPError:
        pass

    # Crawl pages (error pages, debug output) may carry a build string too.
    try:
        for text in (getattr(engine.get_crawl(), "pages", {}) or {}).values():
            _add(_versions_from_body(text), "crawled page")
    except Exception:  # noqa: BLE001
        pass

    return found


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

_IMPACT = (
    "CVE-2026-114938 is a HotSpot JVM memory-corruption bug (an out-of-bounds heap write from crafted "
    "Base64 input in the AVX-512 decode routine). Unauthenticated input that the server Base64-decodes "
    "(HTTP Basic credentials, JWTs, SAML assertions, file uploads) can reach it. Primary impact is "
    "denial of service; memory disclosure is possible and reliable remote code execution is hard. "
    "CVSS is disputed (Oracle 8.1 High / Red Hat 9.8 Critical)."
)
_HW_CAVEAT = (
    "Exploitation is hardware-gated: only x86-64 CPUs with AVX-512 VBMI (Intel Ice Lake+, AMD Zen 4+) "
    "are affected — Hades cannot see the CPU over HTTP, so confirm it via host inventory."
)
_RECO = (
    "Upgrade the Java runtime to the fixed release and RESTART the JVM — patching the files on disk "
    "does not protect a process that is already running. Rebuild containers on a patched base image, "
    "and inventory Java runtimes embedded in appliances and third-party apps. Prioritise internet-"
    "facing Java services on AVX-512-capable x86-64 hosts."
)


def _vuln_finding(version: str, ver: tuple[int, ...], source: str, detail: str) -> Finding:
    major = ver[0]
    fix = _AFFECTED[major]["fix"]
    return Finding(
        module=MODULE,
        title=f"Java4Shell ({CVE}): potentially vulnerable JVM {version}",
        description=(f"A Java runtime version '{version}' was observed over HTTP (via {source}) and is "
                     f"{detail}. {_IMPACT} {_HW_CAVEAT} This is a version-based assessment from an HTTP "
                     "version leak — not active exploitation."),
        severity=Severity.HIGH,
        recommendation=_RECO,
        cvss=8.1,
        raw={"cve": CVE, "java_version": version, "affected_line": major, "fixed_version": fix,
             "source": source, "confidence": "medium", "verified": False,
             "verification": "",
             "evidence": [ev.note(f"Java runtime version '{version}' leaked via {source}"),
                          ev.note(f"{version} is {detail}"),
                          ev.note("hardware-gated (AVX-512 VBMI) — confirm the host CPU and that the "
                                  "JVM was restarted after any patch")]},
    )


def run(engine: ScanEngine) -> list[Finding]:
    collected = _collect(engine)
    if not collected:
        return [Finding(
            MODULE, f"Java4Shell ({CVE}): No JVM Version Exposed Over HTTP",
            "No Java runtime version was exposed in any HTTP response (headers, error pages or crawled "
            f"pages). {CVE} is a JVM memory-corruption bug that is not remotely fingerprintable — assess "
            "it with host-level version inventory plus a CPU check (AVX-512 VBMI), not over HTTP.",
            Severity.INFO, "Inventory Java runtime versions on the host and patch per the advisory.",
            {"cve": CVE, "confidence": "high"})]

    findings: list[Finding] = []
    assessed: list[tuple[str, str, str]] = []     # (version, verdict, detail)
    for version, source in collected:
        ver = _parse_java_version(version)
        if ver is None:
            continue
        verdict, detail = _assess(ver)
        assessed.append((version, verdict, detail))
        if verdict == "vulnerable":
            findings.append(_vuln_finding(version, ver, source, detail))

    if findings:
        logger.info(f"java4shell_detect: {len(findings)} potentially-vulnerable JVM version(s)")
        return findings

    # No vulnerable version — report what was seen so the result is not silent.
    if assessed:
        shown = ", ".join(f"{v} ({verdict})" for v, verdict, _ in assessed[:6])
        return [Finding(
            MODULE, f"Java4Shell ({CVE}): JVM Version Not in Affected Range",
            f"Java runtime version(s) were observed over HTTP and none fall in the {CVE} affected "
            f"ranges: {shown}. (Standard Java 8/11 are not affected; affected lines are 17/21/25/27.)",
            Severity.INFO, "Keep the Java runtime patched; restart JVMs after any update.",
            {"cve": CVE, "assessed": [{"version": v, "verdict": verdict} for v, verdict, _ in assessed],
             "confidence": "high"})]

    # Version strings were seen but none parsed — surface that rather than nothing.
    return [Finding(
        MODULE, f"Java4Shell ({CVE}): JVM Present but Version Unparsed",
        "A Java runtime was indicated over HTTP but no comparable version string could be parsed. "
        f"Confirm the exact version against the {CVE} affected ranges (17.0.6–17.0.21, ≤21.0.13, "
        "≤25.0.5, ≤27.0.1).",
        Severity.INFO, "Determine the exact Java version on the host and patch per the advisory.",
        {"cve": CVE, "confidence": "medium"})]
