"""
session_analysis — measures the quality of server-issued session identifiers.

Hades samples several *fresh* (anonymous, cookie-jar-cleared) responses, collects the
``Set-Cookie`` session identifiers the server hands out, and assesses them for weak
randomness without ever brute-forcing or replaying anything (WSTG-SESS-01, CWE-330 /
CWE-384). It flags:

* **Predictable / sequential** identifiers — values that decode to a monotonic counter or
  timestamp with a constant/near-constant step, so the next victim's session id is guessable.
* **Low-entropy** identifiers — the varying portion of the token carries too few effective bits
  (OWASP recommends >= 64 bits; >= 128 for high-value sessions) to resist guessing at scale.
* **Non-rotating** identifiers — a session-named cookie that is byte-for-byte identical across
  fresh requests (an entropy assessment is impossible and it may indicate a fixed identifier).

Detection-only: it reads what the server volunteers and computes statistics locally. No brute
force, no session replay, no credentials. Skipped in safe/passive mode because it issues several
requests.
"""
from __future__ import annotations

import base64
import binascii
import math
from collections import Counter, defaultdict

import httpx
from loguru import logger

from scanner.engine import Finding, ScanEngine, Severity

MODULE = "session_analysis"

# How many fresh samples to pull. Small enough to stay polite, large enough to spot a counter.
SAMPLE_COUNT = 6

# Names or prefixes that strongly suggest a session / auth identifier (aligned with cookie_analysis).
_SESSION_PATTERNS: tuple[str, ...] = (
    "sess", "session", "auth", "token", "jwt", "sid",
    "phpsessid", "jsessionid", "asp.net_sessionid", "aspsessionid",
    "_rails", "laravel_session", "django_session", "connect.sid", "csrftoken",
)

# OWASP ASVS / WSTG session-entropy guidance, in bits of the *varying* portion.
_MIN_STRONG_BITS = 128.0
_MIN_ACCEPTABLE_BITS = 64.0


def _is_session_name(name: str) -> bool:
    low = name.lower()
    return any(p in low for p in _SESSION_PATTERNS)


def _parse_session_cookies(resp: httpx.Response) -> list[tuple[str, str]]:
    """Return (name, value) pairs for every Set-Cookie header whose name looks session-like."""
    out: list[tuple[str, str]] = []
    for header_name, header_value in resp.headers.multi_items():
        if header_name.lower() != "set-cookie":
            continue
        first = header_value.split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name, value = name.strip(), value.strip()
        if name and value and _is_session_name(name):
            out.append((name, value))
    return out


def _collect_samples(engine: ScanEngine) -> dict[str, list[str]]:
    """Issue SAMPLE_COUNT fresh anonymous requests and group the issued session ids by cookie name.

    The anonymous client's cookie jar is cleared between requests so the server re-issues a new
    identifier each time instead of recognising a returning session.
    """
    samples: dict[str, list[str]] = defaultdict(list)
    for _ in range(SAMPLE_COUNT):
        anon = getattr(engine, "_anon_client", None)
        if anon is not None:
            try:
                anon.cookies.clear()
            except Exception:  # noqa: BLE001 - defensive: jar shape is httpx-internal
                pass
        try:
            resp = engine.request_anonymous("GET", engine.url)
        except httpx.HTTPError as exc:
            logger.warning(f"session_analysis: request failed: {exc}")
            break
        for name, value in _parse_session_cookies(resp):
            samples[name].append(value)
    return dict(samples)


def _common_prefix_len(values: list[str]) -> int:
    if not values:
        return 0
    shortest = min(values, key=len)
    for i, ch in enumerate(shortest):
        if any(v[i] != ch for v in values):
            return i
    return len(shortest)


def _common_suffix_len(values: list[str]) -> int:
    return _common_prefix_len([v[::-1] for v in values])


def _varying_portions(values: list[str]) -> list[str]:
    """Strip the constant prefix/suffix shared by every sample; the remainder is where entropy lives."""
    pre = _common_prefix_len(values)
    suf = _common_suffix_len(values)
    out = []
    for v in values:
        end = len(v) - suf
        out.append(v[pre:end] if end > pre else "")
    return out


def _decode_int(token: str) -> int | None:
    """Best-effort decode of a token into an integer, for counter/timestamp detection."""
    t = token.strip()
    if not t:
        return None
    if t.isdigit():
        return int(t)
    # Hex (with or without separators).
    hexish = t.replace("-", "").replace(":", "")
    if hexish and all(c in "0123456789abcdefABCDEF" for c in hexish) and len(hexish) <= 32:
        try:
            return int(hexish, 16)
        except ValueError:
            pass
    # URL-safe base64 -> big-endian integer.
    pad = t + "=" * (-len(t) % 4)
    try:
        raw = base64.urlsafe_b64decode(pad)
    except (binascii.Error, ValueError):
        return None
    if raw:
        return int.from_bytes(raw, "big")
    return None


def _looks_sequential(values: list[str]) -> tuple[bool, str]:
    """True when the varying portions decode to a strictly monotonic series with a steady step."""
    varying = _varying_portions(values)
    decoded_opt = [_decode_int(v) for v in varying]
    if any(d is None for d in decoded_opt) or len(decoded_opt) < 3:
        return False, ""
    decoded = [d for d in decoded_opt if d is not None]  # all non-None past the guard
    deltas = [b - a for a, b in zip(decoded, decoded[1:], strict=False)]
    if all(d > 0 for d in deltas):
        direction = "increments"
    elif all(d < 0 for d in deltas):
        direction = "decrements"
        deltas = [-d for d in deltas]
    else:
        return False, ""
    spread = max(deltas) - min(deltas)
    # A constant step, or a tightly-clustered one (e.g. a timestamp sampled milliseconds apart),
    # both mean the next identifier sits in a tiny guessable window.
    if spread == 0:
        return True, f"identifier {direction} by a constant step of {deltas[0]}"
    if spread <= 1000 and min(deltas) >= 0:
        return True, f"identifier {direction} monotonically (step {min(deltas)}–{max(deltas)})"
    return False, ""


def _shannon_bits_per_char(blob: str) -> float:
    if not blob:
        return 0.0
    counts = Counter(blob)
    n = len(blob)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _effective_bits(values: list[str]) -> tuple[float, int, int]:
    """Estimate the entropy of the varying portion.

    Returns (bits, alphabet_size, varying_len). Uses the smaller of the observed per-character
    Shannon rate and the keyspace rate (log2 of the alphabet) so a token that merely *looks* varied
    but reuses a tiny alphabet is not over-credited.
    """
    varying = _varying_portions(values)
    avg_len = sum(len(v) for v in varying) / len(varying) if varying else 0
    alphabet = set("".join(varying))
    keyspace_rate = math.log2(len(alphabet)) if len(alphabet) > 1 else 0.0
    shannon_rate = _shannon_bits_per_char("".join(varying))
    # Credit the token the keyspace its observed alphabet implies, but if the realised character
    # distribution is clearly skewed (Shannon well below the keyspace rate) trust the lower rate —
    # a big alphabet used lopsidedly carries less real entropy than it appears to.
    rate = keyspace_rate
    if shannon_rate and shannon_rate < 0.85 * keyspace_rate:
        rate = shannon_rate
    return rate * avg_len, len(alphabet), round(avg_len)


def _mask(value: str) -> str:
    """Show a token's shape without dumping the full secret into the report."""
    if len(value) <= 8:
        return value[:2] + "…"
    return f"{value[:4]}…{value[-2:]} (len {len(value)})"


def _assess(name: str, values: list[str]) -> Finding | None:
    distinct = list(dict.fromkeys(values))

    if len(distinct) == 1:
        return Finding(
            module=MODULE,
            title=f"Session Identifier Does Not Rotate: {name}",
            description=(
                f"The session-named cookie '{name}' was byte-for-byte identical across "
                f"{len(values)} fresh, cookie-less requests. The server is not issuing a new "
                "identifier per session, so entropy cannot be assessed and the value may be a fixed "
                "or predictable token (a session-fixation pre-condition)."
            ),
            severity=Severity.LOW,
            cwe="CWE-384",  # Session Fixation — more specific than the module default CWE-330
            recommendation=(
                "Issue a fresh, high-entropy session identifier on each new session and regenerate it "
                "on privilege change / login."
            ),
            raw={"cookie": name, "issue": "no_rotation", "samples": len(values),
                 "evidence": [f"{len(values)} fresh requests all returned {name}={_mask(distinct[0])}"]},
        )

    sequential, how = _looks_sequential(values)
    if sequential:
        return Finding(
            module=MODULE,
            title=f"Predictable Session Identifier: {name}",
            description=(
                f"The session cookie '{name}' is predictable: {how}. An attacker who observes one "
                "identifier can guess the identifiers issued to other users, enabling session "
                "hijacking without any brute force."
            ),
            severity=Severity.MEDIUM,
            recommendation=(
                "Generate session identifiers from a cryptographically secure random source (>= 128 "
                "bits), never from a counter, timestamp, or other predictable value."
            ),
            raw={"cookie": name, "issue": "sequential", "samples": len(values), "detail": how,
                 "evidence": [how, "samples: " + ", ".join(_mask(v) for v in values[:4])]},
        )

    bits, alphabet, vlen = _effective_bits(values)
    if bits < _MIN_ACCEPTABLE_BITS:
        return Finding(
            module=MODULE,
            title=f"Low-Entropy Session Identifier: {name}",
            description=(
                f"The session cookie '{name}' carries only ~{bits:.0f} bits of effective entropy in "
                f"its varying portion (~{vlen} chars over a {alphabet}-symbol alphabet). OWASP "
                "recommends at least 64 bits so identifiers cannot be guessed at scale."
            ),
            severity=Severity.MEDIUM,
            recommendation=(
                "Use a longer identifier drawn from a CSPRNG with a wide alphabet so it carries at "
                "least 64 bits (ideally >= 128) of entropy."
            ),
            raw={"cookie": name, "issue": "low_entropy", "bits": round(bits, 1),
                 "alphabet": alphabet, "varying_len": vlen, "samples": len(values),
                 "evidence": [f"~{bits:.0f} effective bits ({alphabet}-symbol alphabet, ~{vlen} varying chars)",
                              "samples: " + ", ".join(_mask(v) for v in values[:4])]},
        )

    if bits < _MIN_STRONG_BITS:
        return Finding(
            module=MODULE,
            title=f"Moderate-Entropy Session Identifier: {name}",
            description=(
                f"The session cookie '{name}' carries ~{bits:.0f} bits of effective entropy — above "
                "the 64-bit floor but below the 128 bits recommended for high-value sessions."
            ),
            severity=Severity.LOW,
            recommendation="Prefer >= 128 bits of entropy for session identifiers protecting sensitive accounts.",
            raw={"cookie": name, "issue": "moderate_entropy", "bits": round(bits, 1),
                 "alphabet": alphabet, "varying_len": vlen, "samples": len(values),
                 "evidence": [f"~{bits:.0f} effective bits ({alphabet}-symbol alphabet, ~{vlen} varying chars)"]},
        )

    return Finding(
        module=MODULE,
        title=f"Session Identifier Entropy: OK ({name})",
        description=(
            f"The session cookie '{name}' rotates per request and carries ~{bits:.0f} bits of "
            "effective entropy, consistent with a cryptographically strong identifier."
        ),
        severity=Severity.INFO,
        recommendation="",
        raw={"cookie": name, "issue": "ok", "bits": round(bits, 1), "samples": len(values)},
    )


def run(engine: ScanEngine) -> list[Finding]:
    if engine.is_safe_mode():
        return []

    samples = _collect_samples(engine)
    if not samples:
        return [Finding(
            module=MODULE,
            title="No Server-Issued Session Identifier Observed",
            description=(
                f"Across {SAMPLE_COUNT} anonymous requests the server set no session-named cookie, so "
                "session-identifier quality could not be assessed on the homepage."
            ),
            severity=Severity.INFO,
            recommendation="",
            raw={"issue": "no_session_cookie"},
        )]

    findings: list[Finding] = []
    for name, values in samples.items():
        finding = _assess(name, values)
        if finding is not None:
            findings.append(finding)
    return findings
