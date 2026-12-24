"""
WebScan scan engine — module orchestration, threading, rate limiting, and result aggregation.
"""

import hashlib
import importlib
import random
import re
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, wait
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from scanner.crawler import CrawlResult
    from scanner.js_endpoints import Endpoint, GraphQLOperation
    from scanner.scope import ScopeRules
    from scanner.scripts import Script
    from scanner.source_maps import SourceMap

import httpx
from loguru import logger
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)

from config import (
    BACKOFF_FACTOR,
    BACKOFF_RECOVER,
    CIRCUIT_BREAKER_COOLDOWN,
    CIRCUIT_BREAKER_FAILS,
    CRAWL_MAX_DEPTH,
    CRAWL_MAX_PAGES,
    DB_CATEGORY_REDTEAM_MAP,
    DEFAULT_RATE_DELAY,
    DEFAULT_THREADS,
    DEFAULT_TIMEOUT,
    FINDING_TAXONOMY,
    MAX_BACKOFF_PENALTY,
    MAX_CONCURRENCY,
    MAX_RETRY_AFTER,
    MODULE_REDTEAM_MAP,
    MODULE_TIMEOUT,
    NOISE_PROFILES,
    PROFILE_MODULES,
    RATE_JITTER,
    SAFE_MODE_RATE_DELAY,
    SEVERITY_CVSS,
    USER_AGENT,
)
from scanner.identity import stable_title
from scanner.module_pool import ModulePool
from scanner.output.console import (
    print_findings,
    print_playbooks,
    print_report_paths,
    print_summary,
    print_verification_links,
)
from scanner.output.logger import get_log_path
from scanner.output.report_html import generate_html
from scanner.output.report_json import generate_json
from scanner.output.scorer import calculate_score
from scanner.request_guard import RequestGuard
from scanner.severity import sort_by_severity

console = Console()


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

class Severity(str, Enum):
    INFO     = "info"
    LOW      = "low"
    MEDIUM   = "medium"
    HIGH     = "high"
    CRITICAL = "critical"


# Matches MITRE ATT&CK technique IDs, with optional sub-technique (e.g. T1078.001).
_MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")

# Idempotent, genuinely-shared resources many modules fetch — cached once per scan (relative to url).
_CACHEABLE_PATHS = {"", "/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/favicon.ico"}

# Profiles for which an unreachable HTTP root means the scan can't proceed (so pre-flight may abort).
# Excludes db_scan/tls_scan/oob_scan/engage/cve_scan/ai_scan, whose target may have no HTTP root.
_WEB_CENTRIC_PROFILES = {"full", "quick", "passive", "cms"}


def _make_finding_id(module: str, title: str) -> str:
    """Stable, human-readable finding ID, e.g. 'SQLI-3F9A'.

    Deterministic: the same (module, title) always yields the same ID across runs, whatever
    the counts in the title, so reports can be diffed and findings cross-referenced. The prefix comes from
    the module name; the suffix is a short hash of module+title.
    """
    prefix = "".join(c for c in module.split("_")[0].upper() if c.isalnum())[:6] or "HADES"
    digest = hashlib.sha1(f"{module}|{stable_title(title)}".encode(), usedforsecurity=False).hexdigest()[:4].upper()
    return f"{prefix}-{digest}"


@dataclass
class Finding:
    module:         str
    title:          str
    description:    str
    severity:       Severity
    recommendation: str = ""
    raw:            dict = field(default_factory=dict)
    # ── Framework mapping (auto-filled in __post_init__ from config.FINDING_TAXONOMY;
    #    a module may set any of these explicitly to override the default) ──
    cwe:        str = ""                              # e.g. "CWE-89"
    owasp:      str = ""                              # e.g. "A03:2021 Injection"
    mitre:      list[str] = field(default_factory=list)   # e.g. ["T1190"]
    cvss:       float | None = None                # representative base score
    finding_id: str = ""                              # stable ID, e.g. "SQLI-3F9A"
    poc:        str = ""                              # reproducible proof (curl / HTTP request)
    # ── Verification status ──
    # ``verified`` is True when Hades holds *active* proof tying this finding to a concrete
    # request/response (the lines in ``raw["evidence"]``): a reflected payload, an observed time
    # delay, an object served without a session… Passive/heuristic findings stay unverified.
    # ``verification`` is a one-line, human-readable note on how it was confirmed. Modules may set
    # either field directly, or via ``raw["verified"]`` / ``raw["verification"]``.
    verified:     bool = False
    verification: str = ""
    # Matched expert playbooks from the skills library (filled by scanner.intel.skills_kb).
    skill_refs: list = field(default_factory=list)
    # Matched blue-team remediation playbook(s) — the defensive complement to skill_refs.
    remediation_refs: list = field(default_factory=list)
    # Relevant RedTeam-Tools entries by name (client-facing; details in the bundled PDF).
    redteam_tools: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        sev = self.severity.value if isinstance(self.severity, Severity) else str(self.severity)
        raw = self.raw if isinstance(self.raw, dict) else {}

        # Module-level framework defaults (never clobber an explicit value).
        tax = FINDING_TAXONOMY.get(self.module)
        if tax:
            self.cwe = self.cwe or str(tax.get("cwe", ""))
            self.owasp = self.owasp or str(tax.get("owasp", ""))
            techniques = tax.get("mitre")
            if not self.mitre and isinstance(techniques, list):
                self.mitre = list(techniques)

        # ATT&CK technique from a raw["attack"] string (db_security per-category).
        if not self.mitre and raw.get("attack"):
            self.mitre = _MITRE_RE.findall(str(raw["attack"]))

        # Representative CVSS from severity (info → none) unless set explicitly.
        if self.cvss is None:
            self.cvss = SEVERITY_CVSS.get(sev)

        # Proof-of-concept: reuse a proof/verify URL when the module recorded one.
        if not self.poc:
            proof = raw.get("proof_url") or raw.get("url")
            if proof:
                self.poc = f"curl -sk \"{proof}\""

        # Relevant RedTeam-Tools by name (skip context-only INFO findings, like playbooks).
        if not self.redteam_tools and sev != "info":
            if self.module == "db_security":
                self.redteam_tools = list(DB_CATEGORY_REDTEAM_MAP.get(raw.get("db_category", ""), []))
            else:
                self.redteam_tools = list(MODULE_REDTEAM_MAP.get(self.module, []))

        # Every finding carries a confidence (low/medium/high) so the terminal table, the scorer
        # and the JSON report stay consistent even for modules that don't set one explicitly.
        self.raw = raw
        raw.setdefault("confidence",
                       "high" if sev in ("critical", "high") else "medium" if sev == "medium" else "low")

        # Verification status — a finding is "verified" only when active proof backs it. Accept the
        # flag/note from the explicit fields or from ``raw``, then keep both in sync so every render
        # surface (console, HTML, JSON) reads the same value. A verified finding with no note gets a
        # default one pointing the reader at the stored evidence.
        if not self.verified:
            self.verified = bool(raw.get("verified", False))
        if not self.verification:
            self.verification = str(raw.get("verification", "") or "")
        if self.verified and not self.verification:
            self.verification = "actively confirmed — see evidence"
        raw["verified"] = self.verified
        raw["verification"] = self.verification

        # Stable identifier last, so it is always present.
        if not self.finding_id:
            self.finding_id = _make_finding_id(self.module, self.title)


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

def _parse_retry_after(value: str | None) -> float | None:
    """Parse a ``Retry-After`` header into seconds (supports both the delta-seconds and HTTP-date
    forms). Returns None when absent or unparseable, and clamps negatives to 0."""
    if not value:
        return None
    value = value.strip()
    try:
        return max(0.0, float(value))                       # delta-seconds form
    except ValueError:
        pass
    try:                                                    # HTTP-date form
        from datetime import datetime, timezone
        from email.utils import parsedate_to_datetime
        when = parsedate_to_datetime(value)
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, IndexError):
        return None


class RateLimiter:
    """Thread-safe concurrent token-bucket rate limiter.

    A plain global min-delay caps the whole scan at one request per ``delay`` and makes the thread
    pool useless (every thread queues on the same lock). This bucket instead sustains
    ``concurrency / delay`` requests per second and lets up to ``concurrency`` fire near-simultaneously,
    so threads actually parallelise. ``concurrency=1`` reproduces the old strictly-serial behaviour
    (used for safe/passive mode). ``_delay`` is kept for ``is_safe_mode()``.
    """

    def __init__(self, delay: float, concurrency: int = 1, jitter: float = 0.0) -> None:
        self._delay = delay
        self._burst = max(1, concurrency)
        self._rate = (self._burst / delay) if delay > 0 else float("inf")   # tokens per second
        self._tokens = float(self._burst)
        self._updated = time.monotonic()
        self._lock = threading.Lock()
        # Noise governor state (see config.NOISE_PROFILES): jitter desynchronises request timing;
        # the penalty throttles the effective rate after a 429/503; the pause honours Retry-After.
        self._jitter = max(0.0, min(float(jitter), 1.0))
        self._penalty = 1.0
        self._pause_until = 0.0

    def acquire(self) -> None:
        while True:
            with self._lock:
                now = time.monotonic()
                if now < self._pause_until:              # a Retry-After pause holds every lane
                    wait = self._pause_until - now
                else:
                    rate = self._rate / self._penalty    # penalty throttles the effective rate
                    self._tokens = min(self._burst, self._tokens + (now - self._updated) * rate)
                    self._updated = now
                    if self._tokens >= 1.0:
                        self._tokens -= 1.0
                        wait = 0.0
                    else:
                        wait = (1.0 - self._tokens) / rate
            if wait <= 0.0:
                return
            if self._jitter:                             # desynchronise: spread the wait randomly
                wait *= 1.0 + random.random() * self._jitter
            time.sleep(wait)                             # sleep OUTSIDE the lock so others can refill

    def back_off(self, retry_after: float | None = None) -> float:
        """Throttle after a rate-limit/overload signal (429/503). Returns the current penalty.

        A positive ``retry_after`` pauses every lane for that long (capped); otherwise the effective
        rate is divided by a growing penalty. Thread-safe and idempotent under concurrency."""
        with self._lock:
            if retry_after and retry_after > 0:
                pause = min(float(retry_after), MAX_RETRY_AFTER)
                self._pause_until = max(self._pause_until, time.monotonic() + pause)
            self._penalty = min(self._penalty * BACKOFF_FACTOR, MAX_BACKOFF_PENALTY)
            return self._penalty

    def recover(self) -> None:
        """Decay the penalty back toward 1.0 after a successful request (no-op when already clear)."""
        if self._penalty <= 1.0:
            return
        with self._lock:
            self._penalty = max(1.0, self._penalty * BACKOFF_RECOVER)

    @property
    def penalty(self) -> float:
        return self._penalty


# ---------------------------------------------------------------------------
# Scan engine
# ---------------------------------------------------------------------------

class ScanEngine:
    """
    Orchestrates module loading, parallel execution, rate limiting,
    and result collection for a single scan run.
    """

    def __init__(
        self,
        url: str,
        profile: str = "full",
        threads: int = DEFAULT_THREADS,
        proxy: str | None = None,
        ignore_robots: bool = False,
        wordlist: str | None = None,
        cookies: str | None = None,
        auth_token: str | None = None,
        login_url: str | None = None,
        login_data: str | None = None,
        login_check: str | None = None,
        rate_delay: float = DEFAULT_RATE_DELAY,
        modules: list[str] | None = None,
        exploit: bool = False,
        bruteforce: bool = False,
        oob_host: str | None = None,
        oob_port: int = 0,
        scope: "ScopeRules | None" = None,
        noise: str | None = None,
        resume: bool = False,
    ) -> None:
        self.url          = url.rstrip("/")
        # Optional engagement scope: when set, every outbound request is checked against the
        # allow/deny rules before it leaves (out-of-scope requests are blocked and counted).
        self._scope       = scope
        self.profile      = profile
        self.threads      = threads
        # Explicit module list overrides the profile (e.g. single-module run).
        self.modules      = modules
        self.proxy        = proxy
        self.ignore_robots = ignore_robots
        self.wordlist     = wordlist
        self.cookies      = cookies
        self.auth_token   = auth_token
        # Authenticated scanning: establish a session so the crawler + every active module
        # operate logged in. login_data is form-encoded creds ("user=admin&password=secret").
        self.login_url    = login_url
        self.login_data   = login_data
        self.login_check  = login_check
        self.authenticated = False
        # Opt-in offensive mode: when True, modules may actively exploit/extract
        # (gated, authorised targets only). Mirrors the --exploit CLI flag.
        self.exploit      = exploit
        # Opt-in credential attacks (password spraying). Mirrors the --bruteforce CLI flag.
        self.bruteforce   = bruteforce
        # Out-of-band (OAST) callback address for the oob_scan profile (auto-detected if None).
        self.oob_host     = oob_host
        self.oob_port     = oob_port
        # Resume/checkpoint: when True, run_scan persists each completed module's findings and, if
        # a matching checkpoint already exists, skips the modules already done (see run_scan).
        self.resume       = resume

        # Noise governor profile (--quiet / --aggressive) tunes the per-lane delay, how many request
        # lanes run, and the timing jitter. It does not touch the module-execution pool (self.threads).
        jitter = RATE_JITTER
        lane_target = threads
        prof = NOISE_PROFILES.get(noise or "")
        if prof:
            rate_delay = float(prof["rate_delay"])
            lane_target = int(prof["concurrency"])
            jitter = float(prof["jitter"])
        self.noise = noise if prof else "normal"

        # Safe/passive mode stays strictly serial (one polite lane); otherwise allow the thread pool
        # to parallelise up to MAX_CONCURRENCY lanes so the scan isn't capped at one request/delay.
        concurrency = 1 if rate_delay >= SAFE_MODE_RATE_DELAY else max(1, min(lane_target, MAX_CONCURRENCY))
        self._rate_limiter = RateLimiter(rate_delay, concurrency, jitter=jitter)
        # Per-hop rules (scope + session containment on every redirect), wired into the HTTP clients' event hooks.
        self._guard        = RequestGuard(url, scope, cookies=cookies, auth_token=auth_token)
        self._client       = self._build_client()
        self._anon_client: httpx.Client | None = None   # lazy, for access-control checks
        self.findings: list[Finding] = []

        # Per-module run statistics + the exact module set attempted (filled by run_scan). Kept on the
        # engine so the coverage ledger can report run/skipped/errored/timed-out after the scan.
        self._run_stats: list[dict] = []
        self._module_paths: list[str] = []

        # Shared crawl cache — populated lazily on first get_crawl() call and
        # reused by every module so parallel scans share a single crawl.
        self._crawl_result: CrawlResult | None = None
        self._crawl_lock   = threading.Lock()
        # The target's JavaScript files, shared the same way (see get_scripts).
        self._scripts: dict[str, Script] | None = None
        self._scripts_lock = threading.Lock()
        self._source_maps: list[SourceMap] | None = None
        self._source_maps_lock = threading.Lock()
        self._js_endpoints: list[Endpoint] | None = None
        self._js_endpoints_lock = threading.Lock()
        self._graphql_ops: list[GraphQLOperation] | None = None
        self._graphql_ops_lock = threading.Lock()

        # Shared idempotent-GET cache — the homepage and a few well-known paths (robots/sitemap/
        # favicon) are fetched by ~12 modules each; cache them so each costs one request per scan.
        self._get_cache: dict[str, httpx.Response] = {}
        self._get_cache_lock = threading.Lock()

        # Circuit breaker — trips after CIRCUIT_BREAKER_FAILS consecutive request timeouts/connection
        # failures, then fast-fails requests for a cooldown so an unresponsive target can't make every
        # module grind to its time budget.
        self._breaker_lock = threading.Lock()
        self._fail_streak = 0
        self._breaker_open_until = 0.0
        self._breaker_announced = False
        self._governor_announced = False      # one-time note when the noise governor first backs off

        # Establish an authenticated session before any module runs (best-effort).
        if self.login_url and self.login_data:
            self._establish_session()

    # ------------------------------------------------------------------
    # HTTP helpers (all module traffic must flow through here)
    # ------------------------------------------------------------------

    def _build_client(self) -> httpx.Client:
        headers: dict[str, str] = {"User-Agent": USER_AGENT}
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        if self.cookies:
            headers["Cookie"] = self.cookies

        return httpx.Client(
            headers=headers,
            proxy=self.proxy,
            event_hooks=self._guard.hooks(),
            follow_redirects=True,
            timeout=DEFAULT_TIMEOUT,
            verify=False,  # targets may have self-signed certs; caller controls this
            limits=httpx.Limits(max_connections=max(self.threads * 2, 20),
                                max_keepalive_connections=max(self.threads, 10)),
        )

    def request(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Rate-limited HTTP request — every module must use this, never httpx directly.

        Guarded by a circuit breaker: while it is open (the target looks unresponsive) requests
        fail fast instead of waiting on a timeout, so the scan finishes quickly rather than every
        module grinding to its budget. A successful request closes it again.
        """
        if self._scope is not None:                           # enforce engagement scope first
            self._scope.check(url)
        if self._breaker_open_until > time.monotonic():       # open → fail fast, no rate-limit wait
            raise httpx.ConnectError(f"circuit breaker open: {self.url} unresponsive")
        self._rate_limiter.acquire()
        try:
            resp = self._guard.send(self._client, method, url, **kwargs)
        except (httpx.TimeoutException, httpx.ConnectError):
            with self._breaker_lock:
                self._fail_streak += 1
                if self._fail_streak >= CIRCUIT_BREAKER_FAILS and self._breaker_open_until <= time.monotonic():
                    self._breaker_open_until = time.monotonic() + CIRCUIT_BREAKER_COOLDOWN
                    if not self._breaker_announced:
                        self._breaker_announced = True
                        console.print(
                            f"[yellow]  ⚠ {self.url} is unresponsive "
                            f"({self._fail_streak} consecutive timeouts) — backing off; active probing "
                            f"will fail fast for ~{CIRCUIT_BREAKER_COOLDOWN:.0f}s.[/yellow]")
            raise
        if self._fail_streak:                                  # recovered → close the breaker
            with self._breaker_lock:
                self._fail_streak = 0
                self._breaker_open_until = 0.0

        # Noise governor: a 429 (rate-limited) or 503 (overloaded) means we are pushing too hard.
        # Honour Retry-After when present and throttle the limiter; a plain 2xx/3xx decays it back.
        if resp.status_code in (429, 503):
            retry_after = _parse_retry_after(resp.headers.get("retry-after"))
            penalty = self._rate_limiter.back_off(retry_after)
            if not self._governor_announced:
                self._governor_announced = True
                detail = (f"pausing ~{retry_after:.0f}s (Retry-After)" if retry_after
                          else f"slowing to 1/{penalty:g} rate")
                console.print(f"[yellow]  ⚠ {self.url} returned {resp.status_code} — "
                              f"backing off to stay polite ({detail}).[/yellow]")
        else:
            self._rate_limiter.recover()
        return resp

    def get(self, path: str = "", **kwargs) -> httpx.Response:
        target = f"{self.url}{path}" if path else self.url
        # Plain GETs of genuinely-shared, idempotent resources are fetched once and reused for the
        # whole scan (the homepage alone is requested by ~12 modules). Anything with kwargs (custom
        # headers, no-redirect, timeouts) or a non-allowlisted path is never cached.
        if path in _CACHEABLE_PATHS and not kwargs:
            cached = self._get_cache.get(target)
            if cached is not None:
                return cached
            resp = self.request("GET", target)
            with self._get_cache_lock:
                self._get_cache.setdefault(target, resp)
            return self._get_cache[target]
        return self.request("GET", target, **kwargs)

    def head(self, path: str = "", **kwargs) -> httpx.Response:
        target = f"{self.url}{path}" if path else self.url
        return self.request("HEAD", target, **kwargs)

    def is_safe_mode(self) -> bool:
        """True when the scan runs in safe/passive mode (one polite request lane). Modules use this to
        skip destructive/active probing. Single source of truth — see SAFE_MODE_RATE_DELAY."""
        return self._rate_limiter._delay >= SAFE_MODE_RATE_DELAY

    def port_in_scope(self, port: int) -> bool:
        """True when the engagement scope lets modules open a raw connection to *port* on the target.
        Modules that use sockets instead of :meth:`request` must ask before connecting."""
        return self._scope is None or self._scope.port_in_scope(httpx.URL(self.url).host, port)

    def request_anonymous(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Rate-limited request with NO session cookie or auth header — used by access-control
        checks to tell whether an object is reachable without being logged in."""
        if self._scope is not None:                           # scope applies to anon traffic too
            self._scope.check(url)
        if self._anon_client is None:
            self._anon_client = httpx.Client(
                headers={"User-Agent": USER_AGENT}, proxy=self.proxy,
                event_hooks=self._guard.hooks(),
                follow_redirects=True, timeout=DEFAULT_TIMEOUT, verify=False,
            )
        self._rate_limiter.acquire()
        return self._guard.send(self._anon_client, method, url, **kwargs)

    def _establish_session(self) -> None:
        """Log in so the shared client carries the session for the crawler and every module.

        Best-effort and never fatal: GET the login page to pick up a CSRF cookie + hidden form
        fields, merge them with the supplied credentials, then POST. Cookies persist in self._client,
        so the crawl and all active modules run authenticated.
        """
        from urllib.parse import parse_qsl  # local import

        from scanner.crawler import extract_forms  # local import avoids a cycle

        creds = dict(parse_qsl(self.login_data or "", keep_blank_values=True))
        login_url = self.login_url or ""
        if not login_url.startswith(("http://", "https://")):
            login_url = f"{self.url}/{login_url.lstrip('/')}"
        action, data = login_url, dict(creds)
        try:
            page = self.request("GET", login_url)
            forms = extract_forms(login_url, page.text)
            # Prefer the form whose fields cover the supplied creds (the real login form).
            form = next((f for f in forms if any(k in f.fields for k in creds)),
                        forms[0] if forms else None)
            if form is not None:
                data = {**form.fields, **creds}            # keep hidden CSRF tokens, override creds
                action = form.action or login_url
        except httpx.HTTPError as exc:
            logger.debug(f"login: GET {login_url} failed ({exc}); posting credentials directly")

        try:
            self.request("POST", action, data=data)
        except httpx.HTTPError as exc:
            logger.warning(f"login: POST {action} failed: {exc}")
            return

        ok = bool(self._client.cookies)
        if self.login_check:
            try:
                ok = self.login_check.lower() in self.request("GET", self.url).text.lower()
            except httpx.HTTPError:
                ok = False
        self.authenticated = ok
        logger.info(f"login: session {'established' if ok else 'NOT confirmed'} "
                    f"(cookies={len(self._client.cookies)}) via {action}")

    # ------------------------------------------------------------------
    # Shared crawl (lazy, thread-safe — modules call this instead of crawling)
    # ------------------------------------------------------------------

    def get_crawl(
        self,
        max_depth: int = CRAWL_MAX_DEPTH,
        max_pages: int = CRAWL_MAX_PAGES,
    ) -> "CrawlResult":
        """
        Return the shared CrawlResult, running the crawl once on first call.
        Thread-safe: concurrent modules block until the first crawl completes,
        then all receive the same cached result.
        """
        if self._crawl_result is not None:
            return self._crawl_result
        with self._crawl_lock:
            if self._crawl_result is None:  # double-checked under lock
                from scanner.crawler import crawl  # local import avoids a cycle
                self._crawl_result = crawl(self, max_depth=max_depth, max_pages=max_pages)
        return self._crawl_result

    def get_scripts(self) -> "dict[str, Script]":
        """Return the target's own JavaScript files, downloading them once on first call (thread-safe)."""
        if self._scripts is not None:
            return self._scripts
        with self._scripts_lock:
            if self._scripts is None:  # double-checked under lock
                from scanner.scripts import collect_scripts  # local import avoids a cycle
                self._scripts = collect_scripts(self)
        return self._scripts

    def get_source_maps(self) -> "list[SourceMap]":
        """Return the source maps of the target's scripts, reading them once on first call (thread-safe)."""
        if self._source_maps is not None:
            return self._source_maps
        with self._source_maps_lock:
            if self._source_maps is None:  # double-checked under lock
                from scanner.source_maps import collect_source_maps  # local import avoids a cycle
                self._source_maps = collect_source_maps(self)
        return self._source_maps

    def get_js_endpoints(self) -> "list[Endpoint]":
        """Return the endpoints written in the target's JavaScript, read once on first call (thread-safe)."""
        if self._js_endpoints is not None:
            return self._js_endpoints
        with self._js_endpoints_lock:
            if self._js_endpoints is None:  # double-checked under lock
                from scanner.js_endpoints import collect_js_endpoints  # local import avoids a cycle
                self._js_endpoints = collect_js_endpoints(self)
        return self._js_endpoints

    def get_graphql_ops(self) -> "list[GraphQLOperation]":
        """Return the GraphQL operations written in the target's JavaScript, read once (thread-safe)."""
        if self._graphql_ops is not None:
            return self._graphql_ops
        with self._graphql_ops_lock:
            if self._graphql_ops is None:  # double-checked under lock
                from scanner.js_endpoints import collect_graphql_ops  # local import avoids a cycle
                self._graphql_ops = collect_graphql_ops(self)
        return self._graphql_ops

    # ------------------------------------------------------------------
    # Module execution
    # ------------------------------------------------------------------

    def _run_module(self, module_path: str) -> list[Finding]:
        """Import module by dotted path and invoke its run(engine) function."""
        mod = importlib.import_module(module_path)
        return mod.run(self)  # type: ignore[attr-defined]

    def run_scan(self) -> list[Finding]:
        """Execute the profile's modules in parallel and collect findings.

        Each module gets a wall-clock budget (``MODULE_TIMEOUT``): a module that runs longer is
        *abandoned* — the scan stops waiting for it and hands its worker slot to the next module — so
        one slow or hung module can never stall the whole scan. Per-module timing/status is captured for
        the run summary.
        """
        module_paths: list[str] = (
            self.modules
            if self.modules
            else PROFILE_MODULES.get(self.profile, PROFILE_MODULES["full"])
        )
        self._module_paths = list(module_paths)

        # Pre-flight: for a web-centric profile run, confirm the HTTP root is reachable before
        # launching dozens of modules (and seed the shared GET cache with the homepage). A returned
        # response — even 4xx/5xx — means the host is up; only a connection-level failure aborts.
        if self.profile in _WEB_CENTRIC_PROFILES and not self.modules:
            from scanner.scope import OutOfScopeError  # local import avoids a cycle
            try:
                self.get()
            except OutOfScopeError as exc:
                console.print(f"[bold red]✗ The target itself is out of scope[/bold red] [dim]({exc})"
                              "[/dim] — check --scope / --deny. Aborting the scan.")
                logger.error(f"pre-flight: {exc}")
                self.findings = []
                return []
            except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
                from rich.panel import Panel  # noqa: PLC0415
                console.print(Panel(
                    f"[bold]Target unreachable[/bold]  [cyan]{self.url}[/cyan]\n"
                    f"[dim]{exc}[/dim]\nThe HTTP root could not be reached — aborting the scan.",
                    title="[bold red]Pre-flight failed[/bold red]", border_style="red", padding=(1, 2)))
                logger.error(f"pre-flight: {self.url} unreachable: {exc}")
                self.findings = []
                return []

        findings: list[Finding] = []
        stats: list[dict] = []                          # {name, seconds, count, status}
        starts: dict[str, float] = {}                   # module path → when its thread began
        poll = min(2.0, max(0.1, MODULE_TIMEOUT / 5))

        # Resume/checkpoint (--resume): reload the modules already completed in an interrupted run
        # of this exact scan (same target + profile + module set) and run only those still pending.
        # The checkpoint is updated as each module finishes and cleared on a clean, complete run.
        checkpoint = None
        run_paths = module_paths
        if self.resume:
            from scanner.output.checkpoint import Checkpoint  # local import avoids a cycle
            checkpoint = Checkpoint(self.url, self.profile, module_paths)
            if checkpoint.load():
                restored = checkpoint.restore_findings(module_paths)
                run_paths = checkpoint.pending(module_paths)
                done_n = len(module_paths) - len(run_paths)
                if done_n:
                    findings.extend(restored)
                    for path in checkpoint.completed_paths():
                        if path in set(module_paths):
                            name = path.split(".")[-1]
                            n = sum(1 for f in restored if f.module == name)
                            stats.append({"name": name, "seconds": 0.0, "count": n,
                                          "status": "ok"})
                    console.print(
                        f"[dim]  ⏯ Resume: {done_n} module(s) already done "
                        f"({len(restored)} finding(s) restored) — running the remaining "
                        f"{len(run_paths)}.[/dim]")
                    logger.info(f"resume: {done_n} modules cached, {len(run_paths)} to run")

        def _runner(path: str) -> list[Finding]:
            starts[path] = time.monotonic()
            return self._run_module(path)

        with Progress(
            SpinnerColumn(spinner_name="dots2"),
            TextColumn("[cyan]{task.description:<45}"),
            BarColumn(bar_width=30),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=False,
        ) as progress:
            task_id = progress.add_task(f"Scanning {self.url}", total=len(module_paths))
            # Modules restored from a checkpoint are already "done" — advance the bar for them.
            if len(run_paths) < len(module_paths):
                progress.advance(task_id, len(module_paths) - len(run_paths))
            pool = ModulePool(self.threads)
            try:
                fut_to_mod: dict[Future, str] = {pool.submit(_runner, p): p for p in run_paths}
                pending = set(fut_to_mod)
                while pending:
                    done, pending = wait(pending, timeout=poll, return_when=FIRST_COMPLETED)
                    for fut in done:
                        path = fut_to_mod[fut]
                        name = path.split(".")[-1]
                        elapsed = time.monotonic() - starts.get(path, time.monotonic())
                        try:
                            result = fut.result()
                            findings.extend(result)
                            stats.append({"name": name, "seconds": elapsed,
                                          "count": len(result), "status": "ok"})
                            # Persist this module's findings so an interrupted scan can resume
                            # without re-running it. Only successful modules are checkpointed —
                            # errored/timed-out ones stay pending and are retried on resume.
                            if checkpoint is not None:
                                checkpoint.record(path, result)
                            progress.console.print(
                                f"  [green]+[/green] [dim]{name:<28}[/dim] "
                                f"[cyan]{len(result)} finding(s)[/cyan] [dim]{elapsed:.1f}s[/dim]")
                        except Exception as exc:  # noqa: BLE001 — one module must never abort the scan
                            logger.error(f"{path} failed: {exc}")
                            stats.append({"name": name, "seconds": elapsed, "count": 0,
                                          "status": "error"})
                            progress.console.print(
                                f"  [red]x[/red] [dim]{name:<28}[/dim] [red]{exc}[/red]")
                        progress.advance(task_id)
                    # Watchdog: abandon any module that has been RUNNING past its budget.
                    now = time.monotonic()
                    overdue = {f for f in pending
                               if (st := starts.get(fut_to_mod[f])) is not None and now - st > MODULE_TIMEOUT}
                    for fut in overdue:
                        name = fut_to_mod[fut].split(".")[-1]
                        pool.abandon(fut)
                        stats.append({"name": name, "seconds": MODULE_TIMEOUT, "count": 0,
                                      "status": "timeout"})
                        logger.warning(f"{fut_to_mod[fut]} exceeded {MODULE_TIMEOUT:.0f}s — abandoned")
                        progress.console.print(
                            f"  [yellow]![/yellow] [dim]{name:<28}[/dim] "
                            f"[yellow]timed out (> {MODULE_TIMEOUT:.0f}s) — abandoned[/yellow]")
                        progress.advance(task_id)
                    pending -= overdue
            finally:
                pool.shutdown()

        # A clean, complete run supersedes any saved progress — drop the checkpoint so the next
        # scan of this target starts fresh. (If the process is killed before reaching here, the
        # checkpoint survives and a later --resume picks up where it left off.)
        if checkpoint is not None:
            checkpoint.clear()

        self._run_stats = stats
        _print_run_summary(stats)
        self.findings = sort_by_severity(findings)
        return self.findings

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def close(self) -> None:
        self._client.close()
        if self._anon_client is not None:
            self._anon_client.close()

    def __enter__(self) -> "ScanEngine":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Top-level entry called by main.py
# ---------------------------------------------------------------------------

def _print_run_summary(stats: list[dict]) -> None:
    """A glance-able summary of the module run: status counts, total time/findings, the slowest
    modules, and anything that errored or timed out — so a full scan is observable at a glance."""
    if not stats:
        return
    ok = sum(1 for s in stats if s["status"] == "ok")
    errored = [s["name"] for s in stats if s["status"] == "error"]
    timed_out = [s["name"] for s in stats if s["status"] == "timeout"]
    total_time = sum(s["seconds"] for s in stats)
    total_findings = sum(s["count"] for s in stats)
    slowest = sorted((s for s in stats if s["status"] == "ok"),
                     key=lambda s: s["seconds"], reverse=True)[:3]

    line = f"[dim]Modules:[/dim] {len(stats)} run · [green]{ok} ok[/green]"
    if errored:
        line += f" · [red]{len(errored)} error[/red]"
    if timed_out:
        line += f" · [yellow]{len(timed_out)} timeout[/yellow]"
    line += f" · [cyan]{total_findings} finding(s)[/cyan] · [dim]{total_time:.1f}s total[/dim]"
    console.print()
    console.print(line)
    if slowest:
        console.print("  [dim]slowest:[/dim] "
                      + "  ·  ".join(f"{s['name']} [dim]{s['seconds']:.1f}s[/dim]" for s in slowest))
    if errored:
        console.print(f"  [red]errored:[/red] {', '.join(errored)}")
    if timed_out:
        console.print(f"  [yellow]timed out:[/yellow] {', '.join(timed_out)}")


def _open_in_browser(path: str) -> None:
    """Best-effort: open a report file in the default browser (never fails the scan)."""
    import webbrowser
    from pathlib import Path
    try:
        if webbrowser.open(Path(path).resolve().as_uri()):
            console.print("[dim]  🌐 Opened the HTML report in your browser.[/dim]")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"could not open report in browser: {exc}")


def _diff_only_applicable(retest_diff: dict | None) -> bool:
    """--diff-only only makes sense when a retest produced a real diff (not the first/baseline run)."""
    return retest_diff is not None and not retest_diff.get("baseline", False)


def select_new_findings(findings: list[Finding]) -> list[Finding]:
    """The subset of *findings* tagged as new since the previous scan (``raw['retest'] == 'new'``).

    Used by --diff-only to render just the delta. Pure and side-effect-free so it is unit-testable
    without running a scan.
    """
    return [f for f in findings if (f.raw or {}).get("retest") == "new"]


def run_scan(
    url: str,
    profile: str = "full",
    proxy: str | None = None,
    threads: int = DEFAULT_THREADS,
    ignore_robots: bool = False,
    wordlist: str | None = None,
    cookies: str | None = None,
    auth_token: str | None = None,
    login_url: str | None = None,
    login_data: str | None = None,
    login_check: str | None = None,
    modules: list[str] | None = None,
    exploit: bool = False,
    bruteforce: bool = False,
    open_report: bool = True,
    oob_host: str | None = None,
    oob_port: int = 0,
    retest: bool = False,
    scope_allow: list[str] | None = None,
    scope_deny: list[str] | None = None,
    noise: str | None = None,
    ignore_file: str | None = None,
    diff_only: bool = False,
    fail_on: str | None = None,
    resume: bool = False,
) -> int:
    """Instantiate the engine, run the scan, print results, and export a report if requested.

    When ``retest`` is set, the run is diffed against the target's previous scan (new /
    still-present / fixed) and recorded to the per-target history under ``reports/history/``.
    ``scope_allow`` / ``scope_deny`` constrain which hosts/paths may be requested.

    Returns a process exit code: ``0`` normally, or :data:`scanner.output.gate.EXIT_FAIL_ON`
    when ``fail_on`` is set and a finding at/above that severity survived suppression (the CI
    gate). The exit code reflects the full posture, not the ``--diff-only`` display filter.
    """
    from scanner.scope import ScopeRules  # local import avoids a cycle
    scope = ScopeRules.build(url, allow=scope_allow, deny=scope_deny)
    if scope is not None:
        console.print(f"[dim]  🎯 Scope enforced — {scope.describe()}[/dim]")
    with ScanEngine(
        url=url,
        profile=profile,
        threads=threads,
        proxy=proxy,
        ignore_robots=ignore_robots,
        wordlist=wordlist,
        cookies=cookies,
        auth_token=auth_token,
        login_url=login_url,
        login_data=login_data,
        login_check=login_check,
        modules=modules,
        exploit=exploit,
        bruteforce=bruteforce,
        oob_host=oob_host,
        oob_port=oob_port,
        scope=scope,
        noise=noise,
        resume=resume,
    ) as engine:
        if engine.authenticated:
            console.print("[dim]  🔓 Authenticated session established — scanning the logged-in surface.[/dim]")
        elif login_url:
            console.print("[yellow]  ⚠ Login not confirmed — continuing unauthenticated "
                          "(check --login-data / --login-check).[/yellow]")
        findings = engine.run_scan()

    if scope is not None and scope.blocked:
        console.print(f"[dim]  🎯 Scope: blocked {scope.blocked} out-of-scope request(s).[/dim]")

    # False-positive suppression (.hadesignore): drop triaged findings before scoring/reporting, so
    # accepted FPs neither skew the risk score nor reappear in the reports or the retest diff. Loads
    # ./.hadesignore by default (or --ignore-file); no file → no suppression.
    try:
        from scanner.output import suppress  # local import avoids a cycle
        rules = suppress.load_rules(ignore_file)
        if rules:
            findings, suppressed = suppress.apply(findings, rules)
            if suppressed:
                console.print(f"[dim]  🙈 Suppressed {len(suppressed)} finding(s) via "
                              f"{ignore_file or suppress.DEFAULT_IGNORE_FILE}.[/dim]")
    except Exception as exc:  # noqa: BLE001 — suppression must never abort a scan
        logger.debug(f"suppression skipped: {exc}")

    # Knowledge-base enrichment: attach matching expert playbooks from the skills
    # library (optional — silently no-ops if the library isn't present).
    try:
        from scanner.intel.skills_kb import enrich as enrich_skills  # local import avoids a cycle
        n = enrich_skills(findings)
        if n:
            console.print(f"[dim]  📚 Enriched {n} finding(s) with expert playbooks from the skills library.[/dim]")
    except Exception as exc:  # noqa: BLE001
        logger.debug(f"skills enrichment skipped: {exc}")

    # Retest / diff loop (--retest): compare against the target's previous scan and tag each
    # current finding (new / still-present) before the reports are rendered. Computed here so the
    # badges land in the HTML/JSON output; the snapshot is recorded at the end of the run.
    retest_diff = None
    if retest:
        try:
            from scanner.output import history  # local import avoids a cycle
            previous = history.last_run(url)
            retest_diff = history.diff(findings, previous)
            history.tag_findings(findings, previous)
        except Exception as exc:  # noqa: BLE001 — retest must never abort a scan
            logger.debug(f"retest diff skipped: {exc}")
            retest_diff = None

    # Coverage ledger: what this run actually tested (modules run/skipped/errored/untested + the
    # discovered surface), read off the finished engine so console + reports can be honest about scope.
    try:
        from scanner.output.coverage import from_engine as _coverage_from_engine  # local import
        coverage = _coverage_from_engine(engine)
    except Exception as exc:  # noqa: BLE001 — coverage must never abort a scan
        logger.debug(f"coverage ledger skipped: {exc}")
        coverage = None

    # Score/grade always reflect the *full* posture (computed before any --diff-only filtering), and
    # the untouched list is kept for the history snapshot so a later --retest still diffs correctly.
    score, grade = calculate_score(findings)
    all_findings = findings

    # --diff-only: on a retest with a previous run, render only the findings that are new since the
    # last scan (the retest panel still shows fixed/still-present counts). The score stays the
    # full-posture score so the number isn't misleading.
    if diff_only:
        if _diff_only_applicable(retest_diff):
            findings = select_new_findings(all_findings)
            console.print(f"[dim]  🔎 --diff-only: showing {len(findings)} new finding(s) since the "
                          "last scan (score reflects the full posture).[/dim]")
        else:
            console.print("[yellow]  ⚠ --diff-only needs a previous scan to diff against "
                          "(use --retest); showing all findings this run.[/yellow]")

    print_findings(findings, url)
    print_verification_links(findings, url)
    print_summary(findings, score)
    if coverage is not None:
        from scanner.output.console import print_coverage  # local import avoids a cycle
        print_coverage(coverage)
    if retest_diff is not None:
        from scanner.output.console import print_retest_diff  # local import avoids a cycle
        print_retest_diff(retest_diff, score, grade)
    print_playbooks(findings)

    # Unified kill-chain attack path (all modules except db_security, which has its own panel).
    from scanner.output.attack_path import print_attack_path  # local import avoids a cycle
    print_attack_path(findings, url)

    # Dedicated Database Security Audit panel (no-op unless db_security ran).
    from scanner.db.db_security import render_panel  # local import avoids a cycle
    render_panel(findings)

    # Dedicated AI/LLM Exposure panel (no-op unless llm_recon ran).
    from scanner.ai.llm_recon import render_panel as render_ai_panel
    render_ai_panel(findings)

    # Dedicated Active Engagement panel + the short exploit-chain (no-op unless the engage profile ran).
    from scanner.offensive.engage import render_kill_chain as render_engage_chain
    from scanner.offensive.engage import render_panel as render_engage_panel
    render_engage_panel(findings)
    render_engage_chain(findings)

    # Dedicated CVE Vulnerability Intelligence panel (no-op unless cve_scan ran).
    from scanner.cve.report import render_panel as render_cve_panel
    render_cve_panel(findings)

    # Every scan always produces both reports: a rich, auto-opened HTML report (the detailed view)
    # and a machine-readable JSON report (for tooling / records).
    html_path = generate_html(findings, url, score, retest=retest_diff, coverage=coverage)
    json_path = generate_json(findings, url, score, retest=retest_diff, coverage=coverage)
    # SARIF 2.1.0 for GitHub code scanning / CI dashboards (alongside the HTML + JSON reports).
    try:
        from scanner.output.report_sarif import generate_sarif  # local import avoids a cycle
        sarif_path = generate_sarif(findings, url)
    except Exception as exc:  # noqa: BLE001 — reporting must never abort a scan
        logger.debug(f"SARIF export skipped: {exc}")
        sarif_path = None
    # Markdown report for pasting into a GitHub/GitLab issue, ticket or client email.
    try:
        from scanner.output.report_md import generate_md  # local import avoids a cycle
        md_path = generate_md(findings, url, score, retest=retest_diff)
    except Exception as exc:  # noqa: BLE001 — reporting must never abort a scan
        logger.debug(f"Markdown export skipped: {exc}")
        md_path = None
    # CSV for spreadsheet triage / tracker import (one row per finding).
    try:
        from scanner.output.report_csv import generate_csv  # local import avoids a cycle
        csv_path = generate_csv(findings, url)
    except Exception as exc:  # noqa: BLE001 — reporting must never abort a scan
        logger.debug(f"CSV export skipped: {exc}")
        csv_path = None
    print_report_paths(html_path, json_path, log_path=str(get_log_path()),
                       sarif_path=sarif_path, md_path=md_path, csv_path=csv_path)

    # Record this run to the per-target history so the next --retest can diff against it.
    if retest:
        try:
            from scanner.output import history  # local import avoids a cycle
            path = history.save_run(all_findings, url, score, grade)
            if path:
                console.print(f"[dim]  🕓 Retest snapshot recorded → {path}[/dim]")
        except Exception as exc:  # noqa: BLE001
            logger.debug(f"retest snapshot skipped: {exc}")

    if open_report and html_path:
        _open_in_browser(html_path)

    # Opt-in exploitation: offer to launch sqlmap against confirmed SQL injections.
    from scanner.exploit import offer as offer_exploitation  # local import avoids a cycle
    offer_exploitation(findings, auto=exploit)

    # CI exit-code gate (--fail-on): decided on the full posture (post-suppression), never the
    # --diff-only display filter, so a pipeline fails on the real state of the target.
    if fail_on:
        from scanner.output.gate import EXIT_FAIL_ON, gate_findings  # local import avoids a cycle
        tripping = gate_findings(all_findings, fail_on)
        if tripping:
            console.print(f"\n[danger]✗  --fail-on {fail_on}: {len(tripping)} finding(s) at or above "
                          f"[bold]{fail_on}[/bold] — exit code {EXIT_FAIL_ON}.[/danger]")
            return EXIT_FAIL_ON
        console.print(f"\n[ok]✓  --fail-on {fail_on}: no finding at or above "
                      f"[bold]{fail_on}[/bold] — gate passed.[/ok]")
    return 0
