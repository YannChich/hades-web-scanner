"""
xmlrpc_detect — discover an exposed XML-RPC endpoint and flag its high-risk methods.

XML-RPC is a legacy remote-procedure-call protocol still shipped (and enabled by default for years) by
WordPress at ``/xmlrpc.php`` and by other CMS/app stacks. Left exposed it is a well-known attack
surface for two standard reasons, both of which Hades detects **by enumerating the advertised methods —
never by exercising them**:

* ``pingback.ping`` → a **server-side request forgery** vector (CWE-918): the server will fetch an
  arbitrary URL the caller supplies (the "pingback" target), so it can be turned into an SSRF probe or
  a reflective DDoS amplifier.
* ``system.multicall`` → a **brute-force amplification** vector (CWE-307): it batches many RPC calls
  into one HTTP request, so an attacker can attempt hundreds of ``wp.getUsersBlogs`` credential guesses
  per request and side-step login rate-limiting / lockout.

Two detection-first stages:

1. **Discovery (always, a single GET).** GET each conventional XML-RPC path. WordPress answers a GET
   with ``405`` and the banner *"XML-RPC server accepts POST requests only"*; other engines expose a
   ``methodResponse``/``<methodName>`` shape. A match is reported INFO (endpoint present).

2. **Method enumeration (active, safe-mode-gated).** Outside safe mode, POST a single benign
   ``system.listMethods`` call (read-only — it only asks the server which methods it offers) and flag
   ``pingback.ping`` and ``system.multicall`` when advertised. By default Hades never sends a pingback,
   never issues a multicall and never submits a credential — it stops at the method list, so it stays a
   detection tool rather than an attack framework. The method list is parsed with a plain regex (no XML
   entity resolution), so a hostile response can never XXE the scanner itself.

3. **Pingback confirmation ladder (gated, authorised targets only).** When ``pingback.ping`` is
   advertised, Hades can upgrade confidence in two gated ways, strongest first:

   * ``--exploit`` **+** an OOB callback host (``--oob-host``) → **out-of-band proof.** Hades mints a
     unique Hades callback URL, issues one pingback whose *source* is that URL, and marks the SSRF
     ``verified`` / HIGH **only** when the target really fetches it (a genuine inbound hit on the
     listener, correlated by a single-use token). No callback ⇒ nothing changes; it never fabricates.
   * ``--exploit`` alone → **liveness.** One pingback whose source is an **unroutable** ``.invalid``
     host (RFC 6761 — never resolves); a pingback-family fault code proves the handler processed the
     request (the SSRF vector is live) without the probe ever reaching a real, let alone
     attacker-controlled, host.

4. **Multicall functional confirmation (gated — ``--exploit``).** When ``system.multicall`` is
   advertised, ``--exploit`` sends ONE benign multicall batching two read-only ``system.listMethods``
   calls and upgrades the finding's ``verification`` to live **only** when the server returns a batched
   array (each call's method list) — proving the amplification mechanism actually executes. It never
   batches a credential guess, a pingback, or a mutating call, and a top-level fault leaves the finding
   as an enumeration-only indicator.

   The default run stays method-enumeration-only.
"""
from __future__ import annotations

import re
import secrets
from urllib.parse import urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.oob.listener import Interaction
from scanner.oob.oob_confirm import OOBConfirmer, oob_confirmation_enabled

MODULE = "xmlrpc_detect"

# Conventional XML-RPC mount points, most common first. Covers WordPress (``/xmlrpc.php``),
# Drupal (core ``/xmlrpc.php`` + the contrib *Services* module at ``/services/xmlrpc``), Ghost's
# legacy pingback endpoint and generic ``/RPC2`` servers.
_PATHS: list[str] = [
    "/xmlrpc.php", "/xmlrpc", "/xml-rpc", "/RPC2", "/api/xmlrpc", "/blog/xmlrpc.php",
    "/wp/xmlrpc.php", "/services/xmlrpc", "/ghost/api/content/xmlrpc", "/xmlrpc/",
]

# Benign, read-only discovery call — asks the server only which methods it offers.
_LIST_METHODS = (
    '<?xml version="1.0"?>'
    "<methodCall><methodName>system.listMethods</methodName><params></params></methodCall>"
)

# Response fingerprints that prove an XML-RPC engine even on a rejected/GET request. Kept engine-
# agnostic on purpose — WordPress' GET banner plus the generic XML-RPC document shapes every engine
# (WordPress, Drupal, Ghost, standalone RPC2 servers) emits.
_XMLRPC_HINTS = (
    "xml-rpc server accepts post requests only",  # WordPress GET banner
    "<methodresponse>",
    "<methodname>",
    "xmlrpc_element",
    "xmlrpc server accepts",                      # banner variants without the hyphen
    "<fault>",                                    # a bare XML-RPC fault document
)

# Engine fingerprints: ordered (marker, label) pairs matched against the response body + headers.
# First hit wins, so the most specific markers come first. Purely informational — it tells the
# operator which stack is exposing XML-RPC; it never changes what Hades probes.
_ENGINE_MARKERS: tuple[tuple[str, str], ...] = (
    ("xml-rpc server accepts post requests only", "wordpress"),
    ("wp-", "wordpress"),
    ("x-pingback", "wordpress"),
    ("drupal", "drupal"),
    ("x-generator: drupal", "drupal"),
    ("services_xmlrpc", "drupal"),
    ("ghost", "ghost"),
    ("x-powered-by: express", "ghost"),
)

# ``<string>methodname</string>`` entries inside a listMethods methodResponse.
_METHOD_RE = re.compile(r"<string>\s*([a-zA-Z0-9_.]+)\s*</string>")

# XML-RPC ``<fault>`` scalars: faultCode (int/i4) and faultString (string).
_FAULT_CODE_RE = re.compile(
    r"faultCode\s*</name>\s*<value>\s*<(?:int|i4)>\s*(-?\d+)\s*</(?:int|i4)>", re.IGNORECASE)
_FAULT_STRING_RE = re.compile(
    r"faultString\s*</name>\s*<value>\s*<string>(.*?)</string>", re.IGNORECASE | re.DOTALL)

# Benign, deliberately **unroutable** pingback source. ``.invalid`` is a reserved TLD (RFC 6761) that
# never resolves, so a server that processes the pingback fails DNS and returns a pingback *fault*
# without any traffic ever reaching a real — let alone attacker-controlled — host. This is what lets
# Hades confirm the handler is live without exercising the SSRF.
_PINGBACK_SOURCE = "http://hades-pingback-probe.invalid/"

# Fault codes the WordPress / standard pingback handler returns while validating a ping (source/target
# checks). Any of these proves ``pingback.ping`` is a *real, implemented* method — as opposed to a
# generic "method does not exist" fault (-32601 / 1) returned when it is merely listed but not wired.
_PINGBACK_FAULTS: frozenset[int] = frozenset({0, 16, 17, 32, 33, 48, 49})
# Fault-string shapes that mean the *pingback validation logic* ran (as opposed to a generic
# "method does not exist"). Deliberately excludes a bare "pingback" token, which also appears in a
# ``requested method pingback.ping does not exist`` not-implemented fault.
_PINGBACK_FAULT_HINTS = ("source url", "target url", "source uri", "target uri", "is there no link",
                         "pingback already", "pingbacks are not")

# Credential-accepting method namespaces. Every ``wp.*``/``metaWeblog.*``/``blogger.*``/``mt.*`` call
# takes a username+password pair as its leading arguments, so an exposed set of them is an
# authentication attack surface — and, combined with ``system.multicall``, a brute-force amplifier.
_AUTH_SURFACE_PREFIXES: tuple[str, ...] = ("wp.", "metaWeblog.", "blogger.", "mt.")

# High-risk methods → (severity, CWE, short reason) for the finding.
_RISKY_METHODS: dict[str, tuple[Severity, str, str]] = {
    "pingback.ping": (
        Severity.MEDIUM, "CWE-918",
        "the server fetches an arbitrary caller-supplied URL (SSRF / reflective-DDoS vector)"),
    "system.multicall": (
        Severity.MEDIUM, "CWE-307",
        "many RPC calls batch into one request, amplifying credential brute-force past login "
        "rate-limiting"),
}


def _base(engine: ScanEngine) -> str:
    p = urlparse(engine.url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def _candidates(engine: ScanEngine) -> list[str]:
    base = _base(engine)
    urls: list[str] = [base + p for p in _PATHS]
    seen = set(urls)
    try:
        for page in engine.get_crawl().pages:
            if "xmlrpc" in page.lower() and page not in seen:
                seen.add(page)
                urls.append(page)
    except Exception:  # noqa: BLE001 — crawl optional
        pass
    return urls


def _looks_like_xmlrpc(resp: httpx.Response | None) -> bool:
    """True when *resp* carries an XML-RPC fingerprint (banner or methodResponse shape)."""
    if resp is None:
        return False
    low = resp.text.lower()
    return any(h in low for h in _XMLRPC_HINTS)


def _guess_engine(resp: httpx.Response | None) -> str:
    """Best-effort guess of the stack behind an XML-RPC endpoint (body + headers), else ``generic``."""
    if resp is None:
        return "generic"
    hay = resp.text.lower()
    hay += "\n" + "\n".join(f"{k.lower()}: {v.lower()}" for k, v in resp.headers.items())
    for marker, label in _ENGINE_MARKERS:
        if marker in hay:
            return label
    return "generic"


def _get(engine: ScanEngine, url: str) -> httpx.Response | None:
    try:
        return engine.request("GET", url)
    except httpx.HTTPError as exc:
        logger.debug(f"xmlrpc_detect: GET {url} → {exc}")
        return None


def _list_methods(engine: ScanEngine, url: str) -> httpx.Response | None:
    try:
        return engine.request("POST", url, content=_LIST_METHODS,
                              headers={"Content-Type": "text/xml", "Accept": "text/xml"})
    except httpx.HTTPError as exc:
        logger.debug(f"xmlrpc_detect: POST {url} → {exc}")
        return None


def _parse_methods(resp: httpx.Response | None) -> list[str]:
    """Method names from a listMethods response, via a plain regex (no XML entity resolution → no XXE)."""
    if resp is None:
        return []
    return _METHOD_RE.findall(resp.text)


def _pingback_xml(source: str, target: str) -> str:
    """A single, benign pingback.ping call with an unroutable source and the site's own base as target."""
    return (
        '<?xml version="1.0"?><methodCall><methodName>pingback.ping</methodName><params>'
        f"<param><value><string>{source}</string></value></param>"
        f"<param><value><string>{target}</string></value></param>"
        "</params></methodCall>")


def _fault(resp: httpx.Response | None) -> tuple[int | None, str]:
    """Extract (faultCode, faultString) from an XML-RPC fault document (regex only → no XXE)."""
    if resp is None:
        return None, ""
    code_m = _FAULT_CODE_RE.search(resp.text)
    str_m = _FAULT_STRING_RE.search(resp.text)
    return (int(code_m.group(1)) if code_m else None), (str_m.group(1).strip() if str_m else "")


def _confirm_pingback(engine: ScanEngine, endpoint: str) -> dict[str, object] | None:
    """Detection-first confirmation that pingback.ping is a live handler (gated behind ``--exploit``).

    Sends ONE pingback.ping whose source is an unroutable ``.invalid`` URL and whose target is the
    site's own base, then reads the fault. A pingback-family fault code (or a source/target-shaped
    fault string) proves the server actually ran the pingback logic — an SSRF-capable handler — without
    the probe ever pointing it at a real or attacker host. Returns the fault detail on confirmation,
    else None.
    """
    try:
        resp = engine.request("POST", endpoint, content=_pingback_xml(_PINGBACK_SOURCE, _base(engine)),
                              headers={"Content-Type": "text/xml", "Accept": "text/xml"})
    except httpx.HTTPError as exc:
        logger.debug(f"xmlrpc_detect: pingback confirm POST {endpoint} → {exc}")
        return None
    code, fstr = _fault(resp)
    confirmed = code in _PINGBACK_FAULTS or any(h in fstr.lower() for h in _PINGBACK_FAULT_HINTS)
    if not confirmed:
        return None
    return {"fault_code": code, "fault_string": fstr}


# Benign, read-only ``system.multicall`` batching TWO ``system.listMethods`` calls. Both inner calls
# are the same no-argument discovery call Hades already issued in stage 2, so neither mutates anything,
# submits a credential nor contacts a third party — and because ``listMethods`` is guaranteed to exist
# wherever multicall is advertised, each inner call succeeds (no inner fault muddies the result). A
# server that actually executes the batch returns a top-level *array* with each call's method list,
# proving the amplification mechanism is live — the whole point of the gated confirmation.
_MULTICALL_INNER = (
    "<value><struct>"
    "<member><name>methodName</name><value><string>system.listMethods</string></value></member>"
    "<member><name>params</name><value><array><data></data></array></value></member>"
    "</struct></value>"
)
_MULTICALL_XML = (
    '<?xml version="1.0"?>'
    "<methodCall><methodName>system.multicall</methodName><params><param><value><array><data>"
    + 2 * _MULTICALL_INNER
    + "</data></array></value></param></params></methodCall>"
)


def _confirm_multicall(engine: ScanEngine, endpoint: str) -> dict[str, object] | None:
    """Gated (``--exploit``) functional confirmation that ``system.multicall`` executes a batch.

    Sends ONE benign ``system.multicall`` batching two read-only ``system.listMethods`` calls and
    confirms the server returns a *batched array* response (each inner call's method list), proving the
    amplification vector is live. It never batches a credential guess, a pingback, or a mutating call —
    just the discovery call Hades already used. Returns a small detail dict on confirmation, else None:
    a top-level fault (multicall not implemented, or any inner fault) yields None, so the check stays
    conservative and never fabricates a result.
    """
    try:
        resp = engine.request("POST", endpoint, content=_MULTICALL_XML,
                              headers={"Content-Type": "text/xml", "Accept": "text/xml"})
    except httpx.HTTPError as exc:
        logger.debug(f"xmlrpc_detect: multicall confirm POST {endpoint} → {exc}")
        return None
    if resp is None:
        return None
    code, _ = _fault(resp)
    if code is not None:          # top-level fault → multicall not executed (or an inner call faulted)
        return None
    low = resp.text.lower()
    # Each of the two batched listMethods results contains the 'system.listMethods' token, so a genuine
    # batched array shows it at least twice inside an <array> structure. A single/empty reply does not.
    if low.count("system.listmethods") >= 2 and "<array>" in low:
        return {"calls": 2, "batched": True}
    return None


def _confirm_pingback_oob(engine: ScanEngine, endpoint: str) -> Interaction | None:
    """Gated (``--exploit`` + ``--oob-host``) proof that pingback.ping is a live SSRF vector.

    Mints a unique Hades callback URL, issues ONE pingback whose *source* is that URL (target is the
    site's own base), waits the shared grace period, and returns the recorded callback — a real inbound
    HTTP hit from the target proves the server fetched an attacker-supplied URL (SSRF). No callback ⇒
    None ⇒ nothing is upgraded. Never fabricates: proof is a genuine interaction keyed by a single-use
    token.
    """
    with OOBConfirmer(engine) as oob:
        if not oob.enabled:
            return None
        token, url = oob.mint()
        try:
            engine.request("POST", endpoint, content=_pingback_xml(url, _base(engine)),
                          headers={"Content-Type": "text/xml", "Accept": "text/xml"})
        except httpx.HTTPError as exc:
            logger.debug(f"xmlrpc_detect: OOB pingback POST {endpoint} → {exc}")
        oob.wait()
        return oob.hit(token)


def _is_catch_all(engine: ScanEngine) -> bool:
    """True when a random non-existent path *also* carries the XML-RPC fingerprint.

    A site whose catch-all/WAF returns the same banner (or a generic XML body) on every path would
    otherwise false-positive. If a deliberately-bogus path looks just like the endpoint, the
    fingerprint is worthless here, so we suppress the finding rather than raise a false positive.
    """
    control = _base(engine) + f"/hades-xmlrpc-{secrets.token_hex(4)}-nope"
    return _looks_like_xmlrpc(_get(engine, control))


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []
    endpoint: str | None = None
    disc_resp: httpx.Response | None = None

    # Stage 1 — discovery (single GET per candidate).
    for url in _candidates(engine):
        resp = _get(engine, url)
        if _looks_like_xmlrpc(resp):
            endpoint, disc_resp = url, resp
            break

    if endpoint is None or disc_resp is None:
        return [Finding(MODULE, "XML-RPC: No Endpoint Detected",
                        f"Probed {len(_candidates(engine))} conventional XML-RPC path(s); none responded "
                        "as an XML-RPC server.",
                        Severity.INFO, "", {"confidence": "high"})]

    # False-positive guard: a catch-all / WAF that echoes the same fingerprint on every path makes the
    # discovery meaningless, so suppress rather than report a phantom endpoint.
    if _is_catch_all(engine):
        logger.info(f"xmlrpc_detect: {endpoint} matched but a bogus control path did too → catch-all, "
                    "suppressing")
        return [Finding(MODULE, "XML-RPC: No Endpoint Detected",
                        "A conventional XML-RPC path returned an XML-RPC-looking response, but so did a "
                        "random non-existent path, so the server appears to answer every path alike "
                        "(catch-all/WAF). Suppressed to avoid a false positive.",
                        Severity.INFO, "", {"confidence": "high", "suppressed": "catch_all"})]

    engine_label = _guess_engine(disc_resp)
    engine_note = "" if engine_label == "generic" else f" The stack looks like {engine_label}."
    findings.append(Finding(
        MODULE, "XML-RPC Endpoint Exposed",
        (f"An XML-RPC endpoint is reachable at {endpoint}.{engine_note} XML-RPC is a legacy RPC surface "
         "(enabled by default in older WordPress, also shipped by Drupal and other CMS/app stacks) "
         "whose high-risk methods — notably pingback.ping (SSRF) and system.multicall (brute-force "
         "amplification) — are a recurring source of abuse when left exposed."),
        Severity.INFO,
        "Disable XML-RPC if it is unused (WordPress: a filter/plugin or a web-server block on "
        "/xmlrpc.php; Drupal: disable the XML-RPC/Services endpoint); if it is required, restrict it to "
        "known clients and strip pingback/multicall.",
        {"endpoint": endpoint, "engine": engine_label, "confidence": "high",
         "evidence": ev.from_response(disc_resp, indicator="XML-RPC fingerprint in the response")}))

    # Stage 2 — method enumeration (active, gated out of safe mode).
    if engine.is_safe_mode():
        logger.info(f"xmlrpc_detect: endpoint at {endpoint}; method enumeration skipped (safe mode)")
        return findings

    methods = _parse_methods(_list_methods(engine, endpoint))
    for name, (severity, cwe, reason) in _RISKY_METHODS.items():
        if name not in methods:
            continue
        description = (
            f"The XML-RPC endpoint {endpoint} advertises the '{name}' method ({reason}). Hades only "
            "enumerated the method list (system.listMethods) — it never invoked the method, sent a "
            "pingback or submitted a credential.")
        raw: dict[str, object] = {
            "endpoint": endpoint, "method": name, "confidence": "high", "verified": True,
            "verification": "method advertised in the server's own system.listMethods response",
            "methods_count": len(methods)}

        # Confirmation ladder for pingback.ping (both gated, authorised targets only):
        #   • --exploit + --oob-host → OOB proof: the server fetches a unique Hades callback → SSRF
        #     PROVEN, finding upgraded MEDIUM → HIGH.
        #   • --exploit alone        → liveness: a benign unroutable .invalid source yields a pingback
        #     fault, proving the handler is live without the probe reaching any real host.
        if name == "pingback.ping" and oob_confirmation_enabled(engine):
            hit = _confirm_pingback_oob(engine, endpoint)
            if hit is not None:
                severity = Severity.HIGH
                raw["pingback_live"] = True
                raw["oob_confirmed"] = True
                raw["source_ip"] = hit.source_ip
                raw["verification"] = (
                    f"out-of-band callback from {hit.source_ip} ({hit.method}) — the server fetched a "
                    "unique Hades pingback source URL, proving the SSRF vector is live")
                description += (
                    " Under --exploit with an OOB host, Hades proved the SSRF out-of-band: it issued one "
                    "pingback whose source was a unique callback URL, and the server really fetched it "
                    f"(inbound HTTP {hit.method} from {hit.source_ip}) — so this is HIGH, proven.")
            else:
                raw["pingback_live"] = False
                raw["oob_confirmed"] = False
        elif name == "pingback.ping" and getattr(engine, "exploit", False):
            detail = _confirm_pingback(engine, endpoint)
            if detail is not None:
                raw["pingback_live"] = True
                raw["pingback_fault_code"] = detail["fault_code"]
                raw["verification"] = (
                    "pingback.ping returned a pingback-family fault to a benign unroutable (.invalid) "
                    f"source — the SSRF handler is live (fault {detail['fault_code']})")
                description += (
                    " Under --exploit, Hades confirmed the handler is live by sending one pingback with "
                    "an unroutable .invalid source URL: the server returned a pingback validation fault "
                    "(so it processed the request) without the probe ever reaching a real host.")
            else:
                raw["pingback_live"] = False

        # Gated (--exploit) functional confirmation for system.multicall: prove the batch actually
        # executes (a batched array comes back) without ever batching a credential or a pingback.
        elif name == "system.multicall" and getattr(engine, "exploit", False):
            detail = _confirm_multicall(engine, endpoint)
            if detail is not None:
                raw["multicall_live"] = True
                raw["verification"] = (
                    "system.multicall executed a benign batch of two read-only system.listMethods "
                    "calls and returned a batched array — the amplification vector is live")
                description += (
                    " Under --exploit, Hades confirmed the batching mechanism is live: one "
                    "system.multicall batching two read-only system.listMethods calls returned a "
                    "batched array response. No credential or pingback was ever batched.")
            else:
                raw["multicall_live"] = False

        findings.append(Finding(
            module=MODULE,
            title=f"XML-RPC High-Risk Method Enabled: {name}",
            description=description,
            severity=severity,
            recommendation=(
                f"Remove or disable the '{name}' XML-RPC method (or disable XML-RPC entirely if unused)."),
            cwe=cwe,
            raw=raw))

    # Authentication-surface note: credential-accepting methods (wp.*/metaWeblog.* etc.). Detection
    # only — Hades never submits a credential; it just reports that the surface is reachable.
    auth_methods = sorted(m for m in methods if m.startswith(_AUTH_SURFACE_PREFIXES))
    if auth_methods:
        amplified = "system.multicall" in methods
        sample = ", ".join(auth_methods[:8]) + ("…" if len(auth_methods) > 8 else "")
        findings.append(Finding(
            module=MODULE,
            title="XML-RPC Authentication Surface Exposed",
            description=(
                f"The XML-RPC endpoint {endpoint} advertises {len(auth_methods)} credential-accepting "
                f"method(s) ({sample}). Each takes a username/password pair, so the endpoint is an "
                "authentication attack surface reachable without the normal login form"
                + (" — and because system.multicall is also enabled, hundreds of guesses can be batched "
                   "into a single request to side-step login rate-limiting/lockout (CWE-307)."
                   if amplified else ". Hades only enumerated the method list; it never submitted a "
                   "credential.")),
            severity=Severity.LOW if amplified else Severity.INFO,
            recommendation=(
                "If XML-RPC is not required, disable it. If it is, restrict it to known clients, remove "
                "system.multicall to stop brute-force amplification, and ensure login lockout/rate-"
                "limiting also covers the XML-RPC path."),
            cwe="CWE-307" if amplified else "CWE-287",
            raw={"endpoint": endpoint, "auth_methods": auth_methods, "multicall_amplified": amplified,
                 "confidence": "high", "verified": True,
                 "verification": "methods advertised in the server's own system.listMethods response"}))

    logger.info(f"xmlrpc_detect: endpoint at {endpoint}, {len(methods)} method(s) advertised")
    return findings
