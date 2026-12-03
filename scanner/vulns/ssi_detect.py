"""
ssi_detect — detect Server-Side Includes (SSI) injection (CWE-97 / OWASP A03, WSTG-INPV-08).

Some web servers (Apache ``mod_include``, nginx SSI, lighttpd, and several app frameworks) parse
special ``<!--#… -->`` directives in pages before serving them. When an application copies an
unsanitised request value into a page that is then SSI-parsed, an attacker can smuggle an SSI
directive of their own. The dangerous escalation is ``<!--#exec cmd="…" -->`` (command execution) or
``<!--#include … -->`` (arbitrary file read) — so a confirmed SSI injection is a HIGH-severity bug.

Hades confirms it **by evaluation, detection-only** — it never injects the dangerous ``#exec`` /
``#include`` directives. It smuggles two *benign, read-only* directives through each injectable input:

  * ``<!--#echo var="DATE_GMT" -->`` — the server replaces it with its own GMT date
    (``Thursday, 03-Dec-2026 …``), a distinctive ``DD-Mon-YYYY`` token.
  * ``<!--#printenv -->`` — the server replaces it with its CGI environment (``SERVER_SOFTWARE=``,
    ``DOCUMENT_ROOT=`` …), recognisable env-var assignments.

A finding is raised only when, for the SAME input, (1) the directive's distinctive output appears in
the response, (2) the literal directive is **gone** (the server consumed and evaluated it — not merely
echoed it back, so a page that just reflects input never false-positives), and (3) a benign-value
baseline for that same input did **not** already contain the signature (so a page that naturally shows
a date or env info can't trigger it). Active probing is skipped in safe mode.
"""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from loguru import logger

from scanner.engine import Finding, Severity, ScanEngine
from scanner.vulns._common import Injector, evidence, is_safe_mode, iter_injectors

MODULE = "ssi_detect"

# A benign value used to capture each input's baseline response (no directive) — anything the page
# naturally shows for a plain value is then excluded from the proof.
_BENIGN = "hades7si"

# The default Apache SSI date format is "%A, %d-%b-%Y %T %Z" → e.g. "Thursday, 03-Dec-2026 14:30:00 GMT".
# The distinctive, deterministic part is the DD-Mon-YYYY token.
_DATE_SIG = re.compile(r"\b\d{2}-(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)-\d{4}\b")

# printenv dumps the CGI environment: recognisable VAR= assignments that essentially never appear
# verbatim in ordinary HTML. Two or more are required so a one-off coincidence can't trigger it.
_ENV_SIG = re.compile(
    r"\b(?:SERVER_SOFTWARE|DOCUMENT_ROOT|SERVER_PROTOCOL|GATEWAY_INTERFACE|REQUEST_METHOD|"
    r"SERVER_NAME|SERVER_ADDR|SCRIPT_FILENAME|REQUEST_URI)=")


def _date_proof(text: str) -> str | None:
    m = _DATE_SIG.search(text or "")
    return f"SSI date directive evaluated → {m.group(0)!r}" if m else None


def _env_proof(text: str) -> str | None:
    hits = _ENV_SIG.findall(text or "")
    if len(hits) >= 2:
        sample = ", ".join(dict.fromkeys(hits[:4]))          # unique, order-preserving
        return f"SSI printenv directive evaluated → CGI environment leaked ({sample}…)"
    return None


# (label, payload, verifier) — the verifier returns a proof string when the directive was evaluated.
# Two date variables are tried because a server may populate only one of them (DATE_GMT vs the
# locale-dependent DATE_LOCAL); both render the same distinctive DD-Mon-YYYY token, baseline-guarded.
_PROBES = [
    ("echo DATE_GMT",   '<!--#echo var="DATE_GMT" -->',   _date_proof),
    ("echo DATE_LOCAL", '<!--#echo var="DATE_LOCAL" -->', _date_proof),
    ("printenv",        "<!--#printenv -->",              _env_proof),
]


def _finding(inj: Injector, label: str, payload: str, proof_note: str,
             proof_lines: list[str], proof_url: str | None) -> Finding:
    return Finding(
        module=MODULE,
        title=f"Server-Side Includes (SSI) Injection: {inj.param}",
        description=(
            f"Parameter '{inj.param}' is vulnerable to Server-Side Includes injection ({label} vector): "
            f"a benign SSI directive smuggled through the value was evaluated by the server ({proof_note}). "
            "Because the directive's output appeared while the literal directive did not — and a benign "
            "baseline for the same input did not contain it — the server parsed the value as SSI (CWE-97). "
            "An attacker can escalate this to arbitrary file read (<!--#include -->) or remote command "
            "execution (<!--#exec cmd=\"…\" -->). Hades confirmed the injection with read-only directives "
            "only; it did not run #exec or #include."),
        severity=Severity.HIGH,
        recommendation=(
            "Do not render user-controlled input through an SSI-parsed response. Disable SSI where it is "
            "not needed (Apache: remove the 'Includes' option, or use 'IncludesNOEXEC' to forbid #exec/"
            "#include); otherwise HTML-encode user input before it reaches the page and reject the SSI "
            "metacharacters '<!--#'. Treat a confirmed SSI injection as a potential RCE and remediate "
            "promptly."),
        raw={"location": inj.label, "parameter": inj.param, "vector": label, "payload": payload,
             "proof_url": proof_url, "confidence": "high", "verified": True,
             "verification": proof_note, "evidence": proof_lines},
    )


def _test(engine: ScanEngine, inj: Injector) -> Finding | None:
    # Baseline: what this input returns for a plain, benign value. Anything already present here
    # (a page that naturally shows a date or env info) is excluded from the proof below.
    base = inj.inject(_BENIGN)
    base_text = base.text if base is not None else ""
    base_date = bool(_date_proof(base_text))
    base_env = bool(_env_proof(base_text))

    for label, payload, verifier in _PROBES:
        resp = inj.inject(payload)
        if resp is None:
            continue
        text = resp.text or ""
        # The directive must have been CONSUMED — a literal reflection is not evaluation.
        if "<!--#" in text and payload in text:
            continue
        proof_note = verifier(text)
        if not proof_note:
            continue
        # Baseline FP guard: the signature must be new (introduced by our directive).
        if (verifier is _date_proof and base_date) or (verifier is _env_proof and base_env):
            continue
        proof_url = inj.proof(payload) if inj.proof else None
        proof_lines = evidence(inj, payload, resp, indicator=proof_note)
        return _finding(inj, label, payload, proof_note, proof_lines, proof_url)
    return None


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        return [Finding(MODULE, "SSI Injection Scan Skipped (Safe Mode)",
                        "Active Server-Side Includes probing was skipped because safe mode is enabled "
                        "(it sends crafted SSI directives).",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    injectors = iter_injectors(engine)
    if not injectors:
        return [Finding(MODULE, "SSI Injection: No Injectable Inputs Found",
                        "No URL parameters or form fields were discovered to test for SSI injection.",
                        Severity.INFO, "", {"confidence": "high"})]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        futures = {pool.submit(_test, engine, inj): inj for inj in injectors}
        for future in as_completed(futures):
            try:
                result = future.result()
            except Exception as exc:  # noqa: BLE001 — one input must not abort the module
                logger.debug(f"ssi_detect: injector failed: {exc}")
                result = None
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "SSI Injection: None Detected",
                        f"Tested {len(injectors)} input(s) with benign SSI directives; none were "
                        "evaluated by the server. No Server-Side Includes injection found.",
                        Severity.INFO, "", {"inputs_tested": len(injectors), "confidence": "high"})]
    logger.info(f"ssi_detect: {len(findings)} SSI injection finding(s)")
    return findings
