"""
ssti_detect — detects Server-Side Template Injection in parameters and form fields.

It injects a distinctive arithmetic expression in each major template syntax and confirms
the server EVALUATED it (the product appears in the response) rather than echoing it. The
product uses large primes so a coincidental match is essentially impossible. The firing
syntax fingerprints the likely engine (Jinja2/Twig, FreeMarker/Spring, ERB, Ruby/Thymeleaf).

A confirmed hit is CRITICAL (SSTI frequently leads to RCE). Skipped in safe mode. A ready
tplmap command is attached for exploitation on authorised targets.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

from scanner.engine import Finding, Severity, ScanEngine
from scanner.vulns._common import Injector, evidence, is_safe_mode, iter_injectors

MODULE = "ssti_detect"

_A, _B = 9787, 7919          # primes; product is highly distinctive
_PRODUCT = str(_A * _B)      # "77523853"
_EXPR = f"{_A}*{_B}"

# A SECOND, independent expression used to confirm a hit. A real template engine evaluates ANY
# arithmetic, so a genuine SSTI returns this product too; a page that merely happens to contain the
# first product (a coincidental number, an odd echo-and-strip) will not produce the second — killing
# the residual false positive the single-expression check could leave.
_A2, _B2 = 8209, 7883
_PRODUCT2 = str(_A2 * _B2)   # 64711547 — distinct from _PRODUCT
_EXPR2 = f"{_A2}*{_B2}"

# (template syntax, likely engine)
_PROBES: list[tuple[str, str]] = [
    (f"{{{{{_EXPR}}}}}",   "Jinja2 / Twig / Nunjucks"),   # {{a*b}}
    (f"${{{_EXPR}}}",      "FreeMarker / Spring EL"),      # ${a*b}
    (f"#{{{_EXPR}}}",      "Ruby / Thymeleaf"),            # #{a*b}
    (f"<%= {_EXPR} %>",    "ERB / EJS"),                   # <%= a*b %>
    (f"@({_EXPR})",        "Razor (.NET)"),                # @(a*b)
    (f"*{{{_EXPR}}}",      "Thymeleaf"),                   # *{a*b}
    (f"{{{_EXPR}}}",       "Smarty / Velocity"),           # {a*b}
    (f"{{={_EXPR}=}}",     "Mako / Cheetah"),              # {=a*b=}
]

# A benign value no template engine evaluates — used to confirm the product isn't already on the page.
_BASELINE_VALUE = "hades_ssti_probe"


def _exploitation_steps(inj: Injector, payload: str) -> list[dict]:
    """The tplmap kill chain to weaponise a confirmed SSTI into RCE. Authorised targets only."""
    target = (inj.proof(payload) if inj.proof else None) or inj.url or "<injectable request>"
    return [
        {"step": 1, "description": "Confirm SSTI and fingerprint the template engine.",
         "command": f'tplmap -u "{target}"'},
        {"step": 2, "description": "Execute a single OS command through the template.",
         "command": f'tplmap -u "{target}" --os-cmd "id"'},
        {"step": 3, "description": "Open an interactive shell via the template engine.",
         "command": f'tplmap -u "{target}" --os-shell'},
    ]


def _finding(inj: Injector, payload: str, engine_name: str,
             proof_lines: list[str] | None = None) -> Finding:
    proof_url = inj.proof(payload) if inj.proof else None
    tplmap = f'tplmap -u "{proof_url}"' if proof_url else None
    return Finding(
        module=MODULE,
        title=f"Server-Side Template Injection: {inj.param} ({engine_name})",
        description=(f"Input to {inj.label} is evaluated by a server-side template engine: the payload "
                     f"{payload!r} was computed to {_PRODUCT} instead of being echoed back, proving the "
                     f"input is parsed as template code. The firing syntax points to {engine_name} "
                     "(a best-effort fingerprint — confirm the exact engine with tplmap). Impact: SSTI "
                     "usually escalates to remote code execution, and even sandboxed engines leak server "
                     "data — an attacker can read configuration and secrets, access internal services "
                     "(SSRF) or run OS commands."
                     + (f"\n\nExploit with tplmap (authorised targets only):\n  {tplmap}" if tplmap else "")),
        severity=Severity.CRITICAL,
        recommendation=("Never build a template from user input. Keep templates static and pass user "
                        "data only as bound context variables (render(template, {{data: value}})), never "
                        "by concatenating input into the template source. If users must supply markup, "
                        "render it in a sandboxed, logic-less engine (e.g. a restricted Jinja "
                        "SandboxedEnvironment) with a strict allowlist of attributes and no access to "
                        "builtins."),
        raw={"location": inj.label, "parameter": inj.param, "engine": engine_name,
             "payload": payload, "proof_url": proof_url, "tplmap": tplmap, "confidence": "high",
             "verified": True,
             "verification": (f"template engine evaluated the injected expression → {_PRODUCT} "
                              "in the response"),
             "evidence": proof_lines or [f"injected into {inj.label}: {payload}"],
             "exploitation": _exploitation_steps(inj, payload)},
    )


def _test(inj: Injector) -> Finding | None:
    # Baseline guard: if the distinctive product already appears for a benign value, the page carries
    # it independently of our payload (e.g. it is a real product ID) → not SSTI, avoid a false positive.
    base = inj.inject(_BASELINE_VALUE)
    if base is not None and _PRODUCT in base.text:
        return None

    for payload, engine_name in _PROBES:
        resp = inj.inject(payload)
        # Evaluated if the product is present but the literal expression is not echoed back.
        if resp is None or _PRODUCT not in resp.text or _EXPR in resp.text:
            continue
        # Confirm with a SECOND expression in the same syntax: a real engine evaluates it too. If the
        # second product does not come back (or its literal is echoed), the first hit was a coincidence
        # or an echo artefact, not template evaluation → do not report.
        confirm_payload = payload.replace(_EXPR, _EXPR2)
        cr = inj.inject(confirm_payload)
        if cr is None or _PRODUCT2 not in cr.text or _EXPR2 in cr.text:
            continue
        return _finding(inj, payload, engine_name,
                        evidence(inj, payload, resp,
                                 indicator=f"template evaluated {_EXPR}→{_PRODUCT} and {_EXPR2}→"
                                           f"{_PRODUCT2} (two independent expressions)"))
    return None


def run(engine: ScanEngine) -> list[Finding]:
    if is_safe_mode(engine):
        return [Finding(MODULE, "SSTI Scan Skipped (Safe Mode)",
                        "Active SSTI probing was skipped because safe mode is enabled.",
                        Severity.INFO, "Re-run without safe mode on an authorised target.",
                        {"reason": "safe_mode", "confidence": "high"})]

    injectors = iter_injectors(engine)
    if not injectors:
        return [Finding(MODULE, "SSTI: No Injectable Inputs Found",
                        "No URL parameters or form fields were discovered to test.",
                        Severity.INFO, "", {"confidence": "high"})]

    findings: list[Finding] = []
    with ThreadPoolExecutor(max_workers=engine.threads) as pool:
        for result in pool.map(_test, injectors):
            if result:
                findings.append(result)

    if not findings:
        return [Finding(MODULE, "SSTI: None Detected",
                        f"Tested {len(injectors)} input(s) across {len(_PROBES)} template syntaxes.",
                        Severity.INFO, "", {"inputs_tested": len(injectors), "confidence": "high"})]
    return findings
