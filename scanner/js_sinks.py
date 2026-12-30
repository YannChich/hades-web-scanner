"""
js_sinks — dangerous client-side source→sink patterns, read statically from the target's own JavaScript.

Some client-side bugs never touch the server, so an HTTP-only scanner is blind to them: the attacker
controls a value *in the browser* (a URL fragment, a cross-origin message) and the page's own code feeds
it to a sensitive sink. This module reads those shapes out of the code the site already serves — it runs
nothing and sends nothing.

Two detections live here, both deliberately conservative (a visible guard suppresses the finding, because
the aim is a low-false-positive lead for a human tester, not a proof):

* **DOM open redirect** (CWE-601): a navigation sink — ``location.assign``/``replace``, an assignment to
  ``location``/``location.href``, ``window.open``, a ``history.pushState``/``replaceState`` whose URL
  argument is tainted, or a dynamically-set anchor ``href`` / ``formAction`` — fed a URL taken from an
  attacker-influenced source (``location.hash``/``search``/``href``, ``URLSearchParams`` over the location,
  ``document.referrer``, ``window.name``), with no visible allowlist/scheme check between source and sink.
* **DOM-based XSS** (CWE-79): an attacker-influenced URL source reaching an HTML-execution sink
  (``innerHTML``/``outerHTML``, ``insertAdjacentHTML``, ``document.write``, jQuery ``.html(…)`` and the
  jQuery DOM-insertion helpers ``append``/``prepend``/``before``/``after``/``replaceWith``) with no
  visible sanitiser between — a static companion to the browser-driven ``dom_xss`` pass.
* **Framework HTML binding** (CWE-79/-1336): an Angular ``[innerHTML]``/``bind-innerHTML`` or Vue
  ``v-html`` template binding whose bound expression references an attacker-influenced source, with no
  visible sanitiser — the framework-template analogue of the DOM-XSS sink above, read out of the site's
  own templates/scripts. An Angular ``bypassSecurityTrust…`` call in the expression is noted, since it
  disables Angular's built-in HTML sanitiser (Vue's ``v-html`` never sanitises).
* **DOM code injection** (CWE-95): a tainted URL source reaching a code-execution sink — ``eval(…)``,
  ``new Function(…)`` or a ``setTimeout``/``setInterval`` whose *first argument is a string* — with the
  same one-hop / visible-guard discipline. Kept separate from the HTML sinks because it is a distinct
  weakness (arbitrary script, not just markup).
* **Missing postMessage origin check** (CWE-346): a ``window`` ``"message"`` event handler that reads
  ``event.data`` (so it acts on the message) but never looks at ``event.origin``, so a page on any origin
  can drive it.
* **Sensitive data in Web Storage** (CWE-922): the code writes a token/JWT/API key into
  ``localStorage``/``sessionStorage``, where any XSS can read it and (for localStorage) it persists.
* **``document.domain`` write** (CWE-1385/-346): the code assigns ``document.domain``, relaxing the
  same-origin policy so any sibling subdomain — including an attacker-controlled one — can script the page.

The parsers are intentionally lightweight — they tolerate minified and recovered (source-map) code and err
toward reading *less* rather than inventing a finding.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# The string/comment/bracket scanners in js_endpoints already handle template literals (``${…}``),
# comments and nesting correctly; reuse them rather than re-deriving a weaker copy here.
from scanner.js_endpoints import _arguments, _blank, _skip

_MAX_VALUE = 400        # how far to read the value an assignment sink receives
_MAX_LOOKBACK = 600     # how far above a sink to resolve a one-hop variable / spot a guard
_MAX_HANDLER = 4000     # how far to read a message handler body


# ---------------------------------------------------------------------------
# DOM open redirect
# ---------------------------------------------------------------------------

# A navigation sink. ``assign`` captures an ``… location(.href) =`` target; ``call`` captures a
# ``location.assign(`` / ``location.replace(`` call; ``open`` captures ``window.open(``; ``pushstate``
# captures ``history.pushState(`` / ``history.replaceState(`` (the URL is the 3rd argument); ``anchor``
# captures a dynamically-set ``<el>.href = `` / ``.formAction = `` (an open-redirect gadget once clicked).
# ``assign`` is listed first so a bare ``location.href =`` is claimed by it, never the generic ``anchor``.
_REDIRECT_SINK_RE = re.compile(
    r"(?<![\w$.])(?P<assign>(?:window\.|self\.|top\.|parent\.|document\.|globalThis\.)?"
    r"location(?:\s*\.\s*href)?\s*=(?![=>]))"
    r"|(?<![\w$.])(?P<call>(?:window\.|self\.|top\.|parent\.|document\.|globalThis\.)?"
    r"location\s*\.\s*(?:assign|replace)\s*\()"
    r"|(?<![\w$.])(?P<open>(?:window|self|globalThis)\s*\.\s*open\s*\()"
    r"|(?<![\w$.])(?P<pushstate>(?:window\.|self\.|top\.|parent\.|globalThis\.)?"
    r"history\s*\.\s*(?:pushState|replaceState)\s*\()"
    r"|(?<![\w$.])(?P<anchorobj>[A-Za-z_$][\w$]*)\s*\.\s*(?P<anchorattr>href|formAction|formaction)\s*=(?![=>])"
)

# Objects whose ``.href`` assignment is a location navigation (claimed by ``assign``/``call``), not a
# generic anchor href — excluded from the ``anchor`` sink to avoid a double report.
_LOCATIONISH = frozenset({"location", "window", "self", "top", "parent", "globalThis", "document"})

# An attacker-influenced URL source. ``location`` members, the URL/referrer of the document, the window
# name, and a query read through ``URLSearchParams``/``.searchParams.get``.
_URL_SOURCE_RE = re.compile(
    r"(?<![\w$.])(?:window\.|self\.|top\.|parent\.|document\.)?location\s*\.\s*(?P<loc>hash|search|href|pathname)"
    r"|(?<![\w$.])document\s*\.\s*(?P<doc>URL|documentURI|referrer)"
    r"|(?<![\w$.])window\s*\.\s*(?P<name>name)\b"
    r"|(?P<usp>new\s+URLSearchParams\s*\()"
    r"|\.\s*searchParams\s*\.\s*get\s*\("
)

# A visible validation between source and sink: an allowlist test, a scheme/host check, a relative-only
# guard. Its presence suppresses the finding (the redirect target is probably being validated).
_REDIRECT_GUARD_RE = re.compile(
    r"\b(?:startsWith|indexOf|includes|match|test|replace)\s*\("
    r"|\.\s*(?:origin|hostname|host|protocol)\b"
    r"|(?i:whitelist|allowlist|allow_list|safeurl|safe_url|is_?valid|sanitiz)"
)

# The value an open-redirect sink receives, boiled down to the identifier that carries the taint when it
# is wrapped in the usual harmless string ops (``decodeURIComponent(x)``, ``x.slice(1)``, ``x.substring(…)``).
_UNWRAP_RE = re.compile(
    r"^\s*(?P<wrap>(?:decodeURI(?:Component)?|unescape|String)\s*\()?\s*"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*(?(wrap)\))\s*"
    r"(?:\.\s*(?:slice|substr|substring|replace|trim|split|toString|toLowerCase|toUpperCase)\s*\([^()]*\)\s*)*$"
)


@dataclass(frozen=True)
class RedirectSink:
    """One client-side navigation driven by an attacker-influenced URL, read statically."""
    sink: str       # the sink, e.g. "location.href=" | "location.assign" | "window.open"
    source: str     # the tainted source, e.g. "location.hash" | "URLSearchParams" | "document.referrer"
    snippet: str    # the sink construct itself, normalised (whitespace collapsed, capped)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.sink, self.source, self.snippet)


def _snippet(code: str, start: int, end: int) -> str:
    return re.sub(r"\s+", " ", code[start:min(end, start + 160)]).strip()


def _source_label(match: re.Match[str]) -> str:
    """A readable name for whichever URL source *match* captured."""
    if match.group("loc"):
        return f"location.{match.group('loc')}"
    if match.group("doc"):
        return f"document.{match.group('doc')}"
    if match.group("name"):
        return "window.name"
    if match.group("usp"):
        return "URLSearchParams"
    return "location.searchParams"


def _first_source(text: str) -> str:
    """The first tainted URL source in *text*, or ''."""
    found = _URL_SOURCE_RE.search(text)
    return _source_label(found) if found else ""


def _is_assignment(match: re.Match[str]) -> bool:
    """True for the assignment-style sinks (``location =``/``.href =`` or an anchor ``href``/``formAction``)."""
    return bool(match.group("assign") or match.group("anchorobj"))


def _sink_label(match: re.Match[str]) -> str:
    if match.group("assign"):
        return "location.href=" if ".href" in match.group("assign").replace(" ", "") else "location="
    if match.group("call"):
        return "location.replace" if "replace" in match.group("call") else "location.assign"
    if match.group("open"):
        return "window.open"
    if match.group("pushstate"):
        return "history.replaceState" if "replaceState" in match.group("pushstate") else "history.pushState"
    attr = match.group("anchorattr")
    return f"anchor.{'formAction' if attr.lower() == 'formaction' else attr}="


def _sink_value(code: str, match: re.Match[str]) -> str:
    """The URL expression a sink receives: the assigned value, or the relevant call argument."""
    if _is_assignment(match):
        start = match.end()
        end = _skip(code, start, ";\n")
        return code[start:min(end, start + _MAX_VALUE)].strip()
    if match.group("pushstate"):
        # history.pushState(state, title, url) / replaceState(state, title, url): the URL is the 3rd arg.
        args = _arguments(code, match.end())
        return args[2][:_MAX_VALUE].strip() if len(args) > 2 else ""
    # location.assign/replace/window.open: read the first argument
    start = match.end()
    end = _skip(code, start, ",)")
    return code[start:min(end, start + _MAX_VALUE)].strip()


def _tainted_source(value: str, code: str, before: int) -> str:
    """The tainted source feeding *value*, read directly or through one variable hop, else ''.

    *before* is the index of the sink in *code*, so the variable's assignment is looked for just above it.
    """
    direct = _first_source(value)
    if direct:
        return direct
    unwrapped = _UNWRAP_RE.match(value)
    if not unwrapped:
        return ""
    name = unwrapped.group("name")
    window = code[max(0, before - _MAX_LOOKBACK):before]
    word = rf"(?<![\w$.]){re.escape(name)}\s*=(?![=>])"
    assignments = list(re.finditer(word, window))
    if not assignments:
        return ""
    rhs_start = assignments[-1].end()
    rhs = window[rhs_start:min(_skip(window, rhs_start, ";\n"), rhs_start + _MAX_VALUE)]
    return _first_source(rhs)


def find_open_redirect_sinks(code: str) -> list[RedirectSink]:
    """Every DOM open-redirect sink in *code* whose URL is attacker-influenced and not visibly guarded."""
    out: list[RedirectSink] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _REDIRECT_SINK_RE.finditer(code):
        # A location object's ``.href`` is a navigation already claimed by the ``assign``/``call`` sinks;
        # skip it here so it is never double-reported as a generic anchor href.
        if match.group("anchorobj") and match.group("anchorobj") in _LOCATIONISH:
            continue
        value = _sink_value(code, match)
        if not value:
            continue
        source = _tainted_source(value, code, match.start())
        if not source:
            continue
        # A visible guard in the value itself or just above the sink → assume the target is validated.
        vicinity = code[max(0, match.start() - _MAX_LOOKBACK):match.start()] + value
        if _REDIRECT_GUARD_RE.search(vicinity):
            continue
        stop = _skip(code, match.end(), ";\n" if _is_assignment(match) else ")")
        snippet = _snippet(code, match.start(), stop + 1)
        sink = RedirectSink(_sink_label(match), source, snippet)
        if sink.key not in seen:
            seen.add(sink.key)
            out.append(sink)
    return out


# ---------------------------------------------------------------------------
# DOM-based XSS (static source → execution sink)
# ---------------------------------------------------------------------------
#
# A static companion to the browser-driven ``dom_xss`` pass: that one confirms execution but only on
# pages it can reach and render; this one reads the shape straight out of the code, so it catches a sink
# on any script whether or not the page was crawled. Low-FP by design — a visible sanitiser suppresses it.

# Where a string becomes live HTML. innerHTML/outerHTML assignment, insertAdjacentHTML (2nd arg is the
# HTML), document.write/writeln (1st arg), jQuery ``.html(…)`` (1st arg) and the jQuery DOM-insertion
# helpers (``append``/``prepend``/``before``/``after``/``replaceWith``, 1st arg). eval/Function and a
# string-argument ``setTimeout``/``setInterval`` are a *different* weakness (code injection, CWE-95) and
# live in ``find_code_injection_sinks`` below, not here.
#
# The insertion helpers (``append`` etc.) also exist as native DOM methods, where a string argument is
# inserted as *text*, not HTML — so flagging a bare ``el.append(x)`` would be a false positive. The
# ``jqins`` branch therefore requires a jQuery-style receiver (a ``$(…)`` / ``jQuery(…)`` call or a
# ``$``-prefixed identifier, optionally through a method chain) so only the HTML-parsing jQuery variant is
# matched. ``.html(…)`` needs no such guard (no native element exposes it).
_XSS_SINK_RE = re.compile(
    r"\.\s*(?P<html>(?:inner|outer)HTML)\s*=(?![=>])"
    r"|\.\s*(?P<insert>insertAdjacentHTML)\s*\("
    r"|(?<![\w$.])(?P<write>document\s*\.\s*write(?:ln)?)\s*\("
    r"|\.\s*(?P<jq>html)\s*\("
    r"|(?<![\w$.])(?:\$\s*\([^()]{0,200}\)|\$[\w$]*|jQuery\s*\([^()]{0,200}\))"
    r"(?:\s*\.\s*[\w$]+\s*\([^()]{0,200}\))*\s*\.\s*(?P<jqins>append|prepend|before|after|replaceWith)\s*\("
)

# A visible output-sanitiser / safe-sink between source and sink suppresses the finding.
_XSS_GUARD_RE = re.compile(
    r"(?i:dompurify|\.sanitize\s*\(|sanitiz|textcontent|innertext|createtextnode"
    r"|escape[_-]?html|\bencodehtml\b|\bhtmlescape\b|\.\s*text\s*\()"
)


@dataclass(frozen=True)
class XssSink:
    """One DOM-XSS sink fed an attacker-influenced value with no visible sanitiser, read statically."""
    sink: str       # "innerHTML=" | "insertAdjacentHTML" | "document.write" | ".html()" | ".append()"
    source: str     # the tainted source, e.g. "location.hash"
    snippet: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.sink, self.source, self.snippet)


def _xss_sink_label(match: re.Match[str]) -> str:
    if match.group("html"):
        return f"{match.group('html')}="
    if match.group("insert"):
        return "insertAdjacentHTML"
    if match.group("write"):
        return "document.write"
    if match.group("jqins"):
        return f".{match.group('jqins')}()"
    return ".html()"


def _xss_value(code: str, match: re.Match[str]) -> tuple[str, int]:
    """The value a DOM-XSS sink receives and the index just past it (for snippet bounds)."""
    if match.group("html"):                                  # an assignment: read to the statement end
        start = match.end()
        end = _skip(code, start, ";\n")
        return code[start:min(end, start + _MAX_VALUE)].strip(), end
    args = _arguments(code, match.end())                     # a call: pick the argument that is the HTML
    value = (args[1] if match.group("insert") and len(args) > 1 else args[0] if args else "")
    return value.strip(), _skip(code, match.end(), ")")


def find_dom_xss_sinks(code: str) -> list[XssSink]:
    """Every DOM-XSS sink in *code* fed an attacker-influenced value with no visible sanitiser."""
    out: list[XssSink] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _XSS_SINK_RE.finditer(code):
        value, stop = _xss_value(code, match)
        if not value:
            continue
        source = _tainted_source(value, code, match.start())
        if not source:
            continue
        vicinity = code[max(0, match.start() - _MAX_LOOKBACK):match.start()] + value
        if _XSS_GUARD_RE.search(vicinity):
            continue
        sink = XssSink(_xss_sink_label(match), source, _snippet(code, match.start(), stop + 1))
        if sink.key not in seen:
            seen.add(sink.key)
            out.append(sink)
    return out


# ---------------------------------------------------------------------------
# Framework template HTML binding (Angular [innerHTML] / Vue v-html)
# ---------------------------------------------------------------------------
#
# Single-page-app frameworks escape text bindings by default, but expose one escape hatch each that
# writes raw HTML: Angular's ``[innerHTML]`` (canonical form ``bind-innerHTML``) and Vue's ``v-html``.
# When the bound expression carries an attacker-influenced value this is the framework-template form of
# DOM-XSS (CWE-79; client-side template injection sinks, CWE-1336). This reads the binding straight out
# of the site's own templates/scripts — a static companion to the browser-driven ``dom_xss``/``csti``
# passes — and, like the sinks above, stays low-FP: it fires only when the expression *explicitly*
# references a tainted source (a URL member, ``document.referrer``/``window.name``, a router query/param
# accessor) and no visible sanitiser sits between.
#
# A nuance worth stating in the lead: Angular runs ``[innerHTML]`` values through its built-in HTML
# sanitiser automatically, so the dangerous Angular shape is one that *defeats* that sanitiser with a
# ``DomSanitizer.bypassSecurityTrust…`` call — recorded here on the ``bypass`` flag. Vue's ``v-html`` has
# no such protection, so a tainted expression is directly exploitable.

# An Angular ``[innerHTML]``/``bind-innerHTML`` or Vue ``v-html`` binding, capturing the quoted
# expression. The quote char is back-referenced so the value ends at its matching quote; ``.`` excludes
# newlines so a binding stays within its own attribute. ``innerHTML`` is matched case-insensitively
# because HTML attribute names are case-insensitive once parsed.
_FRAMEWORK_HTML_SINK_RE = re.compile(
    r"(?P<ng>\[\s*innerHTML\s*\]|bind-innerHTML)\s*=\s*(?P<ngq>[\"'])(?P<ngexpr>[^\n]*?)(?P=ngq)"
    r"|(?P<vue>v-html)\s*=\s*(?P<vueq>[\"'])(?P<vueexpr>[^\n]*?)(?P=vueq)",
    re.IGNORECASE,
)

# A tainted source *inside a template expression*. Reuses the URL sources from ``_URL_SOURCE_RE`` (whose
# accessors read the same whether in plain JS or a bound expression) and adds the framework router
# accessors that carry URL-derived input into a component (Angular ``ActivatedRoute`` query/param maps,
# Vue Router's ``$route`` members).
_TEMPLATE_TAINT_RE = re.compile(
    r"(?<![\w$.])(?:window\.|self\.|top\.|parent\.|document\.)?location\s*\.\s*(?P<loc>hash|search|href|pathname)"
    r"|(?<![\w$.])document\s*\.\s*(?P<doc>URL|documentURI|referrer)"
    r"|(?<![\w$.])window\s*\.\s*(?P<name>name)\b"
    r"|(?P<usp>new\s+URLSearchParams\s*\()"
    r"|\.\s*searchParams\s*\.\s*get\s*\("
    r"|\.\s*(?P<ngroute>queryParamMap|queryParams|paramMap)\b"
    r"|\$route\s*\.\s*(?P<vueroute>query|params|hash|fullPath)\b"
)

# A real output sanitiser / safe transform in the expression suppresses the finding. Deliberately NOT a
# bare ``sanitiz`` fragment: Angular's ``DomSanitizer`` class name contains "Sanitiz" yet the dangerous
# ``bypassSecurityTrust…`` method *disables* sanitising, so a method-call shape (``sanitize(``) and the
# common library names are required instead.
_FRAMEWORK_HTML_GUARD_RE = re.compile(
    r"(?i:dompurify|\bpurify\b|\.sanitize\s*\(|escape[_-]?html|\bencodehtml\b|\bhtmlescape\b"
    r"|\|\s*sanitize\b)")

# An Angular call that turns off the built-in sanitiser for a value — the opposite of a guard.
_BYPASS_RE = re.compile(r"(?<![\w$])bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)?\s*\(")


@dataclass(frozen=True)
class FrameworkHtmlSink:
    """One Angular ``[innerHTML]`` / Vue ``v-html`` binding fed an attacker-influenced source, read statically."""
    framework: str  # "Angular" | "Vue"
    sink: str       # "[innerHTML]" | "v-html"
    source: str     # the tainted source label, e.g. "location.hash" | "route.queryParams"
    bypass: bool    # an Angular bypassSecurityTrust… call disables the built-in sanitiser for this value
    snippet: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.sink, self.source, self.snippet)


def _template_taint(expr: str) -> str:
    """A readable label for the first tainted source in a bound expression *expr*, or ''."""
    match = _TEMPLATE_TAINT_RE.search(expr)
    if not match:
        return ""
    if match.group("loc"):
        return f"location.{match.group('loc')}"
    if match.group("doc"):
        return f"document.{match.group('doc')}"
    if match.group("name"):
        return "window.name"
    if match.group("usp"):
        return "URLSearchParams"
    if match.group("ngroute"):
        return f"route.{match.group('ngroute')}"
    if match.group("vueroute"):
        return f"$route.{match.group('vueroute')}"
    return "location.searchParams"


def find_framework_html_sinks(code: str) -> list[FrameworkHtmlSink]:
    """Every Angular ``[innerHTML]`` / Vue ``v-html`` binding in *code* fed an explicit tainted source.

    Low-FP by design: fires only when the bound expression references a recognised attacker-influenced
    source and shows no visible sanitiser. The Angular built-in sanitiser is noted as bypassed when a
    ``bypassSecurityTrust…`` call appears in the expression.
    """
    out: list[FrameworkHtmlSink] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _FRAMEWORK_HTML_SINK_RE.finditer(code):
        if match.group("ng") is not None:
            framework, sink, expr = "Angular", "[innerHTML]", match.group("ngexpr")
        else:
            framework, sink, expr = "Vue", "v-html", match.group("vueexpr")
        source = _template_taint(expr)
        if not source:
            continue
        if _FRAMEWORK_HTML_GUARD_RE.search(expr):
            continue
        bypass = bool(_BYPASS_RE.search(expr))
        found = FrameworkHtmlSink(framework, sink, source, bypass,
                                  _snippet(code, match.start(), match.end()))
        if found.key not in seen:
            seen.add(found.key)
            out.append(found)
    return out


# ---------------------------------------------------------------------------
# DOM code injection (static source → code-execution sink)
# ---------------------------------------------------------------------------
#
# Distinct from DOM-XSS (CWE-79): these sinks run their argument as *code*, not markup, so a tainted
# value yields arbitrary script execution (CWE-95 code injection). ``eval(…)`` and ``new Function(…)``
# compile and run their argument; ``setTimeout``/``setInterval`` do too, but only when the first argument
# is a *string* (the normal function-callback form is safe). The timer sinks are therefore flagged only
# when the first argument is not an inline function/arrow, so an ordinary ``setTimeout(fn, 100)`` — or
# ``setTimeout(() => f(location.hash), 100)`` — is never flagged.

_CODE_SINK_RE = re.compile(
    r"(?<![\w$.])(?:window\s*\.|self\s*\.|globalThis\s*\.)?(?P<eval>eval)\s*\("
    r"|(?<![\w$.])new\s+(?:window\s*\.|self\s*\.|globalThis\s*\.)?(?P<func>Function)\s*\("
    r"|(?<![\w$.])(?:window\s*\.|self\s*\.|globalThis\s*\.)?(?P<timer>setTimeout|setInterval)\s*\("
)

# A timer argument that is an inline function (arrow or ``function`` expression) is a real callback, not
# a string of code — the safe, normal usage, never flagged.
_FUNCTION_ARG_RE = re.compile(
    r"^\s*(?:async\s+)?(?:function\b|(?:\([^()]{0,200}\)|[A-Za-z_$][\w$]*)\s*=>)")

# A visible validation (an allowlist / explicit validator) or a switch to the safe ``JSON.parse``
# alternative suppresses the finding. Deliberately narrow — unlike HTML sinks, string-munging such as
# ``.replace('#','')`` does not neutralise ``eval`` and must not be mistaken for a guard.
_CODE_GUARD_RE = re.compile(
    r"(?i:whitelist|allowlist|allow_list|is_?valid)|\bJSON\s*\.\s*parse\s*\(")


@dataclass(frozen=True)
class CodeSink:
    """One code-execution sink fed an attacker-influenced value with no visible validation, read statically."""
    sink: str       # "eval" | "new Function" | "setTimeout" | "setInterval"
    source: str     # the tainted source, e.g. "location.hash"
    snippet: str

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.sink, self.source, self.snippet)


def _code_sink_label(match: re.Match[str]) -> str:
    if match.group("eval"):
        return "eval"
    if match.group("func"):
        return "new Function"
    return match.group("timer")


def find_code_injection_sinks(code: str) -> list[CodeSink]:
    """Every eval/Function/string-timer sink in *code* fed an attacker-influenced value, not visibly validated."""
    out: list[CodeSink] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _CODE_SINK_RE.finditer(code):
        args = _arguments(code, match.end())
        if not args:
            continue
        # eval / timer run the FIRST argument; new Function(argNames…, body) runs its LAST argument.
        value = (args[-1] if match.group("func") else args[0]).strip()
        if not value:
            continue
        if match.group("timer") and _FUNCTION_ARG_RE.match(value):
            continue                                   # a real callback, not a string of code
        source = _tainted_source(value, code, match.start())
        if not source:
            continue
        vicinity = code[max(0, match.start() - _MAX_LOOKBACK):match.start()] + value
        if _CODE_GUARD_RE.search(vicinity):
            continue
        stop = _skip(code, match.end(), ")")
        sink = CodeSink(_code_sink_label(match), source, _snippet(code, match.start(), stop + 1))
        if sink.key not in seen:
            seen.add(sink.key)
            out.append(sink)
    return out


# ---------------------------------------------------------------------------
# document.domain write (same-origin relaxation)
# ---------------------------------------------------------------------------
#
# Assigning ``document.domain`` deliberately loosens the same-origin policy so sibling subdomains can
# script each other. It is a legacy cross-frame trick (browsers are phasing it out): once set, *any* page
# on the shared parent domain — including one an attacker controls on a different subdomain — can reach
# into this page, read its DOM and drive its session (CWE-1385 / CWE-346). Flagged only on an explicit
# write, never on a read (``if (document.domain === …)``), so it is low-FP by construction.

_DOCUMENT_DOMAIN_RE = re.compile(r"(?<![\w$.])document\s*\.\s*domain\s*=(?![=>])")


@dataclass(frozen=True)
class DomainWrite:
    """One explicit ``document.domain = …`` assignment, read statically (same-origin relaxation)."""
    value: str      # the assigned value, normalised and capped
    snippet: str

    @property
    def key(self) -> str:
        return self.snippet


def find_document_domain_writes(code: str) -> list[DomainWrite]:
    """Every explicit ``document.domain = …`` write in *code* (a same-origin relaxation)."""
    out: list[DomainWrite] = []
    seen: set[str] = set()
    for match in _DOCUMENT_DOMAIN_RE.finditer(code):
        start = match.end()
        end = _skip(code, start, ";\n")
        value = re.sub(r"\s+", " ", code[start:min(end, start + _MAX_VALUE)]).strip()
        write = DomainWrite(value, _snippet(code, match.start(), end + 1))
        if write.key not in seen:
            seen.add(write.key)
            out.append(write)
    return out


# ---------------------------------------------------------------------------
# Sensitive data written to Web Storage
# ---------------------------------------------------------------------------
#
# A token, JWT or API key kept in localStorage/sessionStorage is readable by any JavaScript on the
# origin, so a single XSS exfiltrates it; localStorage also survives a browser restart on a shared
# machine. This reads the *write* out of the site's own code (never the value) and flags only a
# security-sensitive key name, so an ordinary UI preference (`theme`, `locale`) is left alone.

_STORAGE_SETITEM_RE = re.compile(
    r"(?<![\w$.])(?P<store>local|session)Storage\s*\.\s*setItem\s*\(\s*(['\"])(?P<key>[^'\"]{1,80})\2")
_STORAGE_INDEX_RE = re.compile(
    r"(?<![\w$.])(?P<store>local|session)Storage\s*\[\s*(['\"])(?P<key>[^'\"]{1,80})\2\s*\]\s*=(?![=>])")
_STORAGE_PROP_RE = re.compile(
    r"(?<![\w$.])(?P<store>local|session)Storage\s*\.\s*(?P<key>[A-Za-z_$][\w$]{0,80})\s*=(?![=>])")

# Key names that denote a credential/session secret (not an ordinary UI preference).
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:access[._-]?token|refresh[._-]?token|id[._-]?token|auth[._-]?token|"
    r"\btoken\b|\bjwt\b|bearer|session[._-]?id|\bsid\b|api[._-]?key|apikey|"
    r"\bsecret\b|password|passwd|credential|\bauth\b)")


@dataclass(frozen=True)
class StorageWrite:
    """One write of a security-sensitive key to Web Storage, read statically (the value is never read)."""
    store: str      # "localStorage" | "sessionStorage"
    key: str        # the key name written
    snippet: str

    @property
    def dedup(self) -> tuple[str, str]:
        return (self.store, self.key)


def find_sensitive_storage_writes(code: str) -> list[StorageWrite]:
    """Every write of a sensitive key (token/jwt/apikey/…) to local/sessionStorage in *code*."""
    out: list[StorageWrite] = []
    seen: set[tuple[str, str]] = set()
    for pattern in (_STORAGE_SETITEM_RE, _STORAGE_INDEX_RE, _STORAGE_PROP_RE):
        for match in pattern.finditer(code):
            key = match.group("key")
            if not _SENSITIVE_KEY_RE.search(key):
                continue
            write = StorageWrite(f"{match.group('store')}Storage", key,
                                 _snippet(code, match.start(), match.end()))
            if write.dedup not in seen:
                seen.add(write.dedup)
                out.append(write)
    return out


# ---------------------------------------------------------------------------
# postMessage origin check
# ---------------------------------------------------------------------------

# A "message" listener registration. Only ``window``-ish objects receive "message", so the event name
# alone is enough — no DOM element gets one.
_MESSAGE_LISTENER_RE = re.compile(r"(?<![\w$])addEventListener\s*\(\s*(['\"])message\1\s*,")
_ONMESSAGE_RE = re.compile(r"(?<![\w$.])(?:window|self|globalThis)\s*\.\s*onmessage\s*=(?![=>])")

_ARROW_HEAD_RE = re.compile(r"^\s*(?:async\s+)?(?:\(([^()]{0,200})\)|([A-Za-z_$][\w$]*))\s*=>")
_FUNCTION_HEAD_RE = re.compile(r"^\s*(?:async\s+)?function\b[^(]{0,80}\(([^()]{0,200})\)")
_IDENT_RE = re.compile(r"^\s*([A-Za-z_$][\w$]*)\s*$")


@dataclass(frozen=True)
class MessageHandler:
    """One window ``message`` handler that acts on ``event.data`` without checking ``event.origin``."""
    registration: str   # "addEventListener" | "onmessage"
    param: str          # the event parameter name (or a destructured form)
    snippet: str        # the handler construct itself, normalised (whitespace collapsed, capped)

    @property
    def key(self) -> tuple[str, str]:
        return (self.registration, self.snippet)


def _handler_expr(code: str, after: int) -> str:
    """The handler expression of an ``addEventListener("message", …)`` call, from index *after* the comma."""
    start = _blank(code, after)
    end = _skip(code, start, ",)")           # stop at the options arg or the closing paren
    return code[start:min(end, start + _MAX_HANDLER)].strip()


def _param_names(param_text: str) -> set[str]:
    """The identifiers an event parameter binds — a plain name, or the keys of a ``{data, origin}`` pattern."""
    param_text = param_text.strip()
    if param_text.startswith("{"):
        return set(re.findall(r"[A-Za-z_$][\w$]*", param_text))
    first = param_text.split(",")[0].strip().lstrip(".")   # ignore a rest/other params
    name = re.match(r"[A-Za-z_$][\w$]*", first)
    return {name.group(0)} if name else set()


def _function_body(expr: str) -> tuple[str, str] | None:
    """(param_text, body) for an inline function/arrow *expr*, or None when it is not one."""
    arrow = _ARROW_HEAD_RE.match(expr)
    if arrow:
        param = arrow.group(1) or arrow.group(2) or ""
        rest = expr[arrow.end():]
        start = _blank(rest, 0)
        body = rest[start + 1:_skip(rest, start + 1, "")] if start < len(rest) and rest[start] == "{" else rest
        return param, body
    func = _FUNCTION_HEAD_RE.match(expr)
    if func:
        brace = expr.find("{", func.end())
        if brace >= 0:
            return func.group(1), expr[brace + 1:_skip(expr, brace + 1, "")]
    return None


def _resolve_named_handler(code: str, name: str) -> tuple[str, str] | None:
    """Find the definition of a handler referenced by *name* and return its (param, body)."""
    patterns = (
        rf"(?<![\w$.])function\s+{re.escape(name)}\s*\(([^()]{{0,200}})\)",
        rf"(?<![\w$.]){re.escape(name)}\s*=\s*(?:async\s+)?function\b[^(]{{0,80}}\(([^()]{{0,200}})\)",
        rf"(?<![\w$.]){re.escape(name)}\s*=\s*(?:async\s+)?(?:\(([^()]{{0,200}})\)|([A-Za-z_$][\w$]*))\s*=>",
    )
    for i, pattern in enumerate(patterns):
        found = re.search(pattern, code)
        if not found:
            continue
        param = found.group(1) or (found.group(2) if found.lastindex and found.lastindex >= 2 else "") or ""
        tail = code[found.end():found.end() + _MAX_HANDLER]
        if i == 2 and not tail.lstrip().startswith("{"):     # concise arrow body: one expression
            return param, tail[:_skip(tail, 0, ";\n")]
        brace = tail.find("{")
        if brace >= 0:
            return param, tail[brace + 1:_skip(tail, brace + 1, "")]
    return None


def _unsafe_handler(param: str, body: str) -> bool:
    """True when the handler acts on ``event.data`` but never references ``event.origin``."""
    names = _param_names(param)
    if not names:
        return False
    destructured = "{" in param
    if destructured:
        uses_data = "data" in names
        checks_origin = "origin" in names
    else:
        name = next(iter(names))
        word = re.escape(name)
        uses_data = bool(re.search(rf"(?<![\w$.]){word}\s*(?:\.\s*data\b|\[\s*['\"]data['\"]\s*\])", body))
        checks_origin = bool(re.search(rf"(?<![\w$.]){word}\s*(?:\.\s*origin\b|\[\s*['\"]origin['\"]\s*\])", body))
    return uses_data and not checks_origin


def find_unsafe_message_handlers(code: str) -> list[MessageHandler]:
    """Every ``message`` handler in *code* that uses ``event.data`` without checking ``event.origin``."""
    out: list[MessageHandler] = []
    seen: set[tuple[str, str]] = set()

    def consider(registration: str, expr: str, start: int, stop: int) -> None:
        parts = _function_body(expr)
        if parts is None:
            ident = _IDENT_RE.match(expr)
            if not ident:
                return
            parts = _resolve_named_handler(code, ident.group(1))
            if parts is None:
                return
        param, body = parts
        if not _unsafe_handler(param, body):
            return
        handler = MessageHandler(registration, param.strip() or "event", _snippet(code, start, stop))
        if handler.key not in seen:
            seen.add(handler.key)
            out.append(handler)

    for match in _MESSAGE_LISTENER_RE.finditer(code):
        close = _skip(code, match.end(), ")")
        consider("addEventListener", _handler_expr(code, match.end()), match.start(), close + 1)
    for match in _ONMESSAGE_RE.finditer(code):
        start = match.end()
        stop = _skip(code, start, ";\n")
        consider("onmessage", code[_blank(code, start):stop].strip(), match.start(), stop)
    return out
