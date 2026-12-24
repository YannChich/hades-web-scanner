"""
js_endpoints — the API calls and routes written in the target's own JavaScript.

A single-page application has few links to crawl: the requests it can make are in its code. This module
reads them from the bundles, from the original files recovered through source maps, and from inline
scripts, without running anything. It understands the forms real bundles contain:

* a URL cut into pieces, as written (`` `/users/${id}` ``) or as compilers rewrite it
  (``"/users/".concat(e)``, ``"/users/" + e``) — each unknown piece becomes a ``{placeholder}``;
* the HTTP method, from the function name (``api.post(…)``) or the options (``{method: "PUT"}``);
* parameters passed as an object (``{params: {q: e, page: 1}}``) or through ``new URLSearchParams(…)``;
* the names of the fields a request sends in its body, whether the object is written in the call or in a
  variable just above it. They are reported, never sent.

``ScanEngine.get_js_endpoints`` caches the result for the modules that report it (``js_recon``) and for
those that test the parameters found (see ``urls_to_test``).
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse

from loguru import logger

from scanner.crawler import is_disallowed
from scanner.domains import same_site

if TYPE_CHECKING:
    from scanner.engine import ScanEngine

MAX_ENDPOINTS = 500
MAX_TESTABLE_URLS = 25

_MAX_ARGS = 2000        # how far to read the arguments of one call
_MAX_LOOKBACK = 1500    # how far above a call to look for the variable it sends
_MAX_FIELDS = 40        # field names kept per request
_UNKNOWN = "?"          # the call sets its method in a way the code doesn't tell

_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_VERBS = "get|post|put|patch|delete|head"
# The start of a call that sends a request. `.get("/x")` on any object is accepted because minified
# clients have arbitrary names; those only count when their argument is a path (see _calls).
_CALL_RE = re.compile(
    rf"(?<![\w$.])(?P<fetch>(?:window\.|self\.|globalThis\.)?fetch|axios|ky|\$fetch|useFetch)\s*\("
    rf"|(?P<client>\baxios|\bky|\$|\bjQuery)\.(?P<verb>{_VERBS}|getJSON|request|ajax)\s{{0,9}}(?:<[^<>()]{{0,80}}>\s{{0,9}})?\("
    rf"|\.(?P<method>{_VERBS})\s{{0,9}}(?:<[^<>()]{{0,80}}>\s{{0,9}})?\("
    rf"|\.open\s*\(\s*[\"'](?P<xhr>{_VERBS}|options)[\"']\s*,", re.IGNORECASE)
_ROUTE_RE = re.compile(r"""\bpath\s{0,9}[:=]\s{0,9}(?:\{\s{0,9})?(["'`])(/[\w\-./:*?()]{1,120})\1""")
_BASE_URL_RE = re.compile(r"""\bbaseURL\s*[:=]\s*(["'`])(/[\w\-./]{1,80})\1""")
_KEY_RE = re.compile(r"""(?<![\w$.])["']?(?:method|type)["']?\s*:\s*(?:["'`](\w+)["'`])?""")
_URL_KEY_RE = re.compile(r"""(?<![\w$.])["']?url["']?\s*:\s*""")
_PARAMS_KEY_RE = re.compile(r"""(?<![\w$.])["']?params["']?\s*:\s*(?=\{)""")
_KEY_RE = re.compile(r"""(?:["']([\w\-.\[\]]{1,60})["']|([A-Za-z_$][\w$]{0,59}))\s*(?=[:,}]|$)""")

# What turns an object into a request body: only what is inside matters here.
_ENCODER_RE = re.compile(r"(?:JSON\.stringify|new\s+URLSearchParams|[\w$]+\.(?:stringify|param))\s*\(")
_COLLECTOR_RE = re.compile(r"new\s+(?:FormData|URLSearchParams)\b")
_NAME_RE = re.compile(r"[A-Za-z_$][\w$]*\Z")
# Options of ky-like clients: `client.post(url, {json: …})`, where axios takes the body itself.
_CLIENT_OPTIONS = frozenset({"json", "body", "headers", "params", "searchParams", "timeout", "signal", "retry",
                             "credentials", "hooks", "prefixUrl", "cache", "mode", "throwHttpErrors"})
BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# A bare string that looks like an endpoint even when no call around it is recognised.
_LITERAL_RE = re.compile(
    r"""(["'`])(/(?:api|v\d+|rest|graphql|gql|admin|internal|private|auth|oauth|login|"""
    r"""logout|user|users|account|accounts|profile|upload|download|export|import|"""
    r"""payment|billing|webhook|callback|debug|config|settings|token)"""
    r"""[A-Za-z0-9_\-/.]{0,80})(?:\?[^"'`\s]{0,200})?\1""")
_ASSET_RE = re.compile(r"\.(?:m?js|css|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|mp[34]|webm|wasm)$",
                       re.IGNORECASE)
_PATH_RE = re.compile(r"[\w\-./~%:@!$'()*+,;={}]+\Z")

# Requests that would change something even as a GET: reported, never sent.
_DESTRUCTIVE_RE = re.compile(
    r"(?:log|sign)[-_]?(?:out|off)|delete|remove|destroy|revoke|unsubscribe|cancel|reset|purge|wipe|disable",
    re.IGNORECASE)


@dataclass(frozen=True)
class Endpoint:
    """One request the code can make, or one path it mentions."""
    path: str                       # with {placeholders}; a full URL when it is on another host of the site
    method: str = ""                # "" when only the path is known, "?" when set by a variable
    params: tuple[str, ...] = ()
    source: str = ""                # where it was read
    page: str = ""                  # the page that runs the code (relative URLs start there)
    route: bool = False             # a client-side route, i.e. a screen of the application
    body: tuple[str, ...] = ()      # fields sent in the body; "user.email" and "items[].id" when nested

    @property
    def key(self) -> str:
        """The path without its placeholder names, which minification changes."""
        return re.sub(r"\{[^}]*\}|:\w+", "{}", self.path).rstrip("/") or "/"

    def __str__(self) -> str:
        query = f"?{'&'.join(self.params)}" if self.params else ""
        text = f"{self.method} {self.path}{query}" if self.method.strip(_UNKNOWN) else self.path + query
        return f"{text} {{{', '.join(self.body)}}}" if self.body else text


@dataclass(frozen=True)
class GraphQLOperation:
    """One GraphQL operation the site's code defines or sends — reported, never executed."""
    operation: str                  # "query" | "mutation" | "subscription"
    name: str = ""                  # operation name, "" when anonymous
    fields: tuple[str, ...] = ()    # root selection fields (the resolvers it calls)
    variables: tuple[str, ...] = () # the $variables it declares or the client sends
    source: str = ""                # where it was read
    page: str = ""                  # the page that runs the code

    @property
    def mutation(self) -> bool:
        return self.operation == "mutation"

    @property
    def key(self) -> tuple[str, str, tuple[str, ...]]:
        """Identity for de-duplication: a minifier changes neither the operation nor its fields."""
        return (self.operation, self.name, self.fields)

    def __str__(self) -> str:
        head = f"{self.operation} {self.name}".strip()
        args = f"({', '.join('$' + v for v in self.variables)})" if self.variables else ""
        body = f" {{ {', '.join(self.fields)} }}" if self.fields else ""
        return f"{head}{args}{body}"


# ---------------------------------------------------------------------------
# Reading expressions
# ---------------------------------------------------------------------------

def _string_end(code: str, start: int) -> int:
    """Index just after the string literal starting at *start*, or -1 when it never closes."""
    delimiter, i = code[start], start + 1
    while i < len(code):
        char = code[i]
        if char == "\\":
            i += 2
            continue
        if char == delimiter:
            return i + 1
        if char == "\n" and delimiter != "`":
            return -1
        if delimiter == "`" and code.startswith("${", i):
            i = _skip(code, i + 2, "}") + 1
            continue
        i += 1
    return -1


def _comment_end(code: str, start: int) -> int:
    """Index just after the comment starting at *start*, or *start* when there is none."""
    if code.startswith("//", start):
        end = code.find("\n", start)
        return end + 1 if end >= 0 else len(code)
    if code.startswith("/*", start):
        end = code.find("*/", start + 2)
        return end + 2 if end >= 0 else len(code)
    return start


def _blank(code: str, start: int) -> int:
    """Index of the first character from *start* that is neither white space nor in a comment."""
    while start < len(code):
        end = start + 1 if code[start].isspace() else _comment_end(code, start)
        if end == start:
            break
        start = end
    return start


def _skip(code: str, start: int, stops: str) -> int:
    """Index of the first character of *stops* outside any nested bracket, string or comment (or the end)."""
    depth, i = 0, start
    while i < len(code):
        char = code[i]
        if depth == 0 and char in stops:
            return i
        if char in "\"'`":
            end = _string_end(code, i)
            if end < 0:
                return len(code)
            i = end
            continue
        if char == "/" and (end := _comment_end(code, i)) > i:
            i = end
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return i
        i += 1
    return len(code)


def _placeholder(expression: str) -> str:
    """A readable name for an unknown piece of URL: ``encodeURIComponent(user.id)`` → ``{id}``. A query string
    built on the spot (``new URLSearchParams({q: e})``) gives its parameters instead."""
    expression = re.sub(r"\.toString\(\)\s*\Z", "", expression.strip())
    if (built := re.match(r"new\s+URLSearchParams\s*\(\s*(?=\{)", expression)):
        return "&".join(f"{name}={{}}" for name, _ in _object_items(expression[built.end():]))
    names = re.findall(r"[A-Za-z_$][\w$]*", expression)
    return "{" + (names[-1] if names else "") + "}"


def _literal(text: str) -> str:
    """The value of a string literal, with ``${…}`` pieces turned into placeholders."""
    body = text[1:-1]
    if text[0] == "`":
        out, i = [], 0
        while (start := body.find("${", i)) >= 0:
            end = _skip(body, start + 2, "}")
            out += [body[i:start], _placeholder(body[start + 2:end])]
            i = end + 1
        body = "".join([*out, body[i:]])
    return body.replace("\\/", "/").replace("\\u002F", "/").replace("\\u0026", "&")


def _expression(code: str) -> str:
    """The URL a JavaScript expression builds, or '' when it holds no string."""
    out: list[str] = []
    i = 0
    while i < len(code):
        i += len(code[i:]) - len(code[i:].lstrip())
        if i >= len(code):
            break
        if code[i] in "\"'`":
            end = _string_end(code, i)
            if end < 0:
                return ""
            out.append(_literal(code[i:end]))
            i = end
            while (found := re.match(r"\s*\.concat\(", code[i:])):
                i += found.end()
                while i < len(code) and code[i] != ")":
                    end = _skip(code, i, ",")
                    out.append(_operand(code[i:end]))
                    i = end + 1 if end < len(code) and code[end] == "," else end
                i += 1
        else:                                   # something computed: only its place in the URL is known
            end = _skip(code, i, "+")
            if not out and end >= len(code):
                return ""
            out.append(_placeholder(code[i:end]))
            i = end
        rest = re.match(r"\s*\+", code[i:])
        if not rest:
            break
        i += rest.end()
    return "".join(out)


def _operand(code: str) -> str:
    return _expression(code) or _placeholder(code)


def _object_items(code: str) -> list[tuple[str, str]]:
    """Top-level (key, value) pairs of the object literal starting *code*; dynamic and spread keys are left
    out. The value of a shorthand property (``{q}``) is its own name."""
    items: list[tuple[str, str]] = []
    i = 1
    while (i := _blank(code, i)) < len(code) and code[i] != "}":
        found = _KEY_RE.match(code, i)
        end = _skip(code, i, ",}")
        if found:
            name = found[1] or found[2]
            items.append((name, code[found.end() + 1:end].strip() if code[found.end():end] else name))
        i = end
        if i < len(code) and code[i] == ",":
            i += 1
        elif i < len(code) and code[i] != "}":
            break
    return items


def _arguments(code: str, start: int) -> list[str]:
    """The arguments of the call whose opening bracket is just before *start*."""
    window = code[start:start + _MAX_ARGS]
    args: list[str] = []
    i = 0
    while i < len(window) and len(args) < 4:
        end = _skip(window, i, ",)")
        args.append(window[_blank(window, i):end].strip())
        if end >= len(window) or window[end] != ",":
            break
        i = end + 1
    return args


# ---------------------------------------------------------------------------
# Recognising requests
# ---------------------------------------------------------------------------

def _stated_method(options: str, default: str) -> str:
    """The method given by the options of a call; *options* that can't be read make it unknown."""
    if not options:
        return default
    if not options.startswith("{"):
        return _UNKNOWN
    items = dict(_object_items(options))
    stated = items.get("method", items.get("type"))
    if stated is not None:
        method = stated[1:-1].upper() if stated[:1] in ("'", '"', "`") else ""
        return method if method in _METHODS else _UNKNOWN
    return _UNKNOWN if "..." in options else default


def _variable(code: str, name: str, before: int) -> str:
    """The code from the value last given to *name* down to the index *before*.

    Minified code reuses one-letter names everywhere, so '' is returned unless the assignment is
    in the scope of the call and no function in between takes a parameter of that name."""
    window = code[max(0, before - _MAX_LOOKBACK):before]
    word = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
    assignments = list(re.finditer(rf"{word}\s{{0,9}}(?::[^=;{{}}()]{{1,80}})?=(?![=>])\s{{0,9}}", window))
    if not assignments:
        return ""
    between = window[assignments[-1].end():]
    if _skip(between, 0, "") < len(between) or re.search(rf"{word}(?:\s*=>|[^(){{}}]{{0,80}}\)\s*(?:=>|\{{))", between):
        return ""
    return between


def _fields(value: str, code: str, before: int, depth: int = 0) -> list[str]:
    """Names of the fields in the body (or parameters) *value*, used at the index *before* of *code*."""
    value = value[_blank(value, 0):]
    if depth > 3 or not value:
        return []
    if (encoder := _ENCODER_RE.match(value)):
        return _fields(_arguments(value, encoder.end())[0], code, before, depth + 1)
    if value.startswith("{"):
        names: list[str] = []
        for key, inner in _object_items(value):
            many = "[]" if re.match(r"\[\s*\{", inner) else ""
            nested = inner[inner.index("{"):] if many else inner
            below = _fields(nested, code, before, depth + 1) if nested.startswith("{") else []
            names += [f"{key}{many}.{name}" for name in below] or [key]
        return names
    if value[0] in "\"'`":                          # "a=" + e + "&b=" + t
        text = _expression(value).lstrip("?")
        return [name for name, _ in parse_qsl(text, keep_blank_values=True)
                if "=" in text and re.fullmatch(r"[\w\-.\[\]]+", name)]
    if _NAME_RE.match(value):
        assigned = _variable(code, value, before)
        if not assigned:
            return []
        names = [] if _NAME_RE.match(assigned) else _fields(assigned, code, before, depth + 1)
        name = re.escape(value)
        if _COLLECTOR_RE.match(assigned):           # form.append("file", e)
            names += re.findall(rf"""(?<![\w$.]){name}\.(?:append|set)\(\s*["'`]([\w\-.\[\]]{{1,60}})["'`]""", assigned)
        elif names:                                 # payload.coupon = e
            names += re.findall(rf"(?<![\w$.]){name}\.([A-Za-z_$][\w$]{{0,59}})\s*=(?![=>])", assigned)
        return names
    return []


def _body(call: re.Match[str], args: list[str], options: str, code: str) -> list[str]:
    """Names of the fields sent in the body of *call*."""
    if call["xhr"]:                                 # x.open("POST", u); … x.send(body)
        after = code[call.end():call.end() + _MAX_LOOKBACK]
        sent = re.search(r"\.(?:send|open)\s*\(", after)
        if not sent or "open" in sent[0]:
            return []
        start = call.end() + sent.end()
        return _fields(_arguments(code, start)[0], code, start)
    second = args[1] if len(args) > 1 else ""
    items = dict(_object_items(options)) if options.startswith("{") else {}
    if (call["verb"] or call["method"] or "").lower() in ("post", "put", "patch"):
        ky_like = "json" in items and items.keys() <= _CLIENT_OPTIONS or bool(_ENCODER_RE.match(items.get("body", "")))
        if (call["client"] or "").lower() != "ky" and not ky_like:
            return _fields(second, code, call.start())
    for key in ("body", "data", "json"):
        if key in items:
            return _fields(items[key], code, call.start())
    return []


def _calls(code: str) -> Iterator[tuple[str, str, list[str], list[str], bool]]:
    """(url, method, parameter names, body fields, does baseURL apply?) for every request found in *code*."""
    for call in _CALL_RE.finditer(code):
        args = _arguments(code, call.end())
        first, second = args[0], args[1] if len(args) > 1 else ""
        verb = (call["verb"] or call["method"] or "").lower()
        client = (call["client"] or "").lower()
        jquery = client in ("$", "jquery")

        options = second
        if first.startswith("{") and (call["fetch"] or verb in ("request", "ajax")):
            options = first
            url = _expression(dict(_object_items(first)).get("url", ""))
        else:
            url = _expression(first)
        if not url:
            continue

        if call["xhr"]:
            method = call["xhr"].upper()
        elif verb == "getjson":
            method = "GET"
        elif verb in ("", "request", "ajax"):
            method = _stated_method(options, "GET")
        else:
            method = verb.upper()

        if call["method"] and not url.startswith("/") and "://" not in url:
            continue                            # map.get("key"): not a request
        given = dict(_object_items(options)) if options.startswith("{") else {}
        params = _fields(given.get("params") or given.get("searchParams", ""), code, call.start())
        if not params and jquery and method == "GET":
            params = _fields(given.get("data", "") if verb == "ajax" else second, code, call.start())
        # `/search?${query}`, where the query string was put together above.
        for name in re.findall(r"(?:\A|&)\{([\w$]+)\}(?=&|\Z)", url.partition("?")[2]):
            params += _fields(name, code, call.start())
        body = _body(call, args, options, code)[:_MAX_FIELDS] if method in BODY_METHODS else []
        based = not (call["fetch"] or "").lower().endswith("fetch") and not call["xhr"] and not jquery
        yield url, method, params, body, based


def extract(code: str, source: str = "", page: str = "") -> list[Endpoint]:
    """Every endpoint and route written in *code*. *page* is the page running it."""
    found: list[Endpoint] = []
    bases = {match[2].rstrip("/") for match in _BASE_URL_RE.finditer(code)}
    base = bases.pop() if len(bases) == 1 else ""       # several clients: no telling which one applies

    def add(url: str, method: str = "", params: list[str] | None = None, route: bool = False,
            body: list[str] | None = None) -> None:
        target, _, query = url.partition("#")[0].partition("?")
        path = _on_site(target, page)
        if not path or _ASSET_RE.search(path):
            return
        names = [name for name, _ in parse_qsl(query, keep_blank_values=True) if "{" not in name]
        found.append(Endpoint(path, method, tuple(dict.fromkeys(names + (params or []))), source, page, route,
                              tuple(dict.fromkeys(body or []))))

    for url, method, params, body, based in _calls(code):
        if based and base and url.startswith("/") and not url.startswith((base + "/", "//")):
            url = base + url
        add(url, method, params, body=body)
    for match in _ROUTE_RE.finditer(code):
        add(match[2].rstrip("*").rstrip("?"), route=True)
    called = {item.path for item in found}
    for match in _LITERAL_RE.finditer(code):
        if not base or base + match[2] not in called:       # already read, with its base URL
            add(match[0][1:-1])
    return found


# ---------------------------------------------------------------------------
# GraphQL operations written in the code
# ---------------------------------------------------------------------------
#
# A GraphQL client sends every operation to one URL (``/graphql``), so the REST-style endpoint reader
# above sees only that single path. The interesting shape is in the *document* the code carries: the
# operation kind (a ``mutation`` is the mass-assignment surface), its name, the root resolvers it calls
# and the ``$variables`` it passes. These are read the two ways a client writes them — a ``gql``/
# ``graphql`` tagged template, and a ``{query: "...", variables: {...}}`` request body — and reported,
# never sent. The parser is deliberately lightweight (no full GraphQL grammar): it tolerates minified
# and interpolated documents and errs toward reading less rather than inventing operations.

_GQL_TAG_RE = re.compile(r"(?<![\w$.])(?:gql|graphql)\s*`")
_GQL_KEYWORD_RE = re.compile(r"(?<![\w$.])(query|mutation|subscription)\b")
_GQL_NAME_RE = re.compile(r"[A-Za-z_]\w*")
_GQL_VAR_RE = re.compile(r"\$([A-Za-z_]\w*)")
_GQL_QUERY_KEY_RE = re.compile(r"""(?<![\w$.])["']?query["']?\s*:\s*(?=["'`])""")
_GQL_VARS_KEY_RE = re.compile(r"""(?<![\w$.])["']?variables["']?\s*:\s*(?=\{)""")
_MAX_GRAPHQL_OPS = 300


def _gql_string_end(doc: str, start: int) -> int:
    """Index just after a GraphQL string (block ``\"\"\"…\"\"\"`` or ``\"…\"``) starting at *start*."""
    if doc.startswith('"""', start):
        end = doc.find('"""', start + 3)
        return end + 3 if end >= 0 else len(doc)
    i = start + 1
    while i < len(doc):
        if doc[i] == "\\":
            i += 2
            continue
        if doc[i] == '"':
            return i + 1
        if doc[i] == "\n":
            return i
        i += 1
    return len(doc)


def _gql_match(doc: str, open_idx: int) -> int:
    """Index just after the bracket that closes the one at *open_idx*, ignoring GraphQL strings."""
    depth, i = 0, open_idx
    while i < len(doc):
        char = doc[i]
        if char == '"':
            i = _gql_string_end(doc, i)
            continue
        if char in "{([":
            depth += 1
        elif char in "})]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(doc)


def _gql_root_fields(body: str) -> list[str]:
    """Top-level field names of a selection set *body* (without its outer braces); fragments are skipped."""
    fields: list[str] = []
    i, n = 0, len(body)
    while i < n:
        char = body[i]
        if char == '"':
            i = _gql_string_end(body, i)
            continue
        if char in "{([":                               # a nested selection or an argument list
            i = _gql_match(body, i)
            continue
        if char == ".":                                 # ...Fragment  /  ... on Type
            while i < n and body[i] == ".":
                i += 1
            while i < n and body[i].isspace():
                i += 1
            found = _GQL_NAME_RE.match(body, i)
            if found and found.group(0) == "on":        # inline fragment: skip the keyword and the type
                i = found.end()
                while i < n and body[i].isspace():
                    i += 1
                found = _GQL_NAME_RE.match(body, i)
            if found:
                i = found.end()
            continue
        found = _GQL_NAME_RE.match(body, i)
        if not found:
            i += 1
            continue
        name, i = found.group(0), found.end()
        after = i
        while after < n and body[after].isspace():
            after += 1
        if after < n and body[after] == ":":            # alias: realname — keep the real field
            after += 1
            while after < n and body[after].isspace():
                after += 1
            aliased = _GQL_NAME_RE.match(body, after)
            if aliased:
                name, i = aliased.group(0), aliased.end()
        fields.append(name)
    return list(dict.fromkeys(fields))


def parse_graphql(doc: str) -> list[GraphQLOperation]:
    """Operations defined in a GraphQL *document* string. Fragment definitions and comments are ignored."""
    doc = re.sub(r"#[^\n]*", "", doc)
    ops: list[GraphQLOperation] = []
    keywords = list(_GQL_KEYWORD_RE.finditer(doc))
    if not keywords:                                    # a bare `{ … }` with no keyword is a query shorthand
        if doc.lstrip().startswith("{"):
            open_idx = doc.index("{")
            fields = _gql_root_fields(doc[open_idx + 1:_gql_match(doc, open_idx) - 1])
            if fields:
                ops.append(GraphQLOperation("query", "", tuple(fields)))
        return ops
    for match in keywords:
        operation = match.group(1)
        i = match.end()
        while i < len(doc) and doc[i].isspace():
            i += 1
        name = ""
        named = _GQL_NAME_RE.match(doc, i)
        if named and named.group(0) != "on":
            name, i = named.group(0), named.end()
        while i < len(doc) and doc[i].isspace():
            i += 1
        variables: tuple[str, ...] = ()
        if i < len(doc) and doc[i] == "(":              # variable definitions ($id: ID!, …)
            end = _gql_match(doc, i)
            variables = tuple(dict.fromkeys(_GQL_VAR_RE.findall(doc[i:end])))
            i = end
        while i < len(doc) and doc[i].isspace():
            i += 1
        while i < len(doc) and doc[i] == "@":           # operation directives
            directive = _GQL_NAME_RE.match(doc, i + 1)
            i = directive.end() if directive else i + 1
            while i < len(doc) and doc[i].isspace():
                i += 1
            if i < len(doc) and doc[i] == "(":
                i = _gql_match(doc, i)
                while i < len(doc) and doc[i].isspace():
                    i += 1
        if i >= len(doc) or doc[i] != "{":              # not an operation (e.g. a field literally named "query")
            continue
        body = doc[i + 1:_gql_match(doc, i) - 1]
        ops.append(GraphQLOperation(operation, name, tuple(_gql_root_fields(body)), variables))
    return ops


def extract_graphql_ops(code: str, source: str = "", page: str = "") -> list[GraphQLOperation]:
    """Every GraphQL operation written in *code*, from tagged templates and request bodies."""
    found: list[GraphQLOperation] = []

    def add(ops: list[GraphQLOperation], sent: tuple[str, ...] = ()) -> None:
        for op in ops:
            variables = tuple(dict.fromkeys(op.variables + sent))
            found.append(replace(op, variables=variables, source=source, page=page))

    for match in _GQL_TAG_RE.finditer(code):            # gql`…` / graphql`…`
        backtick = match.end() - 1
        add(parse_graphql(_literal(code[backtick:_gql_string_end_js(code, backtick)])))

    for match in _GQL_QUERY_KEY_RE.finditer(code):       # {query: "…", variables: {…}}
        start = _blank(code, match.end())
        end = _string_end(code, start)
        if end < 0:
            continue
        ops = parse_graphql(_literal(code[start:end]))
        if not ops:
            continue
        sent: tuple[str, ...] = ()
        same_object = code[end:_skip(code, end, "}")]   # the rest of the object that holds `query:`
        if (vars_at := _GQL_VARS_KEY_RE.search(same_object)):
            sent = tuple(name for name, _ in _object_items(same_object[vars_at.end():]) if "{" not in name)
        add(ops, sent)
    return found


def _gql_string_end_js(code: str, start: int) -> int:
    """``_string_end`` that never reports failure, so a stray backtick can't drop a whole template."""
    end = _string_end(code, start)
    return end if end >= 0 else len(code)


def _merge_graphql_ops(ops: list[GraphQLOperation]) -> list[GraphQLOperation]:
    """One entry per (operation, name, fields); the first wins and gains the others' variables."""
    merged: dict[tuple[str, str, tuple[str, ...]], GraphQLOperation] = {}
    for op in ops:
        first = merged.get(op.key)
        if first is None:
            merged[op.key] = op
        else:
            merged[op.key] = replace(first, variables=tuple(dict.fromkeys(first.variables + op.variables)))
    return list(merged.values())


def collect_graphql_ops(engine: ScanEngine) -> list[GraphQLOperation]:
    """The GraphQL operations in the target's own code. Recovered originals come first (readable names)."""
    found: list[GraphQLOperation] = []
    for source_map in engine.get_source_maps():
        for file in source_map.own_files():
            if file.content:
                found += extract_graphql_ops(file.content, f"{file.path} (source map)", source_map.script.page)
    for script in engine.get_scripts().values():
        if not script.is_library:
            found += extract_graphql_ops(script.text, script.url, script.page)
    for url, html in engine.get_crawl().pages.items():
        found += extract_graphql_ops(html or "", url, url)
    merged = _merge_graphql_ops(found)
    if len(merged) > _MAX_GRAPHQL_OPS:
        logger.info(f"js_endpoints: {len(merged)} GraphQL operations found, keeping the first {_MAX_GRAPHQL_OPS}")
    return merged[:_MAX_GRAPHQL_OPS]


def _on_site(target: str, page: str) -> str:
    """*target* as a path on the page's host, a full URL on another host of the site, or '' if foreign."""
    if target.startswith("{"):                          # `${API}/users`: the host is a variable
        target = target.partition("}")[2]
        if not target.startswith("/"):
            return ""
    if not target or not re.search(r"\w", target):
        return ""
    try:
        parts = urlparse(target)
        here = urlparse(page)
        if parts.scheme or parts.netloc:
            if parts.scheme not in ("", "http", "https") or not parts.hostname or "{" in parts.netloc:
                return ""
            if parts.netloc != here.netloc:
                if not same_site(parts.hostname, here.hostname or "") or not _PATH_RE.match(parts.path or "/"):
                    return ""
                return f"{parts.scheme or here.scheme}://{parts.netloc}{parts.path}"
            target = parts.path or "/"
        elif not target.startswith("/"):
            target = urlparse(urljoin(page, target)).path
    except ValueError:
        return ""
    return target if _PATH_RE.match(target) else ""


# ---------------------------------------------------------------------------
# Whole target
# ---------------------------------------------------------------------------

def _merge(endpoints: list[Endpoint]) -> list[Endpoint]:
    """One entry per (method, path): the first one wins and gains the parameters and fields of the others. A path
    with no known method is dropped when a request to it was found."""
    merged: dict[tuple[str, str, bool], Endpoint] = {}
    for item in endpoints:
        key = (item.method, item.key, item.route)
        first = merged.get(key)
        if first is None:
            merged[key] = item
        else:
            merged[key] = replace(first, params=tuple(dict.fromkeys(first.params + item.params)),
                                  body=tuple(dict.fromkeys(first.body + item.body)))
    called = {key for method, key, _ in merged if method}
    routes = {key for _, key, route in merged if route}
    return [item for (method, key, route), item in merged.items()
            if method or route or key not in called | routes]


def collect_js_endpoints(engine: ScanEngine) -> list[Endpoint]:
    """The endpoints of the target's own code. Recovered originals come first: their names are readable."""
    found: list[Endpoint] = []
    for source_map in engine.get_source_maps():
        for file in source_map.own_files():
            if file.content:
                found += extract(file.content, f"{file.path} (source map)", source_map.script.page)
    for script in engine.get_scripts().values():
        if not script.is_library:
            found += extract(script.text, script.url, script.page)
    for url, html in engine.get_crawl().pages.items():
        found += extract(html or "", url, url)
    merged = _merge(found)
    if len(merged) > MAX_ENDPOINTS:
        logger.info(f"js_endpoints: {len(merged)} found, keeping the first {MAX_ENDPOINTS}")
    return merged[:MAX_ENDPOINTS]


def urls_to_test(engine: ScanEngine) -> list[str]:
    """URLs with parameters that the site's code requests by GET, ready to be tested like a crawled link.

    Only requests known to be a GET on a page's own host are returned, robots.txt rules apply as they do
    to links, and those named after an action (delete, logout …) are left out."""
    disallow = getattr(engine.get_crawl(), "disallow", None) or []
    urls: list[str] = []
    for item in engine.get_js_endpoints():
        if item.method != "GET" or not item.params or not item.path.startswith("/"):
            continue
        path = re.sub(r"\{[^}]*\}", "1", item.path)
        if _DESTRUCTIVE_RE.search(path) or is_disallowed(path, disallow):
            continue
        query = urlencode(dict.fromkeys(item.params, "1"))
        urls.append(urljoin(item.page, f"{quote(path, safe='/%:@!$()*+,;=~')}?{query}"))
    return list(dict.fromkeys(urls))[:MAX_TESTABLE_URLS]
