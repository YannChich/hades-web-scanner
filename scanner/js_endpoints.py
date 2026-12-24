"""
js_endpoints — the API calls and routes written in the target's own JavaScript.

A single-page application has few links to crawl: the requests it can make are in its code. This module
reads them from the bundles, from the original files recovered through source maps, and from inline
scripts, without running anything. It understands the forms real bundles contain:

* a URL cut into pieces, as written (`` `/users/${id}` ``) or as compilers rewrite it
  (``"/users/".concat(e)``, ``"/users/" + e``) — each unknown piece becomes a ``{placeholder}``;
* the HTTP method, from the function name (``api.post(…)``) or the options (``{method: "PUT"}``);
* parameters passed as an object (``{params: {q: e, page: 1}}``).

``ScanEngine.get_js_endpoints`` caches the result for the modules that report it (``js_recon``) and for
those that test the parameters found (see ``urls_to_test``).
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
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
_METHOD_KEY_RE = re.compile(r"""(?<![\w$.])["']?(?:method|type)["']?\s*:\s*(?:["'`](\w+)["'`])?""")
_URL_KEY_RE = re.compile(r"""(?<![\w$.])["']?url["']?\s*:\s*""")
_PARAMS_KEY_RE = re.compile(r"""(?<![\w$.])["']?params["']?\s*:\s*(?=\{)""")
_KEY_RE = re.compile(r"""\s*(?:["']([\w\-.\[\]]{1,60})["']|([A-Za-z_$][\w$]{0,59}))\s*(?=[:,}]|$)""")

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

    @property
    def key(self) -> str:
        """The path without its placeholder names, which minification changes."""
        return re.sub(r"\{[^}]*\}|:\w+", "{}", self.path).rstrip("/") or "/"

    def __str__(self) -> str:
        query = f"?{'&'.join(self.params)}" if self.params else ""
        return f"{self.method} {self.path}{query}" if self.method.strip(_UNKNOWN) else self.path + query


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


def _skip(code: str, start: int, stops: str) -> int:
    """Index of the first character of *stops* outside any nested bracket or string (or the end)."""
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
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return i
        i += 1
    return len(code)


def _placeholder(expression: str) -> str:
    """A readable name for an unknown piece of URL: ``encodeURIComponent(user.id)`` → ``{id}``."""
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


def _object_keys(code: str) -> list[str]:
    """Top-level keys of the object literal starting *code*; dynamic and spread keys are left out."""
    keys: list[str] = []
    i = 1
    while i < len(code) and code[i] != "}":
        if (found := _KEY_RE.match(code, i)):
            keys.append(found[1] or found[2])
        i = _skip(code, i, ",}")
        if i < len(code) and code[i] == ",":
            i += 1
        elif i < len(code) and code[i] != "}":
            break
    return keys


def _arguments(code: str, start: int) -> list[str]:
    """The arguments of the call whose opening bracket is just before *start*."""
    window = code[start:start + _MAX_ARGS]
    args: list[str] = []
    i = 0
    while i < len(window) and len(args) < 4:
        end = _skip(window, i, ",)")
        args.append(window[i:end].strip())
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
    found = _METHOD_KEY_RE.search(options)
    if found:
        stated = (found[1] or "").upper()
        return stated if stated in _METHODS else _UNKNOWN
    return _UNKNOWN if "..." in options else default


def _calls(code: str) -> Iterator[tuple[str, str, list[str], bool]]:
    """(url, method, parameter names, does baseURL apply?) for every request found in *code*."""
    for call in _CALL_RE.finditer(code):
        args = _arguments(code, call.end())
        first, second = args[0], args[1] if len(args) > 1 else ""
        verb = (call["verb"] or call["method"] or "").lower()
        client = (call["client"] or "").lower()
        jquery = client in ("$", "jquery")
        params: list[str] = []

        options = second
        if first.startswith("{") and (call["fetch"] or verb in ("request", "ajax")):
            options = first
            url_key = _URL_KEY_RE.search(first)
            url = _expression(first[url_key.end():]) if url_key else ""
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
        if (found := _PARAMS_KEY_RE.search(options)):
            params = _object_keys(options[found.end():])
        elif jquery and verb in ("get", "getjson") and second.startswith("{"):
            params = _object_keys(second)
        based = not (call["fetch"] or "").lower().endswith("fetch") and not call["xhr"] and not jquery
        yield url, method, params, based


def extract(code: str, source: str = "", page: str = "") -> list[Endpoint]:
    """Every endpoint and route written in *code*. *page* is the page running it."""
    found: list[Endpoint] = []
    bases = {match[2].rstrip("/") for match in _BASE_URL_RE.finditer(code)}
    base = bases.pop() if len(bases) == 1 else ""       # several clients: no telling which one applies

    def add(url: str, method: str = "", params: list[str] | None = None, route: bool = False) -> None:
        target, _, query = url.partition("#")[0].partition("?")
        path = _on_site(target, page)
        if not path or _ASSET_RE.search(path):
            return
        names = [name for name, _ in parse_qsl(query, keep_blank_values=True) if "{" not in name]
        found.append(Endpoint(path, method, tuple(dict.fromkeys(names + (params or []))), source, page, route))

    for url, method, params, based in _calls(code):
        if based and base and url.startswith("/") and not url.startswith((base + "/", "//")):
            url = base + url
        add(url, method, params)
    for match in _ROUTE_RE.finditer(code):
        add(match[2].rstrip("*").rstrip("?"), route=True)
    for match in _LITERAL_RE.finditer(code):
        add(match[0][1:-1])
    return found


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
    """One entry per (method, path): the first one wins and gains the parameters of the others. A path
    with no known method is dropped when a request to it was found."""
    merged: dict[tuple[str, str, bool], Endpoint] = {}
    for item in endpoints:
        key = (item.method, item.key, item.route)
        first = merged.get(key)
        if first is None:
            merged[key] = item
        elif set(item.params) - set(first.params):
            params = tuple(dict.fromkeys(first.params + item.params))
            merged[key] = Endpoint(first.path, first.method, params, first.source, first.page, first.route)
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
