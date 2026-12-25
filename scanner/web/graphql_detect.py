"""
graphql_detect — discover GraphQL endpoints and flag information-disclosure misconfigurations.

GraphQL APIs are a rich attack surface: if **introspection** is left enabled in production, the whole
schema (every type, field, argument and mutation) is downloadable by anyone — a map of the API for an
attacker. Verbose errors and "Did you mean …" field suggestions leak field names even with
introspection off, and a missing query-depth limit invites denial-of-service via deeply nested
queries.

This module probes a short list of conventional GraphQL paths (plus any `graphql`-looking URL the
crawl found), confirms which are real GraphQL endpoints (a `__typename` query that returns `data`, or
a GraphQL-shaped error), then reports:

* endpoint present → INFO,
* introspection enabled (schema types returned) → MEDIUM (schema disclosure),
* introspection also reachable over a `?query={__schema…}` GET → LOW (CORS simple request / cacheable),
* query batching with no per-request cap (a small aliased array POST is answered in full) → LOW
  (DoS amplifier / rate-limit bypass),
* missing query-depth limit (a bounded ~depth-6 nested query is resolved rather than rejected) → LOW
  (DoS-hardening gap),
* missing alias/complexity cap (a single query repeating `__typename` under ~10 aliases is fully
  resolved) → LOW (DoS amplifier via field aliasing),
* missing CSRF defence (the endpoint resolves a form-encoded POST or a `?query=` GET) → MEDIUM,
* field suggestions in errors ("Did you mean") → LOW (field-name leak).

It also reports, as INFO, the GraphQL operations the site's own JavaScript defines or sends (read
statically from `gql`/`graphql` tagged templates and `{query, variables}` bodies by
`scanner.js_endpoints`). Mutations are called out because the variables a client sends to one are the
mass-assignment / object-level-authorization surface a tester should probe by hand. Nothing is sent.

Read-only recon: it sends only benign, minimal queries (`__typename` / a *bounded* ~depth-6 probe —
never a deeply-nested or mutating one, and the batch probe is a tiny bounded array), so it is safe to
run against an authorised target and is not gated behind `--exploit`.
"""
from __future__ import annotations

import json as _json
from typing import TypeGuard
from urllib.parse import urlparse, urlunparse

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity

MODULE = "graphql_detect"

# Conventional GraphQL mount points, most common first.
_PATHS: list[str] = [
    "/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/v2/graphql", "/query",
    "/gql", "/api/gql", "/graphiql", "/graphql/console", "/playground", "/index.php?graphql",
]

# A minimal, always-valid query to confirm the endpoint speaks GraphQL.
_PROBE_Q = "{__typename}"
# Standard, bounded introspection probe. Types only — no deep recursion — plus the mutation root's
# field names, so that when introspection is enabled Hades can cross-reference the schema's mutations
# against the ones the client actually calls (see `_uncalled_mutations`) without a second request.
_INTROSPECT_Q = "query{__schema{queryType{name} mutationType{name fields{name}} types{name kind}}}"
# A deliberately wrong field to trigger "Did you mean" suggestions, if enabled.
_SUGGEST_Q = "{__typenamee}"

# Batching probe: a *small*, bounded JSON array of aliased __typename operations. If the server answers
# all of them in one response it supports request batching with no per-request operation cap — a DoS
# multiplier (one HTTP request → N resolver runs). Deliberately tiny and benign (never nested/mutating).
_BATCH_N = 5
_BATCH_BODY = [{"query": f"{{b{i}:__typename}}"} for i in range(_BATCH_N)]

# Depth-limit probe: a single, bounded, non-mutating query nested via the introspection type system's
# `ofType` field (present on every GraphQL schema). A server that enforces a query-depth/complexity
# limit rejects this with a depth/complexity error; one with no such limit happily parses and resolves
# it. The nesting is deliberately shallow (~6) and `ofType` resolves cheaply (null on non-wrapping
# types), so the probe is benign — it measures *whether depth is bounded*, it does not stress the
# server. Because it rides the introspection meta-fields, it best detects a missing limit where
# `__type` is reachable; when introspection is disabled the probe is rejected and nothing is flagged.
_DEPTH = 6


def _depth_query() -> str:
    inner = "name"
    for _ in range(_DEPTH):
        inner = f"ofType{{{inner}}}"
    return f'query{{__type(name:"Query"){{{inner}}}}}'


_DEPTH_Q = _depth_query()

# Alias-amplification probe: a single, flat query that repeats one benign scalar (`__typename`) under
# `_ALIAS_N` distinct aliases. Field aliasing lets a client request the same field many times in one
# operation; with no alias/complexity cap the server resolves every alias, so one small query becomes N
# resolver runs — the other half of the GraphQL DoS surface alongside batching (many ops per request)
# and depth (one deeply-nested op). Deliberately bounded (≤10 aliases), benign (`__typename` only) and
# never nested or mutating, so it measures *whether aliasing is capped* without stressing the server.
_ALIAS_N = 10
_ALIAS_Q = "{" + " ".join(f"a{i}:__typename" for i in range(_ALIAS_N)) + "}"

# GraphQL-shaped error fragments (proves a GraphQL engine even when the query is rejected).
_GQL_ERROR_HINTS = (
    "must provide query string", "cannot query field", "syntax error",
    "graphql", "no query string was present", "must provide an operation",
    "query is not valid", "getoperationast",
)


def _base(engine: ScanEngine) -> str:
    p = urlparse(engine.url)
    return urlunparse((p.scheme, p.netloc, "", "", "", ""))


def _candidates(engine: ScanEngine) -> list[str]:
    base = _base(engine)
    urls: list[str] = [base + p for p in _PATHS]
    seen = set(urls)
    try:
        for page in engine.get_crawl().pages:
            if "graphql" in page.lower() and page not in seen:
                seen.add(page)
                urls.append(page)
    except Exception:  # noqa: BLE001 — crawl optional
        pass
    return urls


def _post_query(engine: ScanEngine, url: str, query: str) -> httpx.Response | None:
    try:
        return engine.request("POST", url, json={"query": query},
                              headers={"Accept": "application/json"})
    except httpx.HTTPError as exc:
        logger.debug(f"graphql_detect: POST {url} → {exc}")
        return None


def _as_json(resp: httpx.Response | None) -> dict | None:
    if resp is None:
        return None
    ctype = resp.headers.get("content-type", "")
    if "json" not in ctype.lower() and not resp.text.lstrip().startswith("{"):
        return None
    try:
        data = resp.json()
    except (ValueError, _json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _has_data(data: dict | None) -> bool:
    """True when a GraphQL response carries a non-empty resolved ``data`` object (not just an error)."""
    return isinstance(data, dict) and isinstance(data.get("data"), dict) and bool(data["data"])


def _batch_answered(engine: ScanEngine, url: str) -> int | None:
    """Return how many of a small aliased batch the server answered, or None if batching is unsupported.

    Sends ONE POST with a JSON array of ``_BATCH_N`` ``__typename`` operations. A JSON *array* reply
    whose entries resolve means the endpoint executes a batch with no per-request operation cap.
    """
    try:
        resp = engine.request("POST", url, json=_BATCH_BODY, headers={"Accept": "application/json"})
    except httpx.HTTPError as exc:
        logger.debug(f"graphql_detect: batch POST {url} → {exc}")
        return None
    body = _as_json_any(resp)
    if not isinstance(body, list):
        return None
    answered = sum(1 for item in body if _has_data(item if isinstance(item, dict) else None))
    return answered if answered >= 2 else None


def _depth_limit_missing(engine: ScanEngine, url: str) -> bool | None:
    """Return True when a bounded nested query is answered (no depth limit), else False/None.

    True  → the server parsed & resolved the ~depth-6 query with no error → no depth/complexity limit.
    False → it was rejected (a depth limiter, or introspection being disabled) → not an indicator.
    None  → inconclusive (non-JSON / transport error) → nothing flagged.
    """
    resp = _post_query(engine, url, _DEPTH_Q)
    data = _as_json(resp)
    if not isinstance(data, dict):
        return None
    if data.get("errors"):                       # explicitly rejected → a limit (or introspection off)
        return False
    inner = data.get("data")
    if isinstance(inner, dict) and "__type" in inner:
        return True
    return None


def _alias_cap_missing(engine: ScanEngine, url: str) -> bool | None:
    """Return True when the aliased probe is fully resolved (no alias/complexity cap), else False/None.

    True  → the server resolved *all* ``_ALIAS_N`` aliases of ``__typename`` in one reply → no alias or
            complexity limit (a single small query can fan out to N resolver runs).
    False → the query was rejected with an error (an alias/complexity limiter) → not an indicator.
    None  → inconclusive (non-JSON / transport error / only some aliases resolved) → nothing flagged.
    """
    resp = _post_query(engine, url, _ALIAS_Q)
    data = _as_json(resp)
    if not isinstance(data, dict):
        return None
    if data.get("errors"):                       # explicitly rejected → an alias/complexity limit
        return False
    inner = data.get("data")
    if not isinstance(inner, dict):
        return None
    # Low-FP: only flag when every alias came back resolved (a fully-resolved reply).
    resolved = sum(1 for i in range(_ALIAS_N) if inner.get(f"a{i}") not in (None, ""))
    return True if resolved == _ALIAS_N else None


def _introspection_over_get(engine: ScanEngine, url: str) -> bool:
    """True when the full introspection schema is returned over a ``GET ?query=`` request.

    The POST introspection check above proves the schema is downloadable; this one request shows it
    is reachable over GET too. That matters beyond the POST case: a GET is a CORS 'simple request'
    (no preflight, so cross-origin readable where CORS is permissive) and its response is cacheable
    by browsers/CDNs, so the schema can be fetched by a plain link and stored in caches. One bounded
    request reusing the same benign, types-only introspection query.
    """
    try:
        resp = engine.request("GET", url, params={"query": _INTROSPECT_Q},
                              headers={"Accept": "application/json"})
    except httpx.HTTPError as exc:
        logger.debug(f"graphql_detect: introspection GET {url} → {exc}")
        return False
    data = _as_json(resp)
    schema = (data or {}).get("data", {}).get("__schema") if isinstance(data, dict) else None
    return isinstance(schema, dict) and bool(schema.get("types"))


def _csrf_vectors(engine: ScanEngine, url: str) -> list[str]:
    """Which CSRF-able 'simple request' transports the endpoint accepts (form-POST / GET query).

    A JSON-only GraphQL endpoint forces a CORS preflight cross-origin, which blocks CSRF. If it also
    answers a ``application/x-www-form-urlencoded`` POST or a ``?query=`` GET, those are simple requests
    an attacker page can forge. Benign ``__typename`` only.
    """
    vectors: list[str] = []
    try:
        form = engine.request("POST", url, data={"query": _PROBE_Q},
                              headers={"Accept": "application/json"})
        if _has_data(_as_json(form)):
            vectors.append("form-POST")
    except httpx.HTTPError as exc:
        logger.debug(f"graphql_detect: form POST {url} → {exc}")
    try:
        get = engine.request("GET", url, params={"query": _PROBE_Q},
                             headers={"Accept": "application/json"})
        if _has_data(_as_json(get)):
            vectors.append("GET")
    except httpx.HTTPError as exc:
        logger.debug(f"graphql_detect: GET {url} → {exc}")
    return vectors


def _as_json_any(resp: httpx.Response | None) -> object | None:
    """Parse a JSON response of any top-level shape (object or array); None if not JSON."""
    if resp is None:
        return None
    ctype = resp.headers.get("content-type", "")
    stripped = resp.text.lstrip()
    if "json" not in ctype.lower() and not (stripped.startswith("{") or stripped.startswith("[")):
        return None
    try:
        return resp.json()
    except (ValueError, _json.JSONDecodeError):
        return None


def _is_graphql(resp: httpx.Response | None, data: dict | None) -> TypeGuard[httpx.Response]:
    """True when the response looks like a GraphQL engine (valid data or a GraphQL-shaped error)."""
    if data is not None:
        if "data" in data and isinstance(data.get("data"), dict):
            return True
        if "errors" in data:
            blob = _json.dumps(data.get("errors", "")).lower()
            return any(h in blob for h in _GQL_ERROR_HINTS)
    if resp is not None:
        low = resp.text.lower()
        return any(h in low for h in _GQL_ERROR_HINTS)
    return False


_MAX_UNCALLED = 60


def _schema_mutation_names(schema: dict) -> list[str]:
    """The mutation-root field names in an introspection *schema* (the server's full mutation set)."""
    mutation_type = schema.get("mutationType")
    if not isinstance(mutation_type, dict):
        return []
    fields = mutation_type.get("fields")
    if not isinstance(fields, list):
        return []
    names = [f["name"] for f in fields if isinstance(f, dict) and isinstance(f.get("name"), str)]
    return list(dict.fromkeys(names))


def _client_mutation_fields(engine: ScanEngine) -> set[str]:
    """The mutation resolver fields the site's own JavaScript actually calls (its mined mutations)."""
    try:
        ops = engine.get_graphql_ops()
    except Exception as exc:  # noqa: BLE001 — static mining is best-effort
        logger.debug(f"graphql_detect: client operations unavailable: {exc}")
        return set()
    return {field for op in ops if op.mutation for field in op.fields}


def _uncalled_mutations_finding(engine: ScanEngine, url: str, schema: dict) -> Finding | None:
    """Cross-reference the live schema's mutations with the ones the client calls.

    When introspection exposes the schema AND the client's JavaScript mines at least one mutation, the
    mutations present in the schema but never called by the client are the back-office / privileged
    operations (delete, promote, impersonate…) an attacker probes first — they have no UI path, so their
    authorization is the least exercised. Pure passive join of two signals Hades already holds; no request.
    """
    server = _schema_mutation_names(schema)
    called = _client_mutation_fields(engine)
    if not server or not called:                 # need both signals for the join to be meaningful
        return None
    uncalled = [name for name in server if name not in called]
    if not uncalled:
        return None
    shown = uncalled[:_MAX_UNCALLED]
    return Finding(
        module=MODULE,
        title=f"GraphQL Mutations Not Used by the Client ({len(uncalled)}): {urlparse(url).path or '/'}",
        description=(
            f"Introspection at {url} exposes {len(server)} mutation(s); the site's own JavaScript calls "
            f"{len(called)} of them, leaving {len(uncalled)} the client never invokes. Mutations with no "
            "UI path are typically privileged or back-office operations (delete, promote, impersonate, "
            "refund…) whose authorization is the least exercised — the first place to test broken "
            "object-/function-level authorization. With an account you may use, call each directly and "
            "confirm the server refuses it: " + ", ".join(shown) + (" …" if len(uncalled) > _MAX_UNCALLED else "")),
        severity=Severity.INFO,
        recommendation=(
            "Enforce authentication and function-level authorization on every mutation resolver, not only "
            "the ones the UI exposes; disable introspection in production so the full mutation set is not "
            "handed to an attacker."),
        cwe="CWE-862",
        owasp="A01:2021 Broken Access Control",
        mitre=["T1595"],
        raw={"endpoint": url, "uncalled_mutations": shown, "uncalled_count": len(uncalled),
             "schema_mutations": len(server), "client_mutations": len(called), "confidence": "medium",
             "evidence": [ev.note(f"schema mutation not called by the client: {name}") for name in shown[:15]]},
    )


def _probe_endpoint(engine: ScanEngine, url: str) -> list[Finding]:
    resp = _post_query(engine, url, _PROBE_Q)
    data = _as_json(resp)
    if not _is_graphql(resp, data):
        return []   # not a GraphQL endpoint

    findings: list[Finding] = [Finding(
        module=MODULE,
        title=f"GraphQL Endpoint Found: {urlparse(url).path or '/'}",
        description=(f"A GraphQL endpoint is exposed at {url}. GraphQL endpoints warrant extra review: "
                     "schema introspection, verbose errors and missing query-depth limits each expand "
                     "the attack surface."),
        severity=Severity.INFO,
        recommendation=("Ensure introspection is disabled in production, errors are generic, a query "
                        "depth/complexity limit is enforced, and rate limiting is in place."),
        raw={"endpoint": url, "confidence": "high",
             "evidence": ev.from_response(resp, indicator="responded to a GraphQL __typename query")},
    )]

    # Introspection enabled?
    intro = _post_query(engine, url, _INTROSPECT_Q)
    idata = _as_json(intro)
    schema = (idata or {}).get("data", {}).get("__schema") if isinstance(idata, dict) else None
    if intro is not None and isinstance(schema, dict) and schema.get("types"):
        type_count = len(schema.get("types") or [])
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Introspection Enabled: {urlparse(url).path or '/'}",
            description=(f"Schema introspection is enabled at {url}: a standard introspection query "
                         f"returned the full schema ({type_count} types). An attacker can download every "
                         "type, field, argument and mutation — a complete map of the API."),
            severity=Severity.MEDIUM,
            recommendation=("Disable introspection in production (e.g. Apollo `introspection: false`, "
                            "graphql-php disable introspection, or a validation rule that rejects "
                            "`__schema`/`__type` queries)."),
            raw={"endpoint": url, "types": type_count, "confidence": "high", "verified": True,
                 "verification": "full schema returned by a standard introspection query",
                 "evidence": ev.from_response(intro, indicator=f"__schema returned {type_count} types")},
        ))

        # Cross-reference the exposed schema's mutations with the ones the client actually calls.
        uncalled = _uncalled_mutations_finding(engine, url, schema)
        if uncalled is not None:
            findings.append(uncalled)

        # Introspection also reachable over a GET ?query= request (CORS simple request / cacheable).
        if _introspection_over_get(engine, url):
            findings.append(Finding(
                module=MODULE,
                title=f"GraphQL Introspection Reachable over GET: {urlparse(url).path or '/'}",
                description=(f"The full introspection schema at {url} is returned over a GET "
                             "`?query={__schema…}` request, not only over POST. A GET is a CORS "
                             "'simple request' (no preflight), so the schema is readable cross-origin "
                             "wherever CORS is permissive, and GET responses are cacheable — a browser "
                             "or CDN may store and replay the schema. It is also fetchable with a plain "
                             "link. Hades sent one bounded, types-only introspection query."),
                severity=Severity.LOW,
                recommendation=("Disable introspection in production; if a GraphQL GET endpoint is "
                                "required, reject `__schema`/`__type` over GET and send "
                                "`Cache-Control: no-store` so the schema is not cached."),
                cwe="CWE-200",
                raw={"endpoint": url, "transport": "GET", "confidence": "high", "verified": True,
                     "verification": "a GET ?query={__schema…} request returned the full schema"},
            ))

    # Query batching with no per-request operation cap → a DoS amplifier (one HTTP request, N runs).
    answered = _batch_answered(engine, url)
    if answered:
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Query Batching Enabled: {urlparse(url).path or '/'}",
            description=(f"The endpoint {url} answered {answered}/{_BATCH_N} operations from a single "
                         "batched POST (a JSON array of queries). Unbounded batching is a "
                         "denial-of-service multiplier — one request triggers many resolver runs — and "
                         "lets an attacker side-step per-request rate limiting (e.g. batched "
                         "login/mutation attempts). Hades sent only benign __typename operations."),
            severity=Severity.LOW,
            recommendation=("Disable array/batched requests in production or cap the batch size, and "
                            "enforce query cost/complexity and rate limits per operation, not per HTTP "
                            "request."),
            cwe="CWE-770",
            raw={"endpoint": url, "batch_answered": answered, "batch_sent": _BATCH_N,
                 "confidence": "high", "verified": True,
                 "verification": "server returned a JSON array resolving multiple batched operations"},
        ))

    # Missing query-depth limit → a DoS-hardening gap (deeply nested queries are not bounded).
    if _depth_limit_missing(engine, url) is True:
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Missing Query-Depth Limit: {urlparse(url).path or '/'}",
            description=(f"The endpoint {url} answered a bounded, deliberately nested query (depth ≈ "
                         f"{_DEPTH}, benign introspection-type `ofType` chain) without rejecting it. A "
                         "server with no query-depth or complexity limit lets an attacker send a single "
                         "deeply-nested query that forces the resolver into expensive, potentially "
                         "exponential work — a denial-of-service vector. Hades sent one shallow, "
                         "non-mutating probe and never nested deeply enough to stress the server."),
            severity=Severity.LOW,
            recommendation=("Enforce a maximum query depth and a cost/complexity budget (e.g. "
                            "graphql-depth-limit, Apollo's complexity plugins, or a validation rule) so "
                            "overly nested or expensive queries are rejected before execution."),
            cwe="CWE-770",
            raw={"endpoint": url, "probe_depth": _DEPTH, "confidence": "high",
                 "verification": "a bounded depth-6 nested query was resolved rather than rejected"},
        ))

    # Missing alias/complexity limit → one small query fans out to N resolver runs via field aliasing.
    if _alias_cap_missing(engine, url) is True:
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Missing Alias/Complexity Limit: {urlparse(url).path or '/'}",
            description=(f"The endpoint {url} resolved a single query that repeated `__typename` under "
                         f"{_ALIAS_N} distinct field aliases, answering all of them. With no alias or "
                         "query-complexity cap, a client can repeat an expensive field hundreds of times "
                         "in one small, syntactically-flat query — a denial-of-service amplifier that "
                         "sidesteps depth limits (the query is never nested) and per-request batching "
                         "caps (it is one operation). Hades sent only benign __typename aliases."),
            severity=Severity.LOW,
            recommendation=("Enforce a query cost/complexity budget that counts aliased field selections "
                            "(e.g. graphql-cost-analysis, Apollo's complexity plugins) so a single query "
                            "repeating a field cannot fan out without bound."),
            cwe="CWE-770",
            raw={"endpoint": url, "aliases_sent": _ALIAS_N, "confidence": "high",
                 "verification": f"a single query with {_ALIAS_N} __typename aliases was fully resolved"},
        ))

    # Missing CSRF defence: the endpoint accepts CSRF-able 'simple requests' (form-POST / GET query).
    vectors = _csrf_vectors(engine, url)
    if vectors:
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Missing CSRF Defence: {urlparse(url).path or '/'}",
            description=(f"The endpoint {url} accepts GraphQL queries via {', '.join(vectors)} "
                         "(application/x-www-form-urlencoded / query-string). These are CORS 'simple "
                         "requests' that trigger no preflight, so a malicious page can forge "
                         "cross-origin requests (CSRF) against mutations when cookies carry the session. "
                         "Hades sent only a benign __typename query."),
            severity=Severity.MEDIUM,
            recommendation=("Accept GraphQL only over application/json (and/or require a custom header or "
                            "CSRF token), and reject GET/form-encoded mutations so cross-origin requests "
                            "require a CORS preflight."),
            cwe="CWE-352",
            raw={"endpoint": url, "csrf_vectors": vectors, "confidence": "high", "verified": True,
                 "verification": "endpoint resolved a __typename query sent as a simple request"},
        ))

    # Field suggestions ("Did you mean …") leak field names even without introspection.
    sug = _post_query(engine, url, _SUGGEST_Q)
    if sug is not None and "did you mean" in sug.text.lower():
        findings.append(Finding(
            module=MODULE,
            title=f"GraphQL Field Suggestions Enabled: {urlparse(url).path or '/'}",
            description=(f"The endpoint {url} returns 'Did you mean …' field suggestions on invalid "
                         "queries. This leaks valid field names and lets an attacker reconstruct the "
                         "schema even when introspection is disabled."),
            severity=Severity.LOW,
            recommendation=("Disable field suggestions in production (e.g. graphql-js "
                            "`NoSchemaIntrospectionCustomRule` and a formatter that strips suggestions)."),
            raw={"endpoint": url, "confidence": "high",
                 "evidence": ev.from_response(sug, indicator="error contained 'Did you mean'")},
        ))

    return findings


_MAX_OPS_LISTED = 60
_MAX_OPS_EVIDENCE = 15


def _client_operations(engine: ScanEngine) -> list[Finding]:
    """Report the GraphQL operations the site's own JavaScript defines or sends.

    Static recon over code Hades already downloaded — nothing is executed. Mutations are called out
    because the ``$variables`` a client sends to one are the mass-assignment / broken-object-level-
    authorization surface a tester should probe by hand with an account they may use.
    """
    try:
        ops = engine.get_graphql_ops()
    except Exception as exc:  # noqa: BLE001 — static mining is best-effort
        logger.debug(f"graphql_detect: client operations unavailable: {exc}")
        return []
    if not ops:
        return []
    ordered = sorted(ops, key=lambda o: (not o.mutation, o.operation, o.name, o.fields))
    mutations = [o for o in ordered if o.mutation]
    lines = [f"{o} ← {o.source}" for o in ordered]
    evidence = [ev.note(line) for line in lines[:_MAX_OPS_EVIDENCE]]
    if len(lines) > _MAX_OPS_EVIDENCE:
        evidence.append(ev.note(f"… and {len(lines) - _MAX_OPS_EVIDENCE} more"))
    intro = (f"The site's JavaScript defines {len(ordered)} GraphQL operation(s)"
             + (f", {len(mutations)} of them mutation(s)" if mutations else "") + ". ")
    mutation_note = (
        "The variables a client sends to a mutation are the mass-assignment and object-level-"
        "authorization surface: with an account you may use, change an id, a role, an amount or an "
        "owner in the variables and confirm the server re-checks it. " if mutations else "")
    return [Finding(
        module=MODULE,
        title=f"GraphQL Operations Referenced in JavaScript ({len(ordered)})",
        description=(intro + mutation_note + "Operations: "
                     + "; ".join(str(o) for o in ordered[:_MAX_OPS_LISTED])
                     + (" …" if len(ordered) > _MAX_OPS_LISTED else "")),
        severity=Severity.INFO,
        recommendation=("Enforce authentication and object-level authorization on every resolver, and "
                        "accept only an explicit list of fields per mutation — never trust the operation "
                        "or variables a client chooses to send."),
        cwe="CWE-915" if mutations else "CWE-200",
        owasp="A08:2021 Software and Data Integrity Failures",
        mitre=["T1595"],
        raw={"operations": [{"operation": o.operation, "name": o.name, "fields": list(o.fields),
                             "variables": list(o.variables), "source": o.source} for o in ordered[:_MAX_OPS_LISTED]],
             "count": len(ordered), "mutations": len(mutations), "confidence": "high",
             "evidence": evidence},
    )]


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []
    probed = 0
    for url in _candidates(engine):
        probed += 1
        result = _probe_endpoint(engine, url)
        if result:
            findings.extend(result)

    findings.extend(_client_operations(engine))

    if not findings:
        return [Finding(MODULE, "GraphQL: No Endpoint Detected",
                        f"Probed {probed} conventional GraphQL path(s); none responded as a GraphQL "
                        "endpoint.",
                        Severity.INFO, "", {"paths_probed": probed, "confidence": "high"})]
    logger.info(f"graphql_detect: {len(findings)} finding(s) across the GraphQL surface")
    return findings
