"""Endpoints read from JavaScript (scanner/js_endpoints.py)."""
from __future__ import annotations

import time

import httpx
import pytest
from _support import _FakeCrawlEngine

from scanner.crawler import CrawlResult
from scanner.engine import ScanEngine
from scanner.js_endpoints import (
    Endpoint,
    GraphQLOperation,
    _merge,
    _merge_graphql_ops,
    extract,
    extract_graphql_ops,
    parse_graphql,
    urls_to_test,
)

PAGE = "https://t.test/app/"


def _found(code: str, page: str = PAGE) -> list[str]:
    return [str(e) for e in _merge(extract(code, "s", page))]


@pytest.mark.parametrize("code, expected", [
    # As written, then as Babel, TypeScript and esbuild rewrite it.
    ("fetch(`/shop/${user.id}/items`)", "GET /shop/{id}/items"),
    ('fetch("/shop/".concat(e,"/items"))', "GET /shop/{e}/items"),
    ('fetch("/shop/"+e.id+"/items")', "GET /shop/{id}/items"),
    ('fetch("/find?q="+encodeURIComponent(t)+"&page="+n)', "GET /find?q&page"),
    ("fetch(`/find?q=${t}&page=${n+1}`)", "GET /find?q&page"),
    ('fetch(`/a/${f({k:"}"})}/b`)', "GET /a/{k}/b"),
    # Methods.
    ('fetch("/cart",{method:"POST",body:JSON.stringify(e)})', "POST /cart"),
    ('fetch("/cart",{headers:h,method:"put"})', "PUT /cart"),
    ('fetch("/cart",{method:t})', "/cart"),
    ('fetch("/cart",opts)', "/cart"),
    ('fetch("/cart",{...opts})', "/cart"),
    ('axios.delete("/cart/1")', "DELETE /cart/1"),
    ('axios({url:"/cart",method:"patch",data:e})', "PATCH /cart"),
    ('axios.request({method:"GET",url:"/cart"})', "GET /cart"),
    ('this.http.get<Item[]>("/items")', "GET /items"),
    ('r.open("POST","/legacy.php",!0)', "POST /legacy.php"),
    ('$.ajax({type:"POST",url:"/legacy.php",data:d})', "POST /legacy.php"),
    ('$.getJSON("/feed",{since:t,"max-items":5})', "GET /feed?since&max-items"),
    ('n.get("/search",{params:{q:e,page:1,...x},timeout:5})', "GET /search?q&page"),
    ('n.get("/search",{params:{q,page}})', "GET /search?q&page"),
    # Where the URL points.
    ('fetch("data.json")', "GET /app/data.json"),
    ('fetch("https://t.test/feed?x=1")', "GET /feed?x"),
    ('fetch("https://api.t.test/feed")', "GET https://api.t.test/feed"),
    ('fetch(`${API_URL}/feed`)', "GET /feed"),
    ('fetch(API_URL+"/feed")', "GET /feed"),
    (r'fetch("\/feed\/all")', "GET /feed/all"),
    # A path alone.
    ('const u="/api/v2/users?active=1"', "/api/v2/users?active"),
    ('{path:"/orders/:id",element:x}', "/orders/:id"),
    ('<Route path="/orders/new" element={<New/>}/>', "/orders/new"),
])
def test_forms_found_in_bundles(code, expected):
    assert _found(code) == [expected]


@pytest.mark.parametrize("code, expected", [
    # The body, for each way of sending one.
    ('fetch("/login",{method:"POST",body:JSON.stringify({email:e,password:t})})', "POST /login {email, password}"),
    ('fetch("/login",{body:JSON.stringify({type:"card",id}),method:"POST"})', "POST /login {type, id}"),
    ('fetch("/login",{method:"POST",body:new URLSearchParams({user:e})})', "POST /login {user}"),
    ('fetch("/login",{method:"POST",body:"user="+e+"&pass="+t})', "POST /login {user, pass}"),
    ('n.post("/orders",{items:[{id:e,qty:1}],ship:{city:t},note})', "POST /orders {items[].id, items[].qty, ship.city, note}"),
    ('this.http.put<User>("/me",{name:e})', "PUT /me {name}"),
    ('axios.delete("/items",{data:{ids:e}})', "DELETE /items {ids}"),
    ('axios({url:"/cart",method:"patch",data:{qty:e}})', "PATCH /cart {qty}"),
    ('ky.post("/cart",{json:{qty:e}})', "POST /cart {qty}"),
    ('n.post("/cart",{json:{qty:e},timeout:5})', "POST /cart {qty}"),
    ('n.post("/comments",{body:e})', "POST /comments {body}"),
    ('$.post("/legacy.php",{act:"x"},function(e){})', "POST /legacy.php {act}"),
    ('$.ajax({type:"POST",url:"/legacy.php",data:{act:"x"}})', "POST /legacy.php {act}"),
    ('r.open("POST","/x.php",!0),r.setRequestHeader("a","b"),r.send("a="+e)', "POST /x.php {a}"),
    # Written just above the call.
    ('const r={email:e,role:t};return n.post("/users",r)', "POST /users {email, role}"),
    ('const p: NewUser = {email};\np.role = r;\nawait api.post("/users", p)', "POST /users {email, role}"),
    ('const body=JSON.stringify({a:1});fetch("/x",{method:"POST",body})', "POST /x {a}"),
    ('let f=new FormData;f.append("file",e),f.append("dir",t);n.post("/up",f)', "POST /up {file, dir}"),
    ('const o={a:1};if(ok){n.post("/x",o)}', "POST /x {a}"),
    # Comments, as in recovered source files.
    ('api.post("/x", {\n  // don\'t send {b}\n  a: 1, /* c: 2, */\n  d,\n})', "POST /x {a, d}"),
    # Query strings put together from an object.
    ('fetch("/find?"+new URLSearchParams({q:e,page:1}))', "GET /find?q&page"),
    ('fetch(`/find?${new URLSearchParams({q}).toString()}`)', "GET /find?q"),
    ('const s=new URLSearchParams;s.set("q",e);fetch(`/find?${s.toString()}`)', "GET /find?q"),
    ('const s={q:e};n.get("/find",{params:s})', "GET /find?q"),
    ('$.ajax({url:"/find",data:{q:e}})', "GET /find?q"),
    ('$.get("/find",{q:e},t)', "GET /find?q"),
])
def test_fields_sent(code, expected):
    assert _found(code) == [expected]


@pytest.mark.parametrize("code", [
    'n.post("/x",e)', 'n.post("/x",f(e))', 'n.post("/x",()=>{})',
    'e={a:1};function g(e){return n.post("/x",e)}',         # another e
    'e={a:1};h(e=>n.post("/x",e))',
    'function g(){let e={a:1}}function h(){n.post("/x",e)}',  # out of scope
    'let e={a:1};e=f();n.post("/x",e)',                      # replaced
    'let r={};' + ";" * 2000 + 'n.post("/x",r)',
    'r.open("POST","/x"),q.open("POST","/x"),q.send(e)',
    'const e=e;n.post("/x",e)',
])
def test_fields_that_cannot_be_known_are_left_out(code):
    assert _found(code) == ["POST /x"]


@pytest.mark.parametrize("code", [
    'cache.get("user")', 'map.delete("k")', 'fetch(url)', 'fetch()', 'fetch("https://other.test/x")',
    'fetch("data:text/plain,hi")', 'import("/assets/chunk.js")', 'fetch("/logo.svg")', 'fetch("/a b")',
    'cookie.set("a",1,{path:"/"})', 'prefetch("/x")', 'fetch("/never closed', 'fetch(e?"/a":"/b")',
    'fetch("http://[bad/x")', 'fetch(`${a}${b}`)',
])
def test_not_an_endpoint(code):
    assert _found(code) == []


def test_base_url_applies_to_the_client_only():
    code = 'const c=axios.create({baseURL:"/api/v1"});c.get("/me");c.get("/api/v1/you");fetch("/health")'
    assert _found(code) == ["GET /api/v1/me", "GET /api/v1/you", "GET /health", "/api/v1"]


def test_two_base_urls_leave_paths_alone():
    code = 'a.create({baseURL:"/one"});b.create({baseURL:"/two"});c.get("/me")'
    assert _found(code) == ["GET /me"]


def test_same_request_is_listed_once_with_all_its_parameters():
    code = 'n.get(`/u/${user}`,{params:{a:1}});fetch("/u/"+e+"?b=2");"/api/x";fetch("/api/x",{method:"POST"})'
    assert _found(code) == ["GET /u/{user}?a&b", "POST /api/x"]


@pytest.mark.parametrize("code", [
    "fetch(`${" * 2000, 'fetch("' + "/a" * 50000, "fetch(" + "(" * 50000, 'fetch("/a"' + '+"/b"' * 20000,
    'fetch("/a".concat(' * 500, 'fetch("/a"' * 3000, "$.get" + " " * 50000,
    'n.post("/a",{a:' * 1000, "/*" * 20000, 'n.post("/a",/*' * 3000, "let e={" + 'n.post("/a",e);' * 3000,
    'e=' * 3000 + 'n.post("/a",e);' * 500, '{baseURL:"/' * 5000,
])
def test_hostile_code_is_read_quickly(code):
    start = time.monotonic()
    extract(code, "s", PAGE)
    # Sanity gate against catastrophic backtracking (ReDoS), which would run for
    # minutes. The generous bound tolerates slow/loaded shared CI runners.
    assert time.monotonic() - start < 20


# ---------------------------------------------------------------------------
# Whole target
# ---------------------------------------------------------------------------

def _engine(js: str, robots: str = "", name: str = "app.js") -> ScanEngine:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(200, html=f'<script src="/{name}"></script>')
        if path == f"/{name}":
            return httpx.Response(200, text=js, headers={"content-type": "text/javascript"})
        if path == "/robots.txt" and robots:
            return httpx.Response(200, text=robots)
        return httpx.Response(404)

    eng = ScanEngine("https://t.test", rate_delay=0)
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    return eng


def test_result_is_cached_on_the_engine():
    eng = _engine('fetch("/feed")')
    assert eng.get_js_endpoints() == [Endpoint("/feed", "GET", (), "https://t.test/app.js", "https://t.test")]
    assert eng.get_js_endpoints() is eng.get_js_endpoints()


def test_library_builds_are_not_the_sites_code():
    assert _engine('fetch("/feed")', name="jquery-3.7.1.min.js").get_js_endpoints() == []


def test_only_plain_reads_with_parameters_are_tested():
    eng = _engine(
        'fetch(`/users/${id}/posts?sort=${s}`);fetch("/feed");fetch("/save?x=1",{method:"POST"});'
        'fetch("/maybe?x=1",opts);fetch("/item/delete?id="+i);fetch("/logout?next="+n);'
        'fetch("https://api.t.test/x?y=1");fetch("/private/list?id="+i)',
        robots="User-agent: *\nDisallow: /private/\n")
    assert urls_to_test(eng) == ["https://t.test/users/1/posts?sort=1"]


def test_ignore_robots_lifts_the_rule():
    eng = _engine('fetch("/private/list?id="+i)', robots="User-agent: *\nDisallow: /private/\n")
    eng.ignore_robots = True
    assert urls_to_test(eng) == ["https://t.test/private/list?id=1"]


def test_sites_without_code_give_nothing():
    eng = ScanEngine("https://t.test", rate_delay=0)
    eng._crawl_result = CrawlResult(pages={"https://t.test/": ""})
    assert eng.get_js_endpoints() == [] and urls_to_test(eng) == []


def test_injection_modules_test_the_parameters_found_in_the_code():
    """A single-page application links to nothing: its API is only reachable through its bundle."""
    from scanner.vulns import sqli_detect
    from scanner.vulns._common import iter_injectors, param_urls

    js = 'n.get("/api/items",{params:{category:e}})'

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, html='<div id="root"></div><script src="/app.js"></script>')
        if request.url.path == "/app.js":
            return httpx.Response(200, text=js, headers={"content-type": "text/javascript"})
        if request.url.path == "/api/items":
            if "'" in request.url.params.get("category", ""):
                return httpx.Response(500, text="You have an error in your SQL syntax; check the manual")
            return httpx.Response(200, json=[])
        return httpx.Response(404)

    eng = ScanEngine("https://t.test", rate_delay=0)
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    assert param_urls(eng) == ["https://t.test/api/items?category=1"]
    assert [i.param for i in iter_injectors(eng)] == ["category"]
    assert any(f.severity.value in ("high", "critical") and "category" in f.title + f.description
               for f in sqli_detect.run(eng))


def test_coverage_counts_the_inputs_found_in_the_code():
    from scanner.output.coverage import from_engine

    eng = _engine('fetch("/find?q="+a+"&page="+b)')
    assert from_engine(eng)["surface"]["script_urls"] == 0       # nothing read yet, nothing fetched
    eng.get_js_endpoints()
    surface = from_engine(eng)["surface"]
    assert (surface["script_urls"], surface["params"], surface["unsent_requests"]) == (1, 2, 0)


def test_coverage_says_what_was_not_sent(tmp_path, capsys):
    from scanner.output import console
    from scanner.output.coverage import from_engine
    from scanner.output.report_html import _coverage_section_html

    eng = _engine('n.post("/cart",{qty:e});n.delete("/cart/1");fetch("/find?q="+a)')
    eng.get_js_endpoints()
    ledger = from_engine(eng)
    assert ledger["surface"]["unsent_requests"] == 2
    ledger["surface"]["crawled"] = True
    assert "2 request(s) that change data" in _coverage_section_html(ledger)
    console.print_coverage(ledger)
    assert "2 request(s) that change data" in " ".join(capsys.readouterr().out.split())


def test_a_path_already_read_with_its_base_url_is_not_listed_again():
    assert _found('const c=axios.create({baseURL:"/v9"});c.get("/users");x="/admin"') == ["GET /v9/users", "/v9", "/admin"]


# ---------------------------------------------------------------------------
# GraphQL operations written in the code
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("doc, expected", [
    # (operation, name, fields, variables)
    ("query { me { id name } }", ("query", "", ("me",), ())),
    ("{ me { id } }", ("query", "", ("me",), ())),                      # shorthand anonymous query
    ("mutation CreateUser($input: UserInput!){ createUser(input: $input){ id } }",
     ("mutation", "CreateUser", ("createUser",), ("input",))),
    ("query GetUser($id: ID!){ user(id: $id){ id email ...UserFields } }",
     ("query", "GetUser", ("user",), ("id",))),                        # fragment spread is skipped
    ("query ($q: String){ search(q:$q){ ... on Post { title } ... on User { name } } }",
     ("query", "", ("search",), ("q",))),                              # inline-fragment types are skipped
    ("subscription OnMsg { messageAdded { body } }",
     ("subscription", "OnMsg", ("messageAdded",), ())),
    ("query {\n  # a comment\n  u: user(id: 1){ id }\n}",
     ("query", "", ("user",), ())),                                    # comment stripped, alias resolved
])
def test_parse_graphql_single_operation(doc, expected):
    op, = parse_graphql(doc)
    assert (op.operation, op.name, op.fields, op.variables) == expected


def test_parse_graphql_multiple_operations_and_fragment():
    ops = parse_graphql("fragment F on User { id }  query A { me { ...F } } "
                        "mutation B($x: ID!){ del(id:$x){ ok } }")
    assert [(o.operation, o.name) for o in ops] == [("query", "A"), ("mutation", "B")]
    assert ops[1].variables == ("x",)


def test_parse_graphql_ignores_a_field_named_query():
    """A selection field literally called `query` must not start a bogus operation."""
    op, = parse_graphql("query Q { query count }")
    assert op.name == "Q" and op.fields == ("query", "count")


def test_parse_graphql_nothing_when_no_document():
    assert parse_graphql("const x = 1;") == []


def test_extract_graphql_from_tagged_templates():
    code = ("const Q = gql`query GetUser($id: ID!){ user(id:$id){ id } }`;"
            "const M = graphql`mutation SetRole($uid: ID!, $role: String!){ setRole(userId:$uid, role:$role){ ok } }`;")
    ops = extract_graphql_ops(code, "app.js", "https://t/")
    assert [(o.operation, o.name, o.variables) for o in ops] == [
        ("query", "GetUser", ("id",)),
        ("mutation", "SetRole", ("uid", "role")),
    ]
    assert all(o.source == "app.js" and o.page == "https://t/" for o in ops)


def test_extract_graphql_from_request_body_merges_sent_variables():
    code = ('fetch("/graphql",{method:"POST",body:JSON.stringify('
            '{query:"mutation Pay($amt: Int!){ charge(amount:$amt){ id } }",variables:{amt:total,currency:cur}})})')
    op, = extract_graphql_ops(code, "app.js", "https://t/")
    assert op.operation == "mutation" and op.name == "Pay"
    assert op.variables == ("amt", "currency")       # declared $amt plus the extra key the client sends


def test_extract_graphql_variables_do_not_bleed_between_sibling_calls():
    code = ('fetch("/graphql",{method:"POST",body:JSON.stringify({query:"mutation P($amt:Int!){pay(a:$amt){id}}",'
            'variables:{amt:x}})});'
            'fetch("/graphql",{method:"POST",body:JSON.stringify({query:"{ me { id } }"})})')
    ops = extract_graphql_ops(code, "app.js", "https://t/")
    anon = [o for o in ops if o.name == ""][0]
    assert anon.variables == ()                       # the earlier call's variables must not leak in


def test_merge_graphql_ops_unions_variables_and_dedupes():
    a = GraphQLOperation("mutation", "Pay", ("charge",), ("amt",), "a.js")
    b = GraphQLOperation("mutation", "Pay", ("charge",), ("currency",), "b.js")
    merged = _merge_graphql_ops([a, b])
    assert len(merged) == 1 and merged[0].variables == ("amt", "currency") and merged[0].source == "a.js"


def test_graphql_operation_str_is_readable():
    op = GraphQLOperation("mutation", "SetRole", ("setRole",), ("uid", "role"))
    assert str(op) == "mutation SetRole($uid, $role) { setRole }"


def test_collect_graphql_ops_is_available_on_the_engine():
    code = 'const Q = gql`query Me { me { id } }`;'

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(200, html='<script src="/app.js"></script>')
        if request.url.path == "/app.js":
            return httpx.Response(200, text=code, headers={"content-type": "text/javascript"})
        return httpx.Response(404)

    eng = ScanEngine("https://t.test", rate_delay=0)
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    ops = eng.get_graphql_ops()
    assert [(o.operation, o.name) for o in ops] == [("query", "Me")]
    assert eng.get_graphql_ops() is eng.get_graphql_ops()      # cached


def test_parse_graphql_skips_braces_inside_string_arguments():
    """A `{` inside a string argument must not be read as a nested selection set."""
    op, = parse_graphql('query { user(filter: "a { b }") { id } }')
    assert op.fields == ("user",)


def test_parse_graphql_handles_block_strings():
    op, = parse_graphql('query { search(q: """multi { } line""") { id } }')
    assert op.fields == ("search",)


def test_parse_graphql_tolerates_an_unterminated_string():
    """A document cut off mid-string must not raise or hang; it reads what it can."""
    op, = parse_graphql('query { x(q: """never closes { ')
    assert op.operation == "query" and op.fields == ("x",)


def test_collect_graphql_ops_reads_source_maps_and_skips_libraries():
    from scanner.scripts import Script
    from scanner.source_maps import SourceFile, SourceMap

    eng = _FakeCrawlEngine({"https://t/": '<script src="/app.js"></script>'})
    eng.get_scripts = lambda: {
        "https://t/app.js": Script("https://t/app.js", 'gql`query InBundle { a }`', "https://t/"),
        # A library-looking URL is treated as a vendor build, not the site's own code.
        "https://t/jquery-3.7.1.min.js": Script("https://t/jquery-3.7.1.min.js",
                                                'gql`query InLib { b }`', "https://t/"),
    }
    eng.get_source_maps = lambda: [SourceMap(
        "https://t/app.js.map", Script("https://t/app.js", "", "https://t/"),
        (SourceFile("src/ops.ts", 'graphql`mutation FromMap($id: ID!){ del(id:$id){ ok } }`'),))]
    ops = {o.name for o in eng.get_graphql_ops()}
    assert "InBundle" in ops and "FromMap" in ops
    assert "InLib" not in ops                      # a library build is not the site's own code


def test_parse_graphql_root_level_fragments_are_skipped():
    """A fragment spread or inline fragment at the top of a selection set is not read as a field."""
    op, = parse_graphql("query { ...Header me { id } ... on Query { stats } }")
    assert op.fields == ("me",)


def test_parse_graphql_handles_escaped_quotes_in_strings():
    op, = parse_graphql(r'query { x(q: "a\"b") { id } }')
    assert op.fields == ("x",)


def test_parse_graphql_skips_an_operation_directive():
    op, = parse_graphql('query Live @defer(label: "x") { feed { id } }')
    assert op.name == "Live" and op.fields == ("feed",)


def test_extract_graphql_ignores_an_unterminated_body_string():
    assert extract_graphql_ops('fetch("/graphql",{body:JSON.stringify({query:"query Oops { a ') == []
