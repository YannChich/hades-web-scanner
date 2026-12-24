"""Endpoints read from JavaScript (scanner/js_endpoints.py)."""
from __future__ import annotations

import time

import httpx
import pytest

from scanner.crawler import CrawlResult
from scanner.engine import ScanEngine
from scanner.js_endpoints import Endpoint, _merge, extract, urls_to_test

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
    'fetch("/a".concat(' * 500, 'fetch("/a"' * 3000, "$.get" + " " * 50000, '{baseURL:"/' * 5000,
])
def test_hostile_code_is_read_quickly(code):
    start = time.monotonic()
    extract(code, "s", PAGE)
    assert time.monotonic() - start < 5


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
    assert (surface["script_urls"], surface["params"]) == (1, 2)
