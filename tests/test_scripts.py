"""The shared collection of the target's own JavaScript files (scanner/scripts.py)."""
from __future__ import annotations

from unittest.mock import MagicMock

import httpx
from _support import ScanEngine

from scanner.crawler import CrawlResult
from scanner.scripts import MAX_SCRIPT_BYTES, MAX_SCRIPTS, script_urls

JS = {"content-type": "application/javascript"}


def _engine(pages, handler, sent=None):
    def handle(request: httpx.Request) -> httpx.Response:
        if sent is not None:
            sent.append(str(request.url))
        return handler(request)

    eng = ScanEngine("https://t", rate_delay=0)
    eng.get_crawl = MagicMock(return_value=CrawlResult(pages=pages))
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    return eng


class TestScriptUrls:
    def test_resolves_and_deduplicates_in_document_order(self):
        html = ('<script src="/b.js"></script><script src=a.js></script>'
                '<script src="/b.js#x"></script><script>inline()</script>')
        assert script_urls(html, "https://t/app/") == ["https://t/b.js", "https://t/app/a.js"]

    def test_other_hosts_and_schemes_are_left_alone(self):
        html = ('<script src="https://cdn.example/x.js"></script><script src="//cdn.example/y.js"></script>'
                '<script src="data:text/javascript,1"></script><script src="https://t.evil/z.js"></script>')
        assert script_urls(html, "https://t/") == []

    def test_preloaded_modules_count_but_other_links_do_not(self):
        html = ('<link rel="modulepreload" href="/m.js"><link rel="preload" as="script" href="/p.js">'
                '<link rel="preload" as="font" href="/f.woff2"><link rel="stylesheet" href="/s.css">')
        assert script_urls(html, "https://t/") == ["https://t/m.js", "https://t/p.js"]

    def test_base_href_is_honoured(self):
        html = '<base href="/static/"><script src="app.js"></script>'
        assert script_urls(html, "https://t/deep/page") == ["https://t/static/app.js"]

    def test_malformed_page_url_yields_nothing(self):
        assert script_urls('<script src="/a.js"></script>', "http://[/bad") == []

    def test_malformed_reference_is_skipped(self):
        html = '<script src="http://[bad/x.js"></script><script src="/ok.js"></script>'
        assert script_urls(html, "https://t/") == ["https://t/ok.js"]


class TestGetScripts:
    def test_downloaded_once_and_shared(self):
        sent: list[str] = []
        page = '<script src="/a.js"></script>'
        eng = _engine({"https://t/": page, "https://t/2": page},
                      lambda r: httpx.Response(200, text="var a", headers={**JS, "SourceMap": "a.map"}), sent)
        scripts = eng.get_scripts()
        assert eng.get_scripts() is scripts
        assert sent == ["https://t/a.js"]
        script = scripts["https://t/a.js"]
        assert (script.text, script.page, script.map_header) == ("var a", "https://t/", "a.map")

    def test_html_shell_error_status_and_oversize_are_ignored(self):
        def handler(request):
            return {
                "/shell.js": httpx.Response(200, html="<html>app</html>"),
                "/gone.js": httpx.Response(404, text="no"),
                "/huge.js": httpx.Response(200, content=b"x" * (MAX_SCRIPT_BYTES + 1), headers=JS),
                "/ok.js": httpx.Response(200, text="ok", headers=JS),
            }[request.url.path]

        html = "".join(f'<script src="/{n}.js"></script>' for n in ("shell", "gone", "huge", "ok"))
        assert list(_engine({"https://t/": html}, handler).get_scripts()) == ["https://t/ok.js"]

    def test_script_redirected_to_another_host_is_ignored(self):
        def handler(request):
            if request.url.host == "t":
                return httpx.Response(302, headers={"location": "https://cdn.example/a.js"})
            return httpx.Response(200, text="cdn", headers=JS)

        assert _engine({"https://t/": '<script src="/a.js"></script>'}, handler).get_scripts() == {}

    def test_one_failing_file_does_not_lose_the_others(self):
        def handler(request):
            if request.url.path == "/bad.js":
                raise httpx.ReadTimeout("slow")
            return httpx.Response(200, text="ok", headers=JS)

        html = '<script src="/bad.js"></script><script src="/ok.js"></script>'
        assert list(_engine({"https://t/": html}, handler).get_scripts()) == ["https://t/ok.js"]

    def test_number_of_files_is_capped(self):
        html = "".join(f'<script src="/{i}.js"></script>' for i in range(MAX_SCRIPTS + 5))
        eng = _engine({"https://t/": html}, lambda r: httpx.Response(200, text="x", headers=JS))
        assert len(eng.get_scripts()) == MAX_SCRIPTS
