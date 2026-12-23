"""Source maps: discovery and parsing (scanner/source_maps.py)."""
from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock

import httpx
import pytest
from _support import ScanEngine

import config
from scanner import source_maps
from scanner.crawler import CrawlResult
from scanner.scripts import Script
from scanner.source_maps import SourceFile, parse, reference


def _map(sources, contents=None, **extra) -> dict:
    data = {"version": 3, "sources": sources, "names": [], "mappings": "AAAA", **extra}
    if contents is not None:
        data["sourcesContent"] = contents
    return data


def _script(text="", url="https://t/js/app.js", header="") -> Script:
    return Script(url, text, "https://t/", header)


def _engine(files: dict[str, httpx.Response | str], *, profile="full", rate_delay=0.0, sent=None,
            default: httpx.Response | None = None):
    """A site whose home page loads every ``.js`` path of *files*."""
    def handle(request: httpx.Request) -> httpx.Response:
        if sent is not None:
            sent.append(str(request.url))
        answer = files.get(request.url.path, default)
        if answer is None:
            return httpx.Response(404, text="no")
        if isinstance(answer, str):
            return httpx.Response(200, text=answer, headers={"content-type": "text/javascript"})
        return answer

    html = "".join(f'<script src="{path}"></script>' for path in files if path.endswith(".js"))
    eng = ScanEngine("https://t", profile=profile, rate_delay=rate_delay)
    eng._rate_limiter.acquire = lambda: None
    eng.get_crawl = MagicMock(return_value=CrawlResult(pages={"https://t/": html}))
    eng._client = httpx.Client(transport=httpx.MockTransport(handle), follow_redirects=True)
    return eng


class TestParse:
    def test_files_with_and_without_content(self):
        assert parse(json.dumps(_map(["a.js", "b.js", "c.js"], ["A", None]))) == (
            SourceFile("a.js", "A"), SourceFile("b.js", None), SourceFile("c.js", None))

    def test_source_root_is_applied_to_relative_sources_only(self):
        files = parse(json.dumps(_map(["a.js", "webpack:///b.js"], sourceRoot="/src/")))
        assert [f.path for f in files] == ["/src/a.js", "webpack:///b.js"]

    def test_indexed_map(self):
        data = {"version": 3, "sections": [{"offset": {}, "map": _map(["a.js"])},
                                           {"offset": {}, "url": "x.map"}, {"map": _map(["b.js"])}]}
        assert [f.path for f in parse(json.dumps(data))] == ["a.js", "b.js"]

    def test_bom_and_xssi_prefix(self):
        text = json.dumps(_map(["a.js"]))
        assert parse("\ufeff" + text) and parse(")]}'\n" + text)

    @pytest.mark.parametrize("text", [
        "", "<html>not found</html>", "{broken", "[]", '{"version": 3}', '{"error": "not found"}',
        '{"version": 1, "sources": ["a"], "mappings": ""}', '{"version": 3, "sources": ["a"]}',
        json.dumps(_map([])), json.dumps(_map([None])),
    ])
    def test_anything_else_is_rejected(self, text):
        assert parse(text) == ()


class TestReference:
    def test_last_comment_wins(self):
        assert reference(_script("a()\n//# sourceMappingURL=lib.map\nb()\n//# sourceMappingURL=app.js.map\n")) \
            == "app.js.map"

    def test_header_wins_over_the_comment(self):
        assert reference(_script("//# sourceMappingURL=a.map", header="/maps/b.map")) == "/maps/b.map"

    @pytest.mark.parametrize("text", [
        'var s="//# sourceMappingURL=" + name;', 'x="//# sourceMappingURL=a.map";y()', "no comment",
    ])
    def test_code_handling_source_maps_is_not_a_reference(self, text):
        assert reference(_script(text)) == ""


class TestCollect:
    def test_announced_map_is_resolved_against_the_script(self):
        eng = _engine({"/js/app.js": "a()\n//# sourceMappingURL=../maps/app.map",
                       "/maps/app.map": json.dumps(_map(["src/a.ts"], ["code"]))}, profile="passive")
        found, = eng.get_source_maps()
        assert (found.url, found.guessed) == ("https://t/maps/app.map", False)
        assert eng.get_source_maps() is eng.get_source_maps()

    def test_inline_map_needs_no_request(self):
        data = base64.b64encode(json.dumps(_map(["src/a.ts"], ["é"])).encode()).decode().rstrip("=")
        sent: list[str] = []
        eng = _engine({"/app.js": f"a()\n//# sourceMappingURL=data:application/json;charset=utf-8;base64,{data}"},
                      sent=sent)
        found, = eng.get_source_maps()
        assert found.files == (SourceFile("src/a.ts", "é"),)
        assert found.label == "https://t/app.js (inline source map)"
        assert sent == ["https://t/app.js"]

    @pytest.mark.parametrize("uri", ["data:application/json;base64,A", "data:application/json,%7Bbroken", "data:"])
    def test_broken_inline_map_is_ignored(self, uri):
        assert _engine({"/app.js": f"//# sourceMappingURL={uri}"}).get_source_maps() == []

    def test_unannounced_map_is_guessed(self):
        eng = _engine({"/app.js": "a()", "/app.js.map": json.dumps(_map(["src/a.ts"], ["code"]))})
        found, = eng.get_source_maps()
        assert (found.url, found.guessed) == ("https://t/app.js.map", True)

    @pytest.mark.parametrize("options", [{"profile": "passive"}, {"rate_delay": config.SAFE_MODE_RATE_DELAY}])
    def test_nothing_is_guessed_in_passive_or_safe_mode(self, options):
        sent: list[str] = []
        eng = _engine({"/app.js": "a()", "/app.js.map": json.dumps(_map(["a.ts"]))}, sent=sent, **options)
        assert eng.get_source_maps() == []
        assert sent == ["https://t/app.js"]

    def test_map_on_another_host_is_not_requested(self):
        sent: list[str] = []
        eng = _engine({"/app.js": "//# sourceMappingURL=https://maps.internal/app.js.map"},
                      profile="passive", sent=sent)
        assert eng.get_source_maps() == []
        assert sent == ["https://t/app.js"]

    def test_catch_all_site_does_not_produce_a_map(self):
        eng = _engine({"/app.js": "a()"}, default=httpx.Response(200, html="<html>app shell</html>"))
        assert eng.get_source_maps() == []

    def test_oversize_map_and_network_error(self, monkeypatch):
        monkeypatch.setattr(source_maps, "MAX_MAP_BYTES", 10)
        eng = _engine({"/app.js": "a()", "/app.js.map": json.dumps(_map(["a.ts"]))})
        assert eng.get_source_maps() == []

        eng = _engine({"/app.js": "//# sourceMappingURL=http://[bad"})
        eng.get_scripts()
        eng.request = MagicMock(side_effect=httpx.ReadTimeout("slow"))
        assert eng.get_source_maps() == []

    def test_number_of_maps_is_capped(self, monkeypatch):
        monkeypatch.setattr(source_maps, "MAX_MAPS", 2)
        files: dict[str, httpx.Response | str] = {}
        for i in range(4):
            files |= {f"/{i}.js": "a()", f"/{i}.js.map": json.dumps(_map(["a.ts"]))}
        assert len(_engine(files).get_source_maps()) == 2
