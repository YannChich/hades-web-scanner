"""Source maps: discovery and parsing (scanner/source_maps.py) and the sourcemap_exposure module."""
from __future__ import annotations

import base64
import json
from unittest.mock import MagicMock

import httpx
import pytest
from _support import ScanEngine, Severity

import config
from scanner import source_maps
from scanner.crawler import CrawlResult
from scanner.scripts import Script
from scanner.source_maps import SourceFile, SourceMap, parse, reference
from scanner.web import sourcemap_exposure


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


class TestSourcemapExposure:
    def _run(self, *maps: SourceMap):
        eng = MagicMock()
        eng.get_source_maps.return_value = list(maps)
        eng.get_scripts.return_value = {}
        return sourcemap_exposure.run(eng)

    def _source_map(self, files, script="https://t/js/app.js"):
        return SourceMap(script + ".map", _script(url=script),
                         tuple(SourceFile(path, content) for path, content in files.items()))

    def test_embedded_code_is_low_and_verified(self):
        finding, = self._run(self._source_map({
            "webpack://shop/./src/cart.ts": "// TODO remove admin bypass",
            "webpack://shop/./node_modules/react/index.js": "module.exports={}",
            "webpack://shop/webpack/bootstrap": "var x",
        }))
        assert finding.severity is Severity.LOW and finding.verified and finding.cwe == "CWE-540"
        assert finding.raw["files"] == ["./src/cart.ts"]
        assert finding.poc == 'curl -sk "https://t/js/app.js.map"'
        assert "TODO" not in str(finding.raw)

    def test_paths_only_is_info(self):
        finding, = self._run(self._source_map({"src/cart.ts": None}))
        assert finding.severity is Severity.INFO
        assert finding.raw["files"] == ["src/cart.ts"] and "1 of the site's own" in finding.description

    @pytest.mark.parametrize("name", [
        "bootstrap.min.js", "bootstrap.bundle.min.js", "jquery-3.7.1.slim.min.js", "vue.global.prod.js",
        "react-dom.production.min.js", "moment-with-locales.min.js", "bootstrap@5.3.3.min.js",
    ])
    def test_public_library_is_info(self, name):
        finding, = self._run(self._source_map({"../../js/src/alert.js": "code"}, f"https://t/vendor/{name}"))
        assert finding.severity is Severity.INFO and finding.raw["files"] == []

    @pytest.mark.parametrize("name", ["vue-app.js", "jquery-checkout.js", "bootstrap-custom.js", "main.min.js"])
    def test_own_script_with_a_library_like_name_is_low(self, name):
        finding, = self._run(self._source_map({"src/a.js": "code"}, f"https://t/js/{name}"))
        assert finding.severity is Severity.LOW

    @pytest.mark.parametrize("path", [
        "file:///home/ci/shop/src/a.ts", "webpack:////Users/jane/shop/a.ts", "C:\\work\\shop\\a.ts",
    ])
    def test_build_machine_path_is_reported(self, path):
        finding, = self._run(self._source_map({path: "code", "src/b.ts": "code"}))
        assert len(finding.raw["build_paths"]) == 1
        assert any(line.startswith("build machine path: ") for line in finding.raw["evidence"])

    def test_inline_map_has_no_url_to_replay(self):
        finding, = self._run(SourceMap("", _script(), (SourceFile("src/a.ts", "code"),)))
        assert finding.poc == "" and "(inline source map)" in finding.raw["evidence"][0]

    def test_both_kinds_are_reported_separately(self):
        findings = self._run(self._source_map({"src/a.ts": "code"}),
                             self._source_map({"a.js": "code"}, "https://t/bootstrap.min.js"))
        assert [f.severity for f in findings] == [Severity.LOW, Severity.INFO]

    def test_long_lists_are_shortened_in_the_evidence(self):
        finding, = self._run(*(self._source_map({f"src/{i}.ts": "x"}, f"https://t/{i}.js") for i in range(12)))
        assert "… and 4 more map(s)" in finding.raw["evidence"]
        assert finding.raw["file_count"] == 12 and len(finding.raw["maps"]) == 12

    def test_nothing_exposed_is_info(self):
        finding, = self._run()
        assert finding.severity is Severity.INFO and "None Exposed" in finding.title

    def test_registered(self):
        assert "scanner.web.sourcemap_exposure" in config.PROFILE_MODULES["passive"]
        assert config.FINDING_TAXONOMY["sourcemap_exposure"]["cwe"] == "CWE-540"
