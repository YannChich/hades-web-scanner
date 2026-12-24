"""
sourcemap_exposure — source maps served in production, which give away the original code (CWE-540).

Front-end code is shipped minified, but the build also produces source maps that turn it back into the
files the developers wrote: names, comments, unreleased features, internal endpoints, sometimes
credentials. They belong on the developers' machines and in the error tracker, not on the public site.

The maps themselves are found and read by ``scanner/source_maps.py``. This module tells apart:

* a map that embeds the site's own code → LOW: anyone can rebuild those files;
* a map that only names files, or only covers public libraries → INFO. ``bootstrap.min.js.map``, copied
  to countless sites along with Bootstrap, reveals nothing.

Detection only: Hades downloads what a browser's developer tools would. Credentials found in the
recovered code are reported by ``secrets_scan``.
"""
from __future__ import annotations

import re

from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, ScanEngine, Severity
from scanner.source_maps import SourceMap

MODULE = "sourcemap_exposure"

_MAX_EXAMPLES = 8

# An absolute path on the machine that built the bundle (developer or CI account, project layout).
_BUILD_PATH_RE = re.compile(r"/?(?:/(?:home|Users|root|builds|var|opt|srv|workspace)/|[A-Za-z]:[\\/])")


def _evidence(maps: list[SourceMap], paths: list[str], build_paths: list[str]) -> list[str]:
    lines = [ev.note(f"{m.label} → {len(m.files)} original file(s)"
                     + (", not announced by the script" if m.guessed else ""))
             for m in maps[:_MAX_EXAMPLES]]
    if len(maps) > _MAX_EXAMPLES:
        lines.append(ev.note(f"… and {len(maps) - _MAX_EXAMPLES} more map(s)"))
    if paths:
        lines.append(ev.note("files: " + ", ".join(paths[:_MAX_EXAMPLES])))
    if build_paths:
        lines.append(ev.note(f"build machine path: {build_paths[0]}"))
    return lines


def _raw(maps: list[SourceMap], paths: list[str]) -> dict:
    build_paths = [p for p in paths if _BUILD_PATH_RE.match(p)]
    raw = {
        "maps": [{"url": m.url, "script": m.script.url, "files": len(m.files), "guessed": m.guessed}
                 for m in maps],
        "files": paths[:50], "file_count": len(paths), "build_paths": build_paths[:5],
        "confidence": "high", "verified": True,
        "verification": "source map downloaded and parsed",
        "evidence": _evidence(maps, paths, build_paths),
    }
    url = next((m.url for m in maps if m.url), "")
    if url:
        raw["url"] = url
    return raw


def run(engine: ScanEngine) -> list[Finding]:
    maps = engine.get_source_maps()
    if not maps:
        count = len(engine.get_scripts())
        return [Finding(MODULE, "Source Maps: None Exposed",
                        f"Checked {count} script(s) served by the site; none has a reachable source map.",
                        Severity.INFO, "", {"scripts": count, "confidence": "high"})]

    exposing: list[SourceMap] = []
    harmless: list[SourceMap] = []
    code: list[str] = []                 # own files whose code is embedded
    named: list[str] = []                # own files that are only named
    for source_map in maps:
        own = {f.path: f.content is not None for f in source_map.own_files()}
        embedded = [path for path, has_code in own.items() if has_code]
        if embedded:
            exposing.append(source_map)
            code += embedded
        else:
            harmless.append(source_map)
            named += own
    code, named = list(dict.fromkeys(code)), list(dict.fromkeys(named))

    findings: list[Finding] = []
    if exposing:
        logger.info(f"sourcemap_exposure: {len(code)} original file(s) exposed by {len(exposing)} map(s)")
        findings.append(Finding(
            MODULE, "Original Source Code Exposed by Source Maps",
            f"{len(exposing)} source map(s) served by the site embed the original code of {len(code)} of its "
            "own files. Anyone can rebuild them as the developers wrote them, comments included, which makes "
            "it much easier to find hidden features, internal endpoints and client-side flaws (CWE-540).",
            Severity.LOW,
            "Do not deploy *.map files: turn source maps off for production builds, or generate 'hidden' ones "
            "and upload them only to the error tracker. Block *.map on the web server meanwhile, and review "
            "the exposed code for secrets.",
            _raw(exposing, code)))
    if harmless:
        findings.append(Finding(
            MODULE, "Source Maps Reachable Without the Site's Code",
            f"{len(harmless)} source map(s) are reachable but embed none of the site's own code: they cover "
            "public libraries or only name files"
            + (f" ({len(named)} of the site's own file paths are disclosed)." if named else "."),
            Severity.INFO,
            "Leave *.map files out of production deployments.",
            _raw(harmless, named)))
    return findings
