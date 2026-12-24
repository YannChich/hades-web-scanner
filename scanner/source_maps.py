"""
source_maps — finds and reads the source maps of the target's own scripts, once per scan.

A source map (``app.js.map``) tells developer tools how a minified bundle maps back to the files it
was built from. It lists their paths and usually embeds their full text. Two modules need the maps
(``sourcemap_exposure`` reports them, ``secrets_scan`` looks for credentials in the recovered code),
so they are read here and cached on the engine (see ``ScanEngine.get_source_maps``).

A map is located the way a browser does it: the ``SourceMap`` response header, then the
``//# sourceMappingURL=`` comment, which may hold the whole map as a ``data:`` URI. Outside the passive
profile and safe mode, a script that announces nothing usable also gets one guess: ``<script>.map``.
A response only counts when it parses as a source map, so a site answering 200 to everything can't
produce a false one.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote_to_bytes, urljoin, urlparse, urlunparse

import httpx
from loguru import logger

if TYPE_CHECKING:
    from scanner.engine import ScanEngine
    from scanner.scripts import Script

MAX_MAPS = 20
MAX_MAP_BYTES = 10_000_000

_TIMEOUT = 15.0

# The comment ends its line; the last one wins (a bundler may leave those of the files it merged).
_REFERENCE_RE = re.compile(r"//[#@][ \t]*sourceMappingURL=([^\s'\"`]+)[ \t]*$", re.MULTILINE)
# Servers may prefix JSON with this line to make it unusable as a script; browsers skip it.
_XSSI_PREFIX = ")]}'"


# Files that a bundler or a dependency put in the map, as opposed to the site's own code.
_THIRD_PARTY_PATH_RE = re.compile(
    r"(?:^|/)(?:node_modules|bower_components|jspm_packages|\.yarn|\.pnpm)/"
    r"|^\(?webpack\)?/|^external[ %]|^\x00|^\\0|^(?:vite|rollup|commonjsHelpers)\b", re.IGNORECASE)


@dataclass(frozen=True)
class SourceFile:
    """One original file listed by a source map; *content* is None when the map only names it."""
    path: str
    content: str | None


@dataclass(frozen=True)
class SourceMap:
    """A source map the target serves."""
    url: str                       # '' when the map is embedded in the script itself
    script: Script
    files: tuple[SourceFile, ...]
    guessed: bool = False          # found by trying <script>.map, not announced by the script

    @property
    def label(self) -> str:
        """How to name this map in a report."""
        return self.url or f"{self.script.url} (inline source map)"

    def own_files(self) -> list[SourceFile]:
        """The files written for this site, with readable paths: no dependency, no bundler glue."""
        if self.script.is_library:
            return []
        files = [SourceFile(_clean_path(f.path), f.content) for f in self.files]
        return [f for f in files if not _THIRD_PARTY_PATH_RE.search(f.path)]


def _clean_path(path: str) -> str:
    """Drop the scheme bundlers put before a path: ``webpack://shop/./src/a.js`` → ``./src/a.js``."""
    return re.sub(r"^(?:webpack(?:-internal)?|ng|rollup|turbopack)://[^/]*/|^file://", "", path)


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def _files(data: Any) -> list[SourceFile] | None:
    """The files listed by a decoded map, or None when *data* is not a version 3 source map."""
    if not isinstance(data, dict) or str(data.get("version")) != "3":
        return None
    sections = data.get("sections")
    if isinstance(sections, list):               # indexed map: a list of ordinary ones
        parts = [_files(s.get("map")) for s in sections if isinstance(s, dict)]
        return [f for part in parts if part for f in part]
    sources, contents = data.get("sources"), data.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(data.get("mappings"), str):
        return None
    contents = contents if isinstance(contents, list) else []
    contents = contents + [None] * (len(sources) - len(contents))
    root = data.get("sourceRoot")
    prefix = root.rstrip("/") + "/" if isinstance(root, str) and root else ""
    return [SourceFile(source if "://" in source else prefix + source,
                       content if isinstance(content, str) and content.strip() else None)
            for source, content in zip(sources, contents, strict=False) if isinstance(source, str)]


def parse(text: str) -> tuple[SourceFile, ...]:
    """The original files listed by a source map; empty when *text* is not one (or lists none)."""
    text = text.lstrip("\ufeff \t\r\n")
    if text.startswith(_XSSI_PREFIX):
        text = text.partition("\n")[2]
    if not text.startswith("{"):
        return ()
    try:
        return tuple(_files(json.loads(text)) or ())
    except (ValueError, RecursionError):
        return ()


def _decode_data_uri(uri: str) -> str:
    """The text held by a ``data:`` URI, or '' when it can't be decoded."""
    meta, _, payload = uri.partition(",")
    raw = unquote_to_bytes(payload)
    if meta.lower().endswith(";base64"):
        try:
            raw = base64.b64decode(raw + b"=" * (-len(raw) % 4))
        except binascii.Error:
            return ""
    return raw.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def reference(script: Script) -> str:
    """What the script announces as its source map (URL or ``data:`` URI), or ''."""
    if script.map_header:
        return script.map_header.strip()
    found = _REFERENCE_RE.findall(script.text)
    return found[-1] if found else ""


def _candidates(script: Script, ref: str, guess: bool) -> list[tuple[str, bool]]:
    """(URL, guessed) pairs to try for one script, limited to the host serving the script."""
    out: list[tuple[str, bool]] = []
    if ref:
        try:
            url = urljoin(script.url, ref)
            if urlparse(url).netloc == urlparse(script.url).netloc:
                out.append((url, False))
        except ValueError:
            pass
    parts = urlparse(script.url)
    if guess and parts.path.lower().endswith((".js", ".mjs")):
        sibling = urlunparse(parts._replace(path=parts.path + ".map", params="", query="", fragment=""))
        if sibling not in [url for url, _ in out]:
            out.append((sibling, True))
    return out


def _fetch(engine: ScanEngine, url: str) -> tuple[SourceFile, ...]:
    try:
        resp = engine.request("GET", url, timeout=_TIMEOUT)
    except (httpx.HTTPError, httpx.InvalidURL, httpx.CookieConflict) as exc:
        logger.debug(f"source_maps: GET {url} → {exc}")
        return ()
    if (resp.status_code != 200 or len(resp.content) > MAX_MAP_BYTES
            or resp.url.host != httpx.URL(url).host):
        return ()
    return parse(resp.text)


def collect_source_maps(engine: ScanEngine) -> list[SourceMap]:
    """Read the source map of every first-party script that has one (at most ``MAX_MAPS``)."""
    guess = engine.profile != "passive" and not engine.is_safe_mode()
    maps: list[SourceMap] = []
    for script in engine.get_scripts().values():
        if len(maps) >= MAX_MAPS:
            logger.info(f"source_maps: stopped after {MAX_MAPS} maps")
            break
        ref = reference(script)
        if ref.lower().startswith("data:"):
            files = parse(_decode_data_uri(ref))
            if files:
                maps.append(SourceMap("", script, files))
            continue
        for url, guessed in _candidates(script, ref, guess):
            files = _fetch(engine, url)
            if files:
                maps.append(SourceMap(url, script, files, guessed))
                break
    return maps
