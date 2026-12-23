"""
scripts — the target's own JavaScript files, downloaded once per scan and shared between modules.

The crawler records HTML pages only, so a module that wants to read a bundle has to fetch it. Several
do (leaked secrets, library versions, source maps); this module collects the files for all of them, and
the result is cached on the engine (see ``ScanEngine.get_scripts``) so each file costs one request.

Only first-party files are fetched: those served by the host of the page that references them. A script
on somebody else's CDN is not the target's code and is left alone.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urldefrag, urljoin, urlparse

import httpx
from bs4 import BeautifulSoup, Tag
from loguru import logger

from scanner.html_attrs import attr, rel_tokens

if TYPE_CHECKING:
    from scanner.engine import ScanEngine

# Hard caps so a big site with many bundles can't stall the scan.
MAX_SCRIPTS = 40
MAX_SCRIPT_BYTES = 3_000_000

_TIMEOUT = 10.0


@dataclass(frozen=True)
class Script:
    """One JavaScript file served by the target."""
    url: str               # where it was finally served from
    text: str
    page: str              # the first page that references it
    map_header: str = ""   # value of the SourceMap / X-SourceMap response header, if any


def _loads_script(tag: Tag) -> str:
    """The URL of the JavaScript file *tag* loads, or '' when it loads none."""
    if tag.name == "script":
        return attr(tag, "src").strip()
    rels = rel_tokens(tag)
    if "modulepreload" in rels or ("preload" in rels and attr(tag, "as").strip().lower() == "script"):
        return attr(tag, "href").strip()
    return ""


def script_urls(html: str, page_url: str) -> list[str]:
    """First-party script URLs referenced by one page, absolute, in document order."""
    soup = BeautifulSoup(html, "html.parser")
    base_tag = soup.find("base", href=True)
    out: list[str] = []
    try:
        base = urljoin(page_url, attr(base_tag, "href").strip()) if isinstance(base_tag, Tag) else page_url
        host = urlparse(page_url).hostname
    except ValueError:
        return out
    for tag in soup.find_all(["script", "link"]):
        ref = _loads_script(tag)
        if not ref:
            continue
        try:
            url = urldefrag(urljoin(base, ref)).url
            parts = urlparse(url)
            if parts.scheme in ("http", "https") and parts.hostname == host:
                out.append(url)
        except ValueError:                       # malformed reference: skip it, not the page
            continue
    return list(dict.fromkeys(out))


def collect_scripts(engine: ScanEngine) -> dict[str, Script]:
    """Download the scripts referenced by the crawled pages: {url: Script}, in discovery order."""
    pages_by_url: dict[str, str] = {}
    for page_url, html in engine.get_crawl().pages.items():
        for url in script_urls(html or "", page_url):
            pages_by_url.setdefault(url, page_url)

    if len(pages_by_url) > MAX_SCRIPTS:
        logger.info(f"scripts: {len(pages_by_url)} files referenced, reading the first {MAX_SCRIPTS}")

    scripts: dict[str, Script] = {}
    for url, page_url in list(pages_by_url.items())[:MAX_SCRIPTS]:
        try:
            resp = engine.request("GET", url, timeout=_TIMEOUT)
        except (httpx.HTTPError, httpx.InvalidURL, httpx.CookieConflict) as exc:
            logger.debug(f"scripts: GET {url} → {exc}")
            continue
        if resp.status_code != 200 or len(resp.content) > MAX_SCRIPT_BYTES:
            continue
        # A catch-all site answers a missing script with its HTML shell; a redirect may leave the host.
        if "html" in resp.headers.get("content-type", "").lower() or resp.url.host != httpx.URL(url).host:
            continue
        scripts[url] = Script(
            url=str(resp.url), text=resp.text, page=page_url,
            map_header=resp.headers.get("sourcemap") or resp.headers.get("x-sourcemap") or "")
    logger.debug(f"scripts: read {len(scripts)} of {len(pages_by_url)} first-party script(s)")
    return scripts


def source_blob(engine: ScanEngine) -> str:
    """Every client-side source of the target in one string: each crawled page plus each of its own
    script files. Passive source scanners (leaked secrets, connection strings, bucket names) join the
    pages this way, so a secret that lives only in a bundled ``.js`` is no longer missed."""
    pages = engine.get_crawl().pages
    scripts = engine.get_scripts()
    return "\n".join([*pages.values(), *(s.text for s in scripts.values())])


def client_sources(engine: ScanEngine) -> list[tuple[str, str]]:
    """(url, text) for every crawled page and every first-party script, so a per-source scanner can
    name the exact page or bundle a finding came from."""
    pages = list(engine.get_crawl().pages.items())
    return pages + [(s.url, s.text) for s in engine.get_scripts().values()]
