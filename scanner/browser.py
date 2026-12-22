"""
browser — shared headless-Chromium (Playwright) plumbing for the modules that need a real
browser (screenshot capture, browser-verified DOM/stored XSS).

Playwright is an *optional* dependency: every entry point degrades gracefully when it (or the
Chromium binary) is absent. ``ensure_chromium()`` is self-healing — if the browser is missing it
runs a one-time, thread-safe ``playwright install chromium`` and retries. ``launch_context()``
builds a context that inherits the scan's identity (User-Agent, cookies, Bearer token, proxy) so a
browser pass sees the same session the httpx client does, under the same scope and with the token kept
on the target's own host.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from typing import TYPE_CHECKING, Any

import httpx
from loguru import logger

from scanner.scope_proxy import ScopeProxy, can_chain

if TYPE_CHECKING:
    from scanner.engine import ScanEngine
    from scanner.scope import ScopeRules

# Hardening flags so headless Chromium runs in CI/containers/locked-down hosts.
_LAUNCH_ARGS = ["--no-sandbox", "--disable-dev-shm-usage"]
# A window the site opens by itself (window.open, target=_blank) starts loading before any filter can be
# attached to it, so a filtered pass forbids new windows altogether. No Hades check needs them.
_NO_POPUPS_ARG = "--block-new-web-contents"
_INSTALL_TIMEOUT = 600          # seconds for the one-time browser download

_install_lock = threading.Lock()
_install_attempted = False


# ---------------------------------------------------------------------------
# Availability / self-healing install
# ---------------------------------------------------------------------------

def _browser_path() -> str | None:
    """Return Chromium's expected executable path, or None if Playwright is unusable/absent."""
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            return p.chromium.executable_path
    except Exception as exc:  # noqa: BLE001 — Playwright not installed or broken
        logger.debug(f"browser: cannot query Playwright: {exc}")
        return None


def chromium_available() -> bool:
    """True if Playwright is importable AND the Chromium binary already exists on disk."""
    path = _browser_path()
    return bool(path and os.path.exists(path))


def ensure_chromium() -> bool:
    """Return True if Chromium is usable, installing it once (thread-safe) if missing."""
    global _install_attempted
    path = _browser_path()
    if path is None:
        return False                       # Playwright itself is not installed
    if os.path.exists(path):
        return True

    with _install_lock:
        if not _install_attempted:
            _install_attempted = True
            logger.warning("browser: Chromium missing — running a one-time "
                           "'playwright install chromium' (~150 MB download)…")
            try:
                subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"],
                               check=False, timeout=_INSTALL_TIMEOUT,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (subprocess.SubprocessError, OSError) as exc:
                logger.warning(f"browser: auto-install failed: {exc}")

    new_path = _browser_path()
    return bool(new_path and os.path.exists(new_path))


# ---------------------------------------------------------------------------
# Context construction (inherits the scan's identity)
# ---------------------------------------------------------------------------

def _parse_cookie_header(cookie_header: str, url: str) -> list[dict[str, str]]:
    """Turn a "k=v; k2=v2" Cookie header into Playwright cookie dicts scoped to *url*."""
    cookies: list[dict[str, str]] = []
    for part in cookie_header.split(";"):
        name, sep, value = part.strip().partition("=")
        if name and sep:
            cookies.append({"name": name.strip(), "value": value.strip(), "url": url})
    return cookies


def launch_context(p: Any, engine: ScanEngine) -> tuple[Any, Any]:
    """Launch headless Chromium and return (browser, context) carrying the scan's identity.

    The context inherits the engine's User-Agent, proxy, cookies and Bearer token so a browser
    pass operates with the same session (incl. authenticated scans) as the httpx client. The
    caller owns the lifecycle and must ``browser.close()``.
    """
    # A page pulls in third-party scripts, images and redirects by itself, so scope and token
    # containment have to be applied to every request the browser makes, not just the page we open.
    scope = getattr(engine, "_scope", None)
    token = getattr(engine, "auth_token", "") or ""
    filtered = scope is not None or bool(token)

    args = [*_LAUNCH_ARGS, _NO_POPUPS_ARG] if filtered else list(_LAUNCH_ARGS)
    launch_kwargs: dict[str, Any] = {"headless": True, "args": args}
    upstream = getattr(engine, "proxy", None)
    if upstream:
        launch_kwargs["proxy"] = {"server": upstream}
    scope_proxy = None
    if scope is not None and can_chain(upstream):
        scope_proxy = ScopeProxy(scope, upstream)
        launch_kwargs["proxy"] = {"server": scope_proxy.url}
    elif scope is not None:
        logger.warning("browser: only an http:// --proxy can be combined with the scope proxy; WebSockets "
                       "and shared workers opened by the site are not checked against the scope")
    try:
        browser = p.chromium.launch(**launch_kwargs)
    except Exception:
        if scope_proxy is not None:
            scope_proxy.stop()
        raise
    if scope_proxy is not None:
        close_browser = browser.close

        def _close(*args: Any, **kwargs: Any) -> None:
            try:
                close_browser(*args, **kwargs)
            finally:
                scope_proxy.stop()

        browser.close = _close

    ua = ""
    try:
        ua = engine._client.headers.get("User-Agent", "")
    except Exception:  # noqa: BLE001 — UA is best-effort
        ua = ""
    # Service workers answer and send requests on their own, outside the page filter.
    context = browser.new_context(ignore_https_errors=True, user_agent=ua or None,
                                  service_workers="block" if filtered else "allow")

    cookie_header = getattr(engine, "cookies", "") or ""
    if cookie_header:
        try:
            context.add_cookies(_parse_cookie_header(cookie_header, engine.url))
        except Exception as exc:  # noqa: BLE001 — bad cookie string must not break the pass
            logger.debug(f"browser: could not seed cookies: {exc}")

    if filtered:
        open_page = context.new_page

        def _new_filtered_page() -> Any:
            # Wrapped rather than hooked on the context's "page" event, which fires too late to
            # cover the page's first navigation.
            page = open_page()
            _filter_page(context, page, engine, scope, token)
            return page

        context.new_page = _new_filtered_page

    return browser, context


def _filter_page(context: Any, page: Any, engine: ScanEngine, scope: ScopeRules | None,
                 token: str) -> None:
    """Apply the engine's per-hop rules (see request_guard) to everything *page* requests.

    Out-of-scope requests are blocked, and the Bearer token is attached on first-party hosts only.
    This uses Chromium's DevTools ``Fetch`` domain rather than Playwright's ``route()``, which never
    sees redirect hops: a redirect could otherwise leave the scope or carry the token away.
    """
    cdp = context.new_cdp_session(page)

    def _on_paused(event: dict[str, Any]) -> None:
        request_id, url = event["requestId"], event["request"]["url"]
        command, params = "Fetch.continueRequest", {"requestId": request_id}
        try:
            if scope is not None:
                scope.check(url)
            # Drop any token inherited from the previous hop, then add it back where it belongs.
            headers = {k: v for k, v in event["request"]["headers"].items()
                       if not (token and k.lower() == "authorization" and v == f"Bearer {token}")}
            if token and engine._guard.is_first_party(url):
                headers.setdefault("Authorization", f"Bearer {token}")
            if headers != event["request"]["headers"]:
                params["headers"] = [{"name": k, "value": v} for k, v in headers.items()]
        except httpx.RequestError as exc:
            logger.debug(f"browser: {exc}")
            command = "Fetch.failRequest"
            params["errorReason"] = "BlockedByClient"
        try:
            cdp.send(command, params)
        except Exception as exc:  # noqa: BLE001 — the page was closed while the request was paused
            logger.debug(f"browser: {command} {url} failed: {exc}")

    cdp.on("Fetch.requestPaused", _on_paused)
    cdp.send("Fetch.enable", {"patterns": [{"urlPattern": "http://*"}, {"urlPattern": "https://*"}]})
