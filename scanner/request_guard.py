"""
request_guard — per-hop safety rules for every request the engine sends.

The engine's HTTP client follows redirects by itself, so a check made only on the URL a module asked
for says nothing about where the request finally lands. ``RequestGuard`` plugs into httpx's event
hooks, which run for the first request *and* for every redirect hop, and enforces the engagement
scope on each of them: a redirect leading outside ``--scope`` / into ``--deny`` is never followed.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx
from loguru import logger

if TYPE_CHECKING:
    from scanner.scope import ScopeRules

# Key under which the per-request state travels in httpx's ``extensions`` (httpx hands the same
# extensions to every redirect hop, so the state follows the whole chain).
_STATE_KEY = "hades_guard"


class RequestGuard:
    """Applies the scope to each hop of a request. One instance per engine; thread-safe because
    all mutable state lives in the request's own ``extensions``."""

    def __init__(self, scope: ScopeRules | None = None) -> None:
        self._scope = scope

    # ------------------------------------------------------------------
    # Engine side
    # ------------------------------------------------------------------

    def hooks(self) -> dict[str, list[Any]]:
        """The ``event_hooks`` mapping to build an ``httpx.Client`` with."""
        return {"request": [self._on_request], "response": [self._on_response]}

    def send(self, client: httpx.Client, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """Send through *client*, never following a redirect out of scope.

        When a hop is refused, the last in-scope response (the 3xx itself) is returned, exactly as if
        redirects had been disabled: the module still sees the status and ``Location``.
        """
        from scanner.scope import OutOfScopeError  # local import avoids a cycle

        state: dict[str, Any] = {"last": None}
        kwargs["extensions"] = {**(kwargs.get("extensions") or {}), _STATE_KEY: state}
        try:
            return client.request(method, url, **kwargs)
        except OutOfScopeError as exc:
            last = state["last"]
            if last is None:
                raise
            logger.info(f"scope: redirect from {last.request.url} not followed ({exc})")
            return last

    # ------------------------------------------------------------------
    # httpx hooks (called once per hop)
    # ------------------------------------------------------------------

    def _on_request(self, request: httpx.Request) -> None:
        if self._scope is not None:
            self._scope.check(str(request.url))

    def _on_response(self, response: httpx.Response) -> None:
        state = response.request.extensions.get(_STATE_KEY)
        if state is not None:
            state["last"] = response
