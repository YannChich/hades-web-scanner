"""
request_guard — per-hop safety rules for every request the engine sends.

The engine's HTTP client follows redirects by itself, so a check made only on the URL a module asked
for says nothing about where the request finally lands. ``RequestGuard`` plugs into httpx's event
hooks, which run for the first request *and* for every redirect hop, and enforces two rules there:

* **Scope** — a redirect leading outside ``--scope`` / into ``--deny`` is never followed.
* **Operator credentials stay with the target** — the session given with ``--cookies`` /
  ``--auth-token`` is sent to the target's own host only. Hades also talks to third parties (the
  Wayback Machine, cloud buckets, script CDNs, linked sites, possibly dangling subdomains); handing
  them the tester's session would leak it. Conversely httpx drops a ``Cookie`` header on *every*
  redirect, even ``/`` → ``/dashboard`` on the same host, which silently logged the scan out; the
  session is restored on those hops.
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

    def __init__(self, target_url: str, scope: ScopeRules | None = None,
                 cookies: str | None = None, auth_token: str | None = None) -> None:
        self._scope = scope
        self._target = httpx.URL(target_url)
        self._cookies = cookies or None
        self._bearer = f"Bearer {auth_token}" if auth_token else None

    def is_first_party(self, url: httpx.URL | str) -> bool:
        """True when *url* may receive the operator's session.

        Same host as the target (any port, as browsers do for cookies), or its ``www.`` twin since
        sites routinely canonicalise between the two. Other subdomains are excluded on purpose: a
        dangling one may belong to someone else. An HTTPS target's session is never sent over
        cleartext HTTP.
        """
        url = httpx.URL(url)
        if self._target.scheme == "https" and url.scheme != "https":
            return False
        return _bare_host(url) == _bare_host(self._target)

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

        # ``cookie``/``bearer`` are the static credentials of this chain, learnt at the first hop.
        # A header the calling module set itself (a tampered JWT, an emptied cookie…) takes the
        # operator's place for the whole chain, so its test isn't undone by a redirect.
        explicit = httpx.Headers(kwargs.get("headers"))
        state: dict[str, Any] = {"last": None, "first": True, "cookie": None, "bearer": None,
                                 "own_cookie": "cookie" in explicit,
                                 "own_auth": "authorization" in explicit}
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
        state = request.extensions.get(_STATE_KEY)
        if state is not None:
            self._contain_credentials(request, state)

    def _contain_credentials(self, request: httpx.Request, state: dict[str, Any]) -> None:
        """Strip the operator's session from third-party hops; restore it on the target's own."""
        headers = request.headers
        first, state["first"] = state["first"], False
        if not self.is_first_party(request.url):
            if self._cookies and not state["own_cookie"] and headers.get("cookie") == self._cookies:
                del headers["Cookie"]
            if self._bearer and not state["own_auth"] and headers.get("authorization") == self._bearer:
                del headers["Authorization"]
            return
        if first:
            if self._cookies or state["own_cookie"]:
                state["cookie"] = headers.get("cookie")
            if self._bearer and not state["own_auth"]:
                state["bearer"] = headers.get("authorization")
            return
        # A redirect hop. Session cookies held in the client's jar (--login-url) are re-added by
        # httpx itself and may have just been rotated, so only static ones are restored here.
        if state["cookie"] is not None:
            headers["Cookie"] = state["cookie"]
        if state["bearer"] is not None:
            headers["Authorization"] = state["bearer"]

    def _on_response(self, response: httpx.Response) -> None:
        state = response.request.extensions.get(_STATE_KEY)
        if state is not None:
            state["last"] = response


def _bare_host(url: httpx.URL) -> str:
    return url.host.lower().rstrip(".").removeprefix("www.")
