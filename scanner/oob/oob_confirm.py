"""
oob_confirm — shared out-of-band (OAST) confirmation helper for the in-band detection modules.

Hades detects SSRF and XXE *in-band* by default: it flags an issue only when the response itself
carries server-fetched content (cloud metadata, ``/etc/passwd``, an expanded XML entity). That is
safe and needs no infrastructure, but it misses *blind* instances (no reflection) and it cannot, on
its own, upgrade a suspicion to hard proof.

This helper closes that gap **without changing the default behaviour**. When — and only when — BOTH

  * ``--exploit`` is set (the operator explicitly authorised active confirmation), and
  * an OOB callback host is configured (``--oob-host`` / ``HADES_OOB_HOST``)

are present, a module may mint a unique callback URL, inject a payload that makes the *server* fetch
it, wait briefly, and mark the finding ``verified`` **only** when a real interaction is recorded on
the listener. No callback ⇒ nothing changes. This never fabricates a result: proof is a genuine
inbound HTTP hit from the target, correlated by a single-use token.

Detection stays in-band by default; this is purely a confidence upgrade to *proof* on an authorised
target. It deliberately does NOT auto-start a public tunnel (that is the ``oob_scan`` profile's job):
the gate is an explicit, reachable host so the behaviour is predictable.
"""
from __future__ import annotations

import os
import time

from loguru import logger

from scanner.oob.listener import Interaction, OOBListener

# Default seconds to wait for callbacks after injecting (override via engine.oob_wait).
_GRACE = 8.0


def _safe_mode(engine) -> bool:
    try:
        return bool(engine.is_safe_mode())
    except AttributeError:
        return False


def _resolve_host(engine) -> str | None:
    """The explicit OOB callback host, or None. Checks the engine then the environment."""
    host = getattr(engine, "oob_host", None) or os.environ.get("HADES_OOB_HOST") or None
    return host or None


def _resolve_port(engine) -> int:
    try:
        return int(getattr(engine, "oob_port", 0) or os.environ.get("HADES_OOB_PORT") or 0)
    except (TypeError, ValueError):
        return 0


def oob_confirmation_enabled(engine) -> bool:
    """True iff OOB confirmation is both *authorised* and *configured*.

    Requires active mode (``--exploit``) AND an explicit reachable callback host, and never fires in
    safe mode. This is the single gate every caller checks before doing any OOB work.
    """
    if _safe_mode(engine):
        return False
    if not getattr(engine, "exploit", False):
        return False
    return _resolve_host(engine) is not None


class OOBConfirmer:
    """Lifecycle wrapper around an :class:`OOBListener` for in-band modules.

    Typical use::

        with OOBConfirmer(engine) as oob:
            if oob.enabled:
                token, url = oob.mint()
                inject(url)                 # make the server fetch `url`
                oob.wait()                  # one shared grace period
                if oob.hit(token):          # a real callback arrived → proof
                    ...

    ``enabled`` is False (and all methods are safe no-ops) whenever the gate is not met or the
    listener could not bind, so callers never need their own try/except around it.
    """

    def __init__(self, engine) -> None:
        self.engine = engine
        self._gate = oob_confirmation_enabled(engine)
        self._host = _resolve_host(engine)
        self._port = _resolve_port(engine)
        self._listener: OOBListener | None = None
        try:
            self._wait = float(getattr(engine, "oob_wait", _GRACE))
        except (TypeError, ValueError):
            self._wait = _GRACE

    # -- lifecycle ---------------------------------------------------------
    def start(self) -> "OOBConfirmer":
        if not self._gate:
            return self
        try:
            listener = OOBListener(public_host=self._host, port=self._port)
            listener.start()
        except OSError as exc:
            logger.warning(f"oob_confirm: could not start the callback listener: {exc}")
            self._listener = None
            return self
        self._listener = listener
        return self

    def stop(self) -> None:
        if self._listener is not None:
            self._listener.stop()
            self._listener = None

    def __enter__(self) -> "OOBConfirmer":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.stop()

    # -- use ---------------------------------------------------------------
    @property
    def enabled(self) -> bool:
        """True only when the gate passed AND the listener is actually running."""
        return self._listener is not None

    @property
    def base_url(self) -> str:
        return self._listener.base_url if self._listener is not None else ""

    def mint(self) -> tuple[str, str]:
        """Return a fresh ``(token, callback_url)`` pair. Caller must check :attr:`enabled` first."""
        if self._listener is None:
            raise RuntimeError("OOBConfirmer.mint() called while disabled")
        token = self._listener.new_token()
        return token, self._listener.url_for(token)

    def wait(self) -> None:
        """Sleep the shared grace period once, giving the target time to call back."""
        if self._listener is not None:
            time.sleep(self._wait)

    def hit(self, token: str) -> Interaction | None:
        """The first recorded callback for *token*, or None if the server never reached back."""
        if self._listener is None:
            return None
        hits = self._listener.hits_for(token)
        return hits[0] if hits else None
