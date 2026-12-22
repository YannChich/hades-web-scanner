"""
scope — allow/deny rules that keep a scan inside an authorised boundary.

A pentest engagement is scoped: only certain hosts (and sometimes only certain path prefixes)
are in bounds. ``ScopeRules`` turns ``--scope`` / ``--deny`` patterns into a single decision —
``in_scope(url)`` — enforced in the engine *before any request leaves*, so a link or redirect to
an out-of-scope host is blocked and logged rather than probed.

Pattern grammar (scheme optional, matching is case-insensitive):

    example.com                 host (all of its paths, on any port)
    example.com:8443            host on that port only
    example.com/api             host + path prefix (only URLs under /api)
    *.example.com               the apex and every subdomain
    *.example.com/admin         subdomain wildcard + path prefix
    10.0.0.0/24                 IP range in CIDR notation (for URLs that use an IP address)

Paths are compared in canonical form (percent-decoded, dot segments and repeated slashes resolved),
so an alternative spelling of a denied path is denied too.

Decision order (deny always wins):

    1. If the URL matches any ``deny`` pattern            → out of scope.
    2. If an ``allow`` list is given, the URL is in scope → only when it matches an allow
       pattern (the scan's own target host is auto-allowed so the base scan always runs).
    3. With no ``allow`` list, everything not denied is in scope.
"""
from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

import httpx

_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}


class OutOfScopeError(httpx.RequestError):
    """Raised when a request targets a host/path outside the authorised scope.

    Subclasses ``httpx.RequestError`` (not Timeout/ConnectError) so it never trips the engine's
    circuit breaker; the engine catches it, logs it, and counts the blocked attempt.
    """


@dataclass(frozen=True)
class _Address:
    """A URL reduced to what the rules compare: canonical host, effective port, canonical path."""
    host: str
    port: int | None
    path: str


@dataclass(frozen=True)
class _Pattern:
    host: str                  # lowercase; may start with "*." for a subdomain wildcard
    path: str = ""             # "" or a canonical "/prefix"
    port: int | None = None    # None = any port
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None    # set for a CIDR range

    def matches(self, addr: _Address) -> bool:
        return self.matches_host(addr) and self._path_matches(addr.path)

    def matches_host(self, addr: _Address) -> bool:
        """True when the host and port match, whatever the path."""
        return self._host_matches(addr.host) and self.port in (None, addr.port)

    def _host_matches(self, host: str) -> bool:
        if self.network is not None:
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        if self.host.startswith("*."):
            apex = self.host[2:]
            return host == apex or host.endswith("." + apex)
        return host == self.host

    def _path_matches(self, path: str) -> bool:
        return not self.path or path == self.path or path.startswith(self.path + "/")

    def __str__(self) -> str:
        if self.network is not None:
            return str(self.network)
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host + (f":{self.port}" if self.port is not None else "") + self.path


def _canonical_path(path: str) -> str:
    """Reduce *path* to the resource a server would resolve it to, so ``/%61dmin``, ``//admin``,
    ``/x/../admin``, ``/admin;v=1`` and ``/ADMIN`` can't slip past a rule written ``/admin``."""
    path = unquote(path).replace("\\", "/")
    path = re.sub(r";[^/]*", "", path)                       # matrix parameters
    return posixpath.normpath(re.sub(r"/+", "/", "/" + path)).lower()


def _parse_address(url: str) -> _Address | None:
    """Split a URL (scheme optional) into an :class:`_Address`; None when it is malformed."""
    try:
        parts = urlsplit(url if "://" in url else f"http://{url}")
        port = parts.port or _DEFAULT_PORTS.get(parts.scheme)
        host = (parts.hostname or "").rstrip(".")
    except ValueError:                                       # bad port, unbalanced IPv6 bracket…
        return None
    return _Address(host, port, _canonical_path(parts.path)) if host else None


def _parse_pattern(raw: str) -> _Pattern | None:
    """Parse one 'host[:port][/path]' or CIDR pattern (a leading scheme is tolerated).

    Returns None when blank. Raises ``ValueError`` when it is unusable: silently dropping a scope
    rule would widen the scan.
    """
    raw = (raw or "").strip()
    if not raw:
        return None
    # Drop a scheme if present so 'https://example.com/api' and 'example.com/api' are equivalent.
    bare = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", raw)
    if "/" in bare:
        try:
            network = ipaddress.ip_network(bare, strict=False)
            return _Pattern(host=str(network), network=network)
        except ValueError:
            pass                                             # a host/path pattern, not a range
    try:
        parts = urlsplit(f"//{bare}")
        host, port = (parts.hostname or "").rstrip("."), parts.port
    except ValueError as exc:
        raise ValueError(f"invalid scope pattern {raw!r}: {exc}") from exc
    if not host or re.search(r"\s", host) or "*" in host.removeprefix("*."):
        raise ValueError(f"invalid scope pattern {raw!r}")
    path = _canonical_path(parts.path)
    return _Pattern(host=host, path="" if path == "/" else path, port=port)


@dataclass
class ScopeRules:
    """Compiled scope decision for a scan. Build via :meth:`build`; query via :meth:`in_scope`."""
    allow: list[_Pattern] = field(default_factory=list)
    deny: list[_Pattern] = field(default_factory=list)
    target: _Address | None = None
    blocked: int = 0           # count of requests refused (for the run summary)

    @classmethod
    def build(cls, target_url: str, allow: list[str] | None = None,
              deny: list[str] | None = None) -> ScopeRules | None:
        """Return a ScopeRules, or None when no allow/deny rule is given (enforcement disabled).

        Raises ``ValueError`` on an unusable pattern.
        """
        allow_pats = [p for p in (_parse_pattern(a) for a in (allow or [])) if p]
        deny_pats = [p for p in (_parse_pattern(d) for d in (deny or [])) if p]
        if not allow_pats and not deny_pats:
            return None
        return cls(allow=allow_pats, deny=deny_pats, target=_parse_address(target_url))

    def in_scope(self, url: str) -> bool:
        """True when *url* may be requested under the current scope rules."""
        addr = _parse_address(url)
        if addr is None:                                     # can't tell where it goes → refuse
            return False
        if any(p.matches(addr) for p in self.deny):
            return False
        if self.allow:
            if self.target and (addr.host, addr.port) == (self.target.host, self.target.port):
                return True
            return any(p.matches(addr) for p in self.allow)
        return True

    def port_in_scope(self, host: str, port: int) -> bool:
        """True when a raw TCP connection to *host*:*port* is allowed.

        A pattern limited to a path authorises that part of a web site, not the host's other services.
        """
        host = f"[{host}]" if ":" in host else host
        return self.in_scope(f"tcp://{host}:{port}/")

    def host_in_scope(self, netloc: str) -> bool:
        """True when some URL on *netloc* (``host:port``) may be in scope.

        For an encrypted connection, where the path is unknown: a rule limited to a path neither
        forbids nor hides the rest of its host.
        """
        addr = _parse_address(netloc)
        if addr is None:
            return False
        if any(not p.path and p.matches_host(addr) for p in self.deny):
            return False
        return (not self.allow
                or (self.target is not None and (addr.host, addr.port) == (self.target.host, self.target.port))
                or any(p.matches_host(addr) for p in self.allow))

    def check(self, url: str) -> None:
        """Raise :class:`OutOfScopeError` (and count it) when *url* is out of scope."""
        if not self.in_scope(url):
            self.blocked += 1
            raise OutOfScopeError(f"out of scope: {url}")

    def describe(self) -> str:
        """One-line human summary of the active rules (for the scan banner)."""
        parts = []
        if self.allow:
            parts.append("allow " + ", ".join(str(p) for p in self.allow))
        if self.deny:
            parts.append("deny " + ", ".join(str(p) for p in self.deny))
        return " · ".join(parts)
