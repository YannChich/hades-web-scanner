"""
domains — which registrable domain a hostname belongs to, and whether two hosts are the same site.

Several modules widen a hostname to "its" domain: to enumerate sub-domains, query WHOIS/DNS, or tell
first-party from third-party. Keeping the last two labels is wrong for ``www.example.co.uk`` (gives
``co.uk``) and ``app.github.io`` (gives ``github.io``): the scan would then target *other people's*
sites. This is the single implementation they all share.

It is a compact approximation of the Public Suffix List that needs no data file or network access:
it knows the usual registry labels and the large registries' exceptions, not the long tail of
regional suffixes (``oslo.no``, ``milano.it`` …).
"""
from __future__ import annotations

import ipaddress

# Second-level labels that country registries reserve for selling names (example.co.uk,
# example.com.au …) and that are not plausible as somebody's own second-level name.
_REGISTRY_LABELS: frozenset[str] = frozenset({
    "ac", "asso", "co", "com", "coop", "edu", "firm", "gob", "gouv", "gov", "govt", "gub", "gv",
    "idv", "k12", "ltd", "mil", "muni", "net", "nhs", "nic", "nom", "org", "plc", "police", "sch",
})

# Registry suffixes whose label is an ordinary word or code elsewhere (web.de is a real site).
_REGISTRY_SUFFIXES: frozenset[str] = frozenset({
    "adv.br", "art.br", "asn.au", "biz.id", "biz.pl", "biz.tr", "blog.br", "ed.jp", "eng.br",
    "gen.in", "gen.nz", "gen.tr", "go.id", "go.jp", "go.ke", "go.kr", "go.th", "go.tz", "id.au",
    "in.th", "ind.br", "ind.in", "info.pl", "iwi.nz", "kiwi.nz", "lg.jp", "maori.nz", "me.uk",
    "med.br", "my.id", "name.tr", "ne.jp", "ne.kr", "or.at", "or.id", "or.jp", "or.kr", "or.th",
    "pro.br", "re.kr", "school.nz", "tm.fr", "tv.br", "waw.pl", "web.id", "web.tr", "web.za",
})

# Hosting platforms where every customer gets a sub-domain: each one is a separate site.
PLATFORM_SUFFIXES: frozenset[str] = frozenset({
    "appspot.com", "azureedge.net", "azurestaticapps.net", "azurewebsites.net", "blogspot.com",
    "cloudapp.net", "cloudfront.net", "firebaseapp.com", "fly.dev", "github.io", "gitlab.io",
    "glitch.me", "herokuapp.com", "myshopify.com", "netlify.app", "netlify.com", "ngrok-free.app",
    "ngrok.app", "ngrok.io", "now.sh", "onrender.com", "pages.dev", "railway.app", "render.com",
    "repl.co", "replit.app", "s3.amazonaws.com", "surge.sh", "trycloudflare.com", "vercel.app",
    "web.app", "wixsite.com", "wordpress.com", "workers.dev",
})


def normalise_host(host: str) -> str:
    """Lowercase *host* and drop a trailing dot, IPv6 brackets and any port."""
    host = (host or "").strip().lower()
    if host.startswith("["):
        return host[1:].partition("]")[0]
    if host.count(":") == 1:
        host = host.partition(":")[0]
    return host.rstrip(".")


def is_ip(host: str) -> bool:
    """True when *host* is a literal IPv4/IPv6 address."""
    try:
        ipaddress.ip_address(normalise_host(host))
    except ValueError:
        return False
    return True


def platform_of(host: str) -> str | None:
    """The hosting-platform suffix *host* lives under (or is), else None."""
    host = normalise_host(host)
    return next((s for s in PLATFORM_SUFFIXES if host == s or host.endswith("." + s)), None)


def is_public_suffix(host: str) -> bool:
    """True when anyone can register names directly under *host* (``com``, ``co.uk``, ``github.io``)."""
    labels = normalise_host(host).split(".")
    if len(labels) == 1:
        return True
    if len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _REGISTRY_LABELS:
        return True
    name = ".".join(labels)
    return name in _REGISTRY_SUFFIXES or name in PLATFORM_SUFFIXES


def registrable_domain(host: str) -> str | None:
    """The domain *host*'s owner registered, e.g. ``a.b.example.co.uk`` → ``example.co.uk``.

    None when there is none: an IP address, a single-label name, or a bare public suffix.
    """
    host = normalise_host(host)
    if not host or is_ip(host) or is_public_suffix(host):
        return None
    labels = host.split(".")
    # Longest public suffix wins (s3.amazonaws.com before com), so walk from the left.
    for i in range(1, len(labels)):
        if is_public_suffix(".".join(labels[i:])):
            return ".".join(labels[i - 1:])
    return None


def same_site(a: str, b: str) -> bool:
    """True when both hosts belong to the same registrable domain (or are the same host)."""
    a, b = normalise_host(a), normalise_host(b)
    if a == b:
        return bool(a)
    root = registrable_domain(a)
    return root is not None and root == registrable_domain(b)
