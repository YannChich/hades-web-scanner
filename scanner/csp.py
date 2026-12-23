"""
csp — reads Content-Security-Policy headers the way browsers do.

Three rules that a naive ``split(";")`` gets wrong, each checked against Chromium:

* a response may carry several policies (repeated headers, or one header with commas). They all apply,
  so a script or a frame must be allowed by every one of them;
* when a policy repeats a directive, the first occurrence counts and the others are ignored;
* a directive with an empty list allows nothing, exactly like ``'none'``.
"""
from __future__ import annotations

Policy = dict[str, list[str]]


def parse_policies(header: str) -> list[Policy]:
    """The policies in a header value, each as {directive: [lowercased sources]}."""
    policies: list[Policy] = []
    for text in header.split(","):
        policy: Policy = {}
        for part in text.split(";"):
            tokens = part.lower().split()
            if tokens:
                policy.setdefault(tokens[0], tokens[1:])
        if policy:
            policies.append(policy)
    return policies


def sources(policy: Policy, *directives: str) -> list[str] | None:
    """The source list of the first of *directives* that the policy sets, or None if it sets none."""
    return next((policy[name] for name in directives if name in policy), None)
