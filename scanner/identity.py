"""
identity — what makes a finding the same one from a scan to the next.

IDs, retest diffs and ``.hadesignore`` rules all key on the title. Some titles carry a measurement
("Archived URLs Discovered (112)", "Redirect Chain: 2 hop(s)"): one more archived page would make a
known finding look fixed and reappear as new. The measurement is left out of the identity; numbers
that name the thing itself (a port, a CVE, a key size, a status code) are kept.
"""
from __future__ import annotations

import re

_MEASURES_RE = re.compile(
    r"(?<=\()\d+(?=(?: [a-z]+)?\)$)"                                     # … (12)   … (4 hops)
    r"|(?<=Discovered: )\d+$"                                            # Subdomains Discovered: 5
    r"|(?<=Score: )\d+/100 \([A-Z][+-]?\)$"                              # DB Exposure Score: 40/100 (C)
    r"|\b\d+(?= (?:CVE|component|hop|link|blocklist|foothold|path)(?:\(s\)|s\b))",
    re.IGNORECASE)


def stable_title(title: str) -> str:
    """*title* with its measurements replaced by ``#``."""
    return _MEASURES_RE.sub("#", title or "")
