"""Extract a single version's notes from ``CHANGELOG.md``.

Used by the release workflow (``.github/workflows/release.yml``) to turn a pushed
``vX.Y.Z`` tag into a GitHub Release whose body is exactly that version's Keep-a-Changelog
section — so the release notes are single-sourced from the changelog rather than re-typed.

The parsing is deliberately simple and pure (no I/O beyond reading the file) so it is unit
tested and can't silently drift from the release pipeline:

    python tools/extract_changelog.py 1.0.0            # print that section's body
    python tools/extract_changelog.py --check 1.0.0    # exit 0 iff a section exists
    python tools/extract_changelog.py --version-matches # tag/_version.py consistency gate

A changelog heading is recognised in either ``## [1.0.0] - 2026-12-10`` (Keep a Changelog) or
bare ``## 1.0.0`` form, with or without a leading ``v``. The returned body is every line after
the heading up to (not including) the next ``## `` heading, stripped of surrounding blank lines.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHANGELOG = ROOT / "CHANGELOG.md"

# A second-level heading that introduces a version section. Captures the version token
# (``[1.0.0]``, ``1.0.0`` or ``v1.0.0``) so it can be normalised and matched.
_HEADING = re.compile(r"^##\s+v?\[?(?P<version>[^\]\s]+)\]?", re.IGNORECASE)

# A trailing Keep-a-Changelog link-reference definition, e.g. ``[1.0.0]: https://…``. These sit
# at the very end of the file (after the last version section) and must not bleed into the notes
# of whichever section happens to be last.
_LINK_REF = re.compile(r"^\[[^\]]+\]:\s*\S+")


def _normalise(version: str) -> str:
    """Normalise a version token for comparison: drop a leading ``v`` and surrounding brackets."""
    return version.strip().lstrip("vV").strip("[]").strip().lower()


def extract_section(text: str, version: str) -> str | None:
    """Return the body of the changelog section for ``version``, or ``None`` if absent.

    ``version`` is matched case-insensitively and ignoring a leading ``v`` / brackets, so
    ``1.0.0``, ``v1.0.0`` and ``[1.0.0]`` all select ``## [1.0.0] - 2026-12-10``. The body is
    every line between this heading and the next ``## `` heading, with surrounding blank lines
    trimmed.
    """
    target = _normalise(version)
    lines = text.splitlines()
    start: int | None = None
    for i, line in enumerate(lines):
        m = _HEADING.match(line)
        if m and _normalise(m.group("version")) == target:
            start = i + 1
            break
    if start is None:
        return None

    body: list[str] = []
    for line in lines[start:]:
        if _HEADING.match(line) or line.startswith("## ") or _LINK_REF.match(line):
            break
        body.append(line)

    # Trim leading/trailing blank lines without touching interior spacing.
    while body and not body[0].strip():
        body.pop(0)
    while body and not body[-1].strip():
        body.pop()
    return "\n".join(body)


def _read_version() -> str:
    """Read ``__version__`` from the project's single-source ``_version.py``."""
    ns: dict[str, str] = {}
    exec((ROOT / "_version.py").read_text(encoding="utf-8"), ns)  # noqa: S102
    return ns["__version__"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", help="version to extract, e.g. 1.0.0 or v1.0.0")
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 0 only if a changelog section exists for VERSION (print nothing)",
    )
    parser.add_argument(
        "--version-matches",
        metavar="TAG",
        help="exit 0 only if TAG (a git tag like v1.0.0) matches _version.py",
    )
    args = parser.parse_args(argv)

    if args.version_matches is not None:
        declared = _read_version()
        if _normalise(args.version_matches) != _normalise(declared):
            print(
                f"tag {args.version_matches!r} does not match _version.py ({declared!r})",
                file=sys.stderr,
            )
            return 1
        print(declared)
        return 0

    if not args.version:
        parser.error("a version is required unless --version-matches is used")

    text = CHANGELOG.read_text(encoding="utf-8")
    section = extract_section(text, args.version)
    if section is None:
        print(f"no changelog section found for version {args.version!r}", file=sys.stderr)
        return 1
    if not args.check:
        print(section)
    return 0


if __name__ == "__main__":
    sys.exit(main())
