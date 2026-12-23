"""The documentation must not drift from the module list in config.py."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import config

ROOT = Path(__file__).resolve().parent.parent
_SECTIONS = {
    "Reconnaissance": "Recon",
    "Website & Misconfiguration": "Web",
    "Vulnerability Detection": "Vulnerabilities",
}


@pytest.mark.parametrize("title, category", _SECTIONS.items())
def test_module_catalogue_lists_every_module(title, category):
    text = (ROOT / "docs" / "MODULES.md").read_text(encoding="utf-8")
    section = re.search(rf"^## {re.escape(title)} \((\d+)\)\n(.*?)(?=^## )", text, re.M | re.S)
    assert section, f"section {title!r} not found"
    names = {path.rsplit(".", 1)[-1] for path in config.MODULE_CATALOG[category]}
    assert names - set(re.findall(r"`(\w+)`", section[2])) == set()
    assert int(section[1]) == len(names)


@pytest.mark.parametrize("document", ["README.md", "docs/FEATURES.md"])
def test_advertised_module_count(document):
    count = re.search(r"(\d+) modules across", (ROOT / document).read_text(encoding="utf-8"))
    assert count and int(count[1]) == len(config.PROFILE_MODULES["full"])
