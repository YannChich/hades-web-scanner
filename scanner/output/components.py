"""
components — a CycloneDX-lite software component inventory, aggregated from existing findings.

Hades already *detects* technologies and their versions across several modules:

* ``tech_stack``  — Wappalyzer-style frameworks / servers / languages (``technology`` + ``version``);
* ``js_libs``     — front-end JavaScript libraries by version, with the known CVE when vulnerable;
* ``cms_detect``  — the CMS and its version;
* ``php2shell_detect`` / ``java4shell_detect`` — the PHP / Java runtime version read over HTTP.

This module performs **pure aggregation** of that data — it sends no new requests. It collates the
distinct ``(type, name, version)`` components into a single, de-duplicated list shaped like a
CycloneDX SBOM (the de-facto component-inventory format consumed by SCA/CI tooling), and attaches the
known-vulnerability CVE identifiers that the detection modules already surfaced. A best-effort
`purl <https://github.com/package-url/purl-spec>`_ coordinate is generated for recognised packages so
the inventory feeds straight into downstream software-composition-analysis tools.

The result is embedded in the JSON report under ``components`` and rendered as a short "Components"
panel in the HTML report. Nothing here changes scan behaviour or raises findings.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from scanner.engine import Finding

BOM_FORMAT = "CycloneDX-lite"
SPEC_VERSION = "1.5"

# CycloneDX component types we emit.
_TYPE_LIBRARY = "library"
_TYPE_FRAMEWORK = "framework"
_TYPE_APPLICATION = "application"

# A tech_stack category → CycloneDX component type. Anything unmapped falls back to "library".
_CATEGORY_TYPE: dict[str, str] = {
    "cms": _TYPE_APPLICATION,
    "e-commerce": _TYPE_APPLICATION,
    "framework": _TYPE_FRAMEWORK,
    "js framework": _TYPE_FRAMEWORK,
    "web framework": _TYPE_FRAMEWORK,
    "web server": _TYPE_APPLICATION,
    "server": _TYPE_APPLICATION,
    "language": _TYPE_APPLICATION,
    "language runtime": _TYPE_APPLICATION,
    "programming language": _TYPE_APPLICATION,
    "js library": _TYPE_LIBRARY,
    "javascript library": _TYPE_LIBRARY,
}

# Recognised package names → (purl type, package name). Used to emit a best-effort purl coordinate.
# Keyed by the lower-cased display name. npm for the JS ecosystem; others as appropriate.
_PURL: dict[str, tuple[str, str]] = {
    "jquery": ("npm", "jquery"),
    "jquery ui": ("npm", "jquery-ui"),
    "jquery validation": ("npm", "jquery-validation"),
    "angularjs": ("npm", "angular"),
    "vue": ("npm", "vue"),
    "vue.js": ("npm", "vue"),
    "bootstrap": ("npm", "bootstrap"),
    "lodash": ("npm", "lodash"),
    "underscore": ("npm", "underscore"),
    "moment.js": ("npm", "moment"),
    "moment": ("npm", "moment"),
    "handlebars": ("npm", "handlebars"),
    "dompurify": ("npm", "dompurify"),
    "select2": ("npm", "select2"),
    "tinymce": ("npm", "tinymce"),
    "axios": ("npm", "axios"),
    "swfobject": ("npm", "swfobject"),
    "react": ("npm", "react"),
    "php": ("generic", "php"),
    "java": ("generic", "java"),
}


class _Component:
    """A mutable accumulator for one component, merged across the findings that mention it."""

    __slots__ = ("type", "name", "version", "category", "sources", "cves")

    def __init__(self, ctype: str, name: str, version: str, category: str) -> None:
        self.type = ctype
        self.name = name
        self.version = version
        self.category = category
        self.sources: set[str] = set()
        self.cves: set[str] = set()

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "type": self.type,
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "sources": sorted(self.sources),
            "vulnerabilities": sorted(self.cves),
        }
        purl = _make_purl(self.name, self.version)
        if purl:
            out["purl"] = purl
        return out


def _make_purl(name: str, version: str) -> str:
    """Return a best-effort Package-URL for a recognised component, or '' when unknown."""
    coord = _PURL.get(name.lower())
    if not coord:
        return ""
    ptype, pname = coord
    return f"pkg:{ptype}/{pname}@{version}" if version else f"pkg:{ptype}/{pname}"


def _ctype_for(category: str) -> str:
    return _CATEGORY_TYPE.get(category.strip().lower(), _TYPE_LIBRARY)


def _extract(finding: Finding) -> tuple[str, str, str, str, list[str]] | None:
    """Return (ctype, name, version, category, cves) for a finding that names a component, else None."""
    raw = finding.raw or {}
    module = finding.module

    if module == "js_libs" and raw.get("library"):
        cves: list[str] = []
        cve = raw.get("cve")
        if cve:
            # js_libs stores a human CVE string that may list several ids separated by " / ".
            cves = [c.strip() for c in str(cve).replace(",", "/").split("/") if c.strip().upper().startswith("CVE")]
        return _TYPE_LIBRARY, str(raw["library"]), str(raw.get("version") or ""), "JS Library", cves

    if module == "cms_detect" and raw.get("cms"):
        return _TYPE_APPLICATION, str(raw["cms"]), str(raw.get("version") or ""), "CMS", []

    if module == "tech_stack" and raw.get("technology"):
        category = str(raw.get("category") or "")
        return _ctype_for(category), str(raw["technology"]), str(raw.get("version") or ""), category or "Technology", []

    if module == "php2shell_detect" and raw.get("php_version"):
        return _TYPE_APPLICATION, "PHP", str(raw["php_version"]), "Language Runtime", []

    if module == "java4shell_detect" and raw.get("java_version"):
        return _TYPE_APPLICATION, "Java", str(raw["java_version"]), "Language Runtime", []

    return None


def build_components(findings: list[Finding]) -> dict[str, Any]:
    """Aggregate the component inventory from already-collected findings (no new probing).

    Components are de-duplicated on ``(type, lower-case name, version)``; sources and known CVEs are
    merged. A name-only entry (no version) is dropped when the same named component also appears with
    a concrete version, so a page that fingerprints e.g. React twice (once with, once without a
    version) yields a single, versioned component.
    """
    acc: dict[tuple[str, str, str], _Component] = {}

    for f in findings:
        hit = _extract(f)
        if hit is None:
            continue
        ctype, name, version, category, cves = hit
        name = name.strip()
        if not name:
            continue
        key = (ctype, name.lower(), version)
        comp = acc.get(key)
        if comp is None:
            comp = _Component(ctype, name, version, category)
            acc[key] = comp
        comp.sources.add(f.module)
        comp.cves.update(cves)
        # A later finding with a richer category (not the generic fallback) refines it.
        if category and comp.category in ("", "Technology"):
            comp.category = category

    # Drop a version-less entry when a versioned one for the same (type, name) exists.
    versioned_names = {(t, n) for (t, n, v) in acc if v}
    pruned = {
        k: c for k, c in acc.items()
        if k[2] or (k[0], k[1]) not in versioned_names
    }

    components = sorted(
        (c.as_dict() for c in pruned.values()),
        key=lambda d: (d["type"], d["name"].lower(), d["version"]),
    )
    vulnerable = sum(1 for c in components if c["vulnerabilities"])
    return {
        "bom_format": BOM_FORMAT,
        "spec_version": SPEC_VERSION,
        "component_count": len(components),
        "vulnerable_count": vulnerable,
        "components": components,
    }
