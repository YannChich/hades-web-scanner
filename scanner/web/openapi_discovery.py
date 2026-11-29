"""
openapi_discovery — find and parse exposed OpenAPI / Swagger specifications.

A machine-readable API specification (OpenAPI 3.x / Swagger 2.0) is a map of the whole API: every
path, every HTTP method, parameters and auth schemes. When one is reachable it is a major
attack-surface win for a pentester — it reveals endpoints the HTML crawl never links to (admin APIs,
internal routes, state-changing verbs). This module probes the conventional spec locations, confirms a
real spec by its structure (not just a 200), and enumerates the declared operations.

Detection / recon only: it performs ordinary GETs (subject to the engine's scope rules), reads the
spec and lists the surface it declares. It never calls the discovered endpoints. Exposing a public
API's spec is often intentional, so the finding is LOW — its value is the enumerated surface, which is
attached to the finding for follow-up testing (and flags any state-changing or admin-looking routes).
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx
from loguru import logger

from scanner import evidence as ev
from scanner.engine import Finding, Severity, ScanEngine

MODULE = "openapi_discovery"

# Machine-readable spec locations (OpenAPI 3.x / Swagger 2.0), most common first.
_SPEC_PATHS: tuple[str, ...] = (
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/api/swagger.json", "/api/openapi.json", "/api/v1/openapi.json", "/swagger/doc.json",
    "/api-docs/swagger.json", "/docs/swagger.json", "/openapi.yaml", "/openapi.yml", "/swagger.yaml",
    "/.well-known/openapi.json",
)

# Interactive doc UIs — a weaker, informational signal (the spec itself is the prize).
_UI_PATHS: tuple[str, ...] = (
    "/swagger-ui.html", "/swagger-ui/", "/swagger/", "/api/docs", "/redoc", "/docs",
)
_UI_SIGNS: tuple[str, ...] = ("swagger-ui", "swaggerui", "redoc", "swagger ui")

_WRITE_METHODS = {"POST", "PUT", "DELETE", "PATCH"}
_ADMIN_HINTS = ("admin", "internal", "debug", "root", "superuser", "manage", "private", "config")
_MAX_LIST = 40          # cap the endpoints listed in evidence so a big API stays legible


def _get(engine: ScanEngine, path: str) -> "httpx.Response | None":
    try:
        return engine.get(path)
    except httpx.HTTPError as exc:
        logger.debug(f"openapi_discovery: {path} → {exc}")
        return None


def _parse_spec(body: str) -> "dict | None":
    """Parse a body as an OpenAPI/Swagger document; return the dict only if it looks like a real spec."""
    data = None
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        # Optional YAML support (openapi.yaml) — best-effort, never fatal if PyYAML is absent.
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(body)
        except Exception:  # noqa: BLE001
            return None
    if not isinstance(data, dict):
        return None
    is_spec = ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict)
    return data if is_spec else None


def _endpoints(spec: dict) -> list[str]:
    """Return 'METHOD /path' strings for every operation declared in the spec."""
    out: list[str] = []
    paths = spec.get("paths", {})
    if not isinstance(paths, dict):
        return out
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in item:
            if str(method).lower() in ("get", "post", "put", "delete", "patch", "options", "head"):
                out.append(f"{str(method).upper()} {path}")
    return out


def _base_hint(spec: dict) -> str:
    """A human-readable base path/server, if the spec declares one."""
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        return str(servers[0].get("url", ""))
    return str(spec.get("basePath", "") or "")


def _finding(engine: ScanEngine, path: str, spec: dict, endpoints: list[str]) -> Finding:
    info = spec.get("info", {}) if isinstance(spec.get("info"), dict) else {}
    title = str(info.get("title", "")) or "(untitled)"
    version = str(spec.get("openapi") or spec.get("swagger") or "")
    base = _base_hint(spec)
    writes = [e for e in endpoints if e.split(" ", 1)[0] in _WRITE_METHODS]
    admin = [e for e in endpoints if any(h in e.lower() for h in _ADMIN_HINTS)]

    listed = endpoints[:_MAX_LIST]
    evidence = [ev.note(f"OpenAPI/Swagger spec at {path}"
                        + (f" (spec version {version})" if version else "")),
                ev.note(f"API '{title}', {len(endpoints)} operation(s)"
                        + (f", base {base}" if base else "")),
                ev.note(f"{len(writes)} state-changing (POST/PUT/DELETE/PATCH) operation(s)")]
    if admin:
        evidence.append(ev.note(f"{len(admin)} admin/internal-looking route(s), e.g. "
                                + ", ".join(a.split(' ', 1)[-1] for a in admin[:3])))
    evidence += [ev.note(e) for e in listed]
    if len(endpoints) > len(listed):
        evidence.append(ev.note(f"… and {len(endpoints) - len(listed)} more"))

    note = ""
    if admin:
        note = (" The spec includes admin/internal-looking routes, which are a high-value target if "
                "they lack proper authorization.")

    return Finding(
        module=MODULE,
        title=f"Exposed API Specification (OpenAPI/Swagger): {title}",
        description=(f"A machine-readable API specification is reachable at '{path}' and declares "
                     f"{len(endpoints)} operation(s) ({len(writes)} state-changing). It maps the full "
                     "API surface — including endpoints not linked from the site — which is a major "
                     f"reconnaissance aid for testing authorization and input handling.{note} Exposing "
                     "a public API's spec is often intentional; the value here is the enumerated "
                     "surface attached below."),
        severity=Severity.LOW,
        recommendation=("Confirm the API spec is meant to be public. If it documents internal/admin "
                        "APIs, require authentication to fetch it or do not serve it in production. "
                        "Regardless, ensure every declared operation enforces its own authentication "
                        "and object-level authorization — a reachable spec must not be the only thing "
                        "protecting an endpoint."),
        raw={"spec_url": path, "api_title": title, "spec_version": version, "base": base,
             "operation_count": len(endpoints), "write_operations": len(writes),
             "admin_endpoints": [a.split(" ", 1)[-1] for a in admin[:20]],
             "endpoints": listed, "confidence": "high", "evidence": evidence},
    )


def _probe_spec(engine: ScanEngine, path: str) -> "tuple[str, dict, list[str]] | None":
    resp = _get(engine, path)
    if resp is None or resp.status_code != 200 or ev.is_block_page(resp):
        return None
    try:
        body = resp.text
    except Exception:  # noqa: BLE001
        return None
    spec = _parse_spec(body)
    if spec is None:
        return None
    endpoints = _endpoints(spec)
    if not endpoints:
        return None            # a spec with no declared paths is not a useful surface
    return path, spec, endpoints


def _probe_ui(engine: ScanEngine, path: str) -> str | None:
    resp = _get(engine, path)
    if resp is None or resp.status_code != 200 or ev.is_block_page(resp):
        return None
    try:
        low = resp.text.lower()
    except Exception:  # noqa: BLE001
        return None
    return path if any(sign in low for sign in _UI_SIGNS) else None


def run(engine: ScanEngine) -> list[Finding]:
    findings: list[Finding] = []

    # 1) Machine-readable specs (the prize) — parse and enumerate.
    seen_signatures: set[tuple] = set()
    with ThreadPoolExecutor(max_workers=max(1, min(getattr(engine, "threads", 8) or 8, 10))) as pool:
        futures = {pool.submit(_probe_spec, engine, p): p for p in _SPEC_PATHS}
        for fut in as_completed(futures):
            try:
                result = fut.result()
            except Exception as exc:  # noqa: BLE001
                logger.debug(f"openapi_discovery: spec probe failed: {exc}")
                result = None
            if not result:
                continue
            path, spec, endpoints = result
            sig = tuple(sorted(endpoints))        # dedupe the same spec served at several paths
            if sig in seen_signatures:
                continue
            seen_signatures.add(sig)
            findings.append(_finding(engine, path, spec, endpoints))

    if findings:
        logger.info(f"openapi_discovery: {len(findings)} API spec(s) found")
        return findings

    # 2) No machine-readable spec parsed — note a doc UI if one is reachable (weaker, informational).
    ui_hits: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, min(getattr(engine, "threads", 8) or 8, 10))) as pool:
        futures = {pool.submit(_probe_ui, engine, p): p for p in _UI_PATHS}
        for fut in as_completed(futures):
            try:
                hit = fut.result()
            except Exception:  # noqa: BLE001
                hit = None
            if hit:
                ui_hits.append(hit)

    if ui_hits:
        return [Finding(
            MODULE, "API Documentation UI Exposed (no machine-readable spec parsed)",
            f"A Swagger-UI / ReDoc documentation page is reachable ({', '.join(sorted(ui_hits))}) but "
            "no machine-readable OpenAPI/Swagger spec could be parsed automatically. Review it manually "
            "for the API surface and whether it should be public.",
            Severity.INFO, "Confirm the API documentation is intended to be public; require auth if it "
            "documents internal APIs.",
            {"ui_paths": sorted(ui_hits), "confidence": "high"})]

    return [Finding(MODULE, "API Specification: None Found",
                    "No OpenAPI/Swagger specification or documentation UI was reachable at the "
                    "conventional locations.",
                    Severity.INFO, "", {"paths_probed": len(_SPEC_PATHS) + len(_UI_PATHS),
                                        "confidence": "high"})]
