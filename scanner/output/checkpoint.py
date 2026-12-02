"""
checkpoint — persist a scan's progress so an interrupted run can resume (``--resume``).

A long scan runs dozens of modules; if it is interrupted (Ctrl-C, a dropped connection, a
killed process), everything done so far is lost and the next run starts from scratch. This
layer closes that gap at **module granularity** — the natural, safe boundary, since a module
is atomic: it either finished and returned its findings, or it did not.

When ``--resume`` is active the engine writes a checkpoint as **each module completes**
(storing that module's findings), and on a later run with the same target + profile + module
set it reloads the finished modules' findings and only re-runs the ones still outstanding
(including any that errored or timed out — those are *not* checkpointed, so they are retried).
On a clean, complete run the checkpoint is deleted so the next scan starts fresh.

Everything here is local and detection-only: nothing leaves the machine, and checkpoints live
under ``reports/checkpoints/<host>.json``. The checkpoint is keyed by a *signature* of the
profile and module set, so resuming a different scan shape never reuses stale progress.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Optional

from loguru import logger

from scanner.output.history import _slug_host

if TYPE_CHECKING:
    from scanner.engine import Finding

# Where per-target checkpoints are stored (one JSON file per host).
CHECKPOINT_DIR = "reports/checkpoints"


# ---------------------------------------------------------------------------
# Identity / signature
# ---------------------------------------------------------------------------

def checkpoint_path(url: str, base: Optional[str] = None) -> Path:
    """Path to the checkpoint file for *url* (one file per host).

    ``base`` resolves to :data:`CHECKPOINT_DIR` at call time (not import time) so the directory
    stays overridable for tests and embedding.
    """
    return Path(base or CHECKPOINT_DIR) / f"{_slug_host(url)}.json"


def signature(profile: str, module_paths: list[str]) -> str:
    """Stable signature of a scan *shape* (profile + the exact module set).

    Two runs resume one another only when their signatures match, so changing the profile or
    the ``--modules`` selection can never splice one scan's findings into a different scan. The
    module order is irrelevant (modules run in parallel), so the set is sorted before hashing.
    """
    basis = f"{profile}|{'|'.join(sorted(module_paths))}"
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Finding (de)serialisation
# ---------------------------------------------------------------------------

def serialize_finding(f: "Finding") -> dict:
    """Capture every field needed to rebuild a :class:`~scanner.engine.Finding` from disk.

    ``severity`` is stored as its string value; ``raw`` is kept as-is (it is JSON-safe in
    practice, and the writer uses ``default=str`` as a safety net for exotic values).
    """
    return {
        "module":         f.module,
        "title":          f.title,
        "description":    f.description,
        "severity":       f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        "recommendation": f.recommendation,
        "raw":            f.raw if isinstance(f.raw, dict) else {},
        "cwe":            f.cwe,
        "owasp":          f.owasp,
        "mitre":          list(f.mitre or []),
        "cvss":           f.cvss,
        "finding_id":     f.finding_id,
        "poc":            f.poc,
        "verified":       bool(getattr(f, "verified", False)),
        "verification":   getattr(f, "verification", "") or "",
        "skill_refs":        list(getattr(f, "skill_refs", None) or []),
        "remediation_refs":  list(getattr(f, "remediation_refs", None) or []),
        "redteam_tools":     list(getattr(f, "redteam_tools", None) or []),
    }


def deserialize_finding(d: dict) -> "Finding":
    """Rebuild a :class:`~scanner.engine.Finding` from a :func:`serialize_finding` dict.

    The severity string is mapped back to the :class:`~scanner.engine.Severity` enum so every
    render surface (console/HTML/JSON) can keep reading ``finding.severity.value``.
    """
    from scanner.engine import Finding, Severity  # local import avoids a cycle

    try:
        sev = Severity(str(d.get("severity", "info")).lower())
    except ValueError:
        sev = Severity.INFO
    return Finding(
        module=d.get("module", ""),
        title=d.get("title", ""),
        description=d.get("description", ""),
        severity=sev,
        recommendation=d.get("recommendation", ""),
        raw=d.get("raw") if isinstance(d.get("raw"), dict) else {},
        cwe=d.get("cwe", ""),
        owasp=d.get("owasp", ""),
        mitre=list(d.get("mitre") or []),
        cvss=d.get("cvss"),
        finding_id=d.get("finding_id", ""),
        poc=d.get("poc", ""),
        verified=bool(d.get("verified", False)),
        verification=d.get("verification", "") or "",
        skill_refs=list(d.get("skill_refs") or []),
        remediation_refs=list(d.get("remediation_refs") or []),
        redteam_tools=list(d.get("redteam_tools") or []),
    )


# ---------------------------------------------------------------------------
# Checkpoint store
# ---------------------------------------------------------------------------

class Checkpoint:
    """A resumable, module-granular record of one scan's progress.

    Lifecycle::

        cp = Checkpoint(url, profile, module_paths)
        cp.load()                       # read any prior progress for this exact scan shape
        for path in cp.pending(module_paths):   # modules still to run
            findings = run(path)
            cp.record(path, findings)   # persist as each module completes
        cp.clear()                      # on a clean, complete run

    When the stored signature does not match the current scan shape, the prior progress is
    ignored (treated as empty) so a different scan never resumes from stale data.
    """

    def __init__(self, url: str, profile: str, module_paths: list[str],
                 base: Optional[str] = None) -> None:
        self.url = url
        self.profile = profile
        self.signature = signature(profile, module_paths)
        self.path = checkpoint_path(url, base)
        # module path → list of serialised finding dicts (only successfully completed modules).
        self._done: dict[str, list[dict]] = {}
        self._started: Optional[str] = None
        self._loaded_matches = False

    # -- reading ---------------------------------------------------------

    def load(self) -> bool:
        """Read the on-disk checkpoint. Returns True when it matches this scan shape.

        A missing, unreadable, or signature-mismatched file leaves the checkpoint empty (a
        fresh start) and returns False — never raising, so a corrupt checkpoint can't abort a
        scan.
        """
        if not self.path.is_file():
            return False
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning(f"checkpoint: cannot read {self.path}: {exc}")
            return False
        if not isinstance(data, dict) or data.get("signature") != self.signature:
            if isinstance(data, dict) and data.get("signature"):
                logger.info(f"checkpoint: {self.path} is for a different scan shape — ignoring it.")
            return False
        done = data.get("done")
        if isinstance(done, dict):
            self._done = {k: list(v) for k, v in done.items() if isinstance(v, list)}
        self._started = data.get("started")
        self._loaded_matches = True
        return True

    def completed_paths(self) -> set[str]:
        """Module paths already finished in a matching prior run."""
        return set(self._done)

    def pending(self, module_paths: list[str]) -> list[str]:
        """The modules from *module_paths* that still need to run (order preserved)."""
        done = self.completed_paths()
        return [p for p in module_paths if p not in done]

    def restore_findings(self, module_paths: list[str]) -> list["Finding"]:
        """Rebuild the findings for every completed module that is part of *module_paths*.

        Only modules in the current run are restored, so dropping a module from the selection
        cleanly drops its cached findings too.
        """
        wanted = set(module_paths)
        out: list["Finding"] = []
        for path, entries in self._done.items():
            if path not in wanted:
                continue
            for entry in entries:
                try:
                    out.append(deserialize_finding(entry))
                except Exception as exc:  # noqa: BLE001 — one bad entry must not abort resume
                    logger.warning(f"checkpoint: skipping unreadable finding in {path}: {exc}")
        return out

    # -- writing ---------------------------------------------------------

    def record(self, module_path: str, findings: list["Finding"]) -> None:
        """Mark *module_path* complete with its *findings* and flush the checkpoint to disk.

        Called from the engine's single-threaded result-collection loop as each module
        finishes, so no locking is needed. Write failures are logged, never raised: a scan must
        not die because its progress file could not be written.
        """
        self._done[module_path] = [serialize_finding(f) for f in findings]
        if self._started is None:
            self._started = datetime.now(timezone.utc).isoformat()
        self._flush()

    def _flush(self) -> None:
        payload = {
            "target":    self.url,
            "profile":   self.profile,
            "signature": self.signature,
            "started":   self._started,
            "updated":   datetime.now(timezone.utc).isoformat(),
            "done":      self._done,
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Atomic replace so a crash mid-write can't leave a truncated checkpoint.
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
            os.replace(tmp, self.path)
        except OSError as exc:
            logger.error(f"checkpoint: cannot write {self.path}: {exc}")

    def clear(self) -> None:
        """Delete the checkpoint file (called after a clean, complete run). Never raises."""
        try:
            if self.path.is_file():
                self.path.unlink()
                logger.info(f"checkpoint: cleared {self.path}")
        except OSError as exc:
            logger.warning(f"checkpoint: cannot remove {self.path}: {exc}")
        self._done = {}
