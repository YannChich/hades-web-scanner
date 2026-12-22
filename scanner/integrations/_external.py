"""
_external — shared plumbing for the optional external-tool integrations.

Every integration uses these three helpers so they all behave the same way:
  * ``which()`` finds the tool on PATH (and the interpreter's Scripts dir, where pip drops Windows
    console-scripts that are often not on PATH);
  * ``run_tool()`` runs it with a hard timeout, capturing stdout/stderr and never raising;
  * ``missing_finding()`` emits the consistent INFO "install hint" when the tool is absent.

Hades shells out to the real, industry-standard tool — it never reimplements the engine. Active tools
are gated by safe mode in the calling module; OSINT tools query third parties, not the target.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import threading
from pathlib import Path

from scanner.engine import Finding, Severity

_running: set[subprocess.Popen] = set()
_running_lock = threading.Lock()


def which(*names: str) -> str | None:
    """Path to the first installed tool among *names*, checking PATH then the interpreter's Scripts dir."""
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    scripts = Path(sys.executable).parent / "Scripts"
    for name in names:
        for candidate in (scripts / name, scripts / f"{name}.exe"):
            if candidate.exists():
                return str(candidate)
    return None


def run_tool(cmd: list[str], timeout: float, input_text: str | None = None) -> tuple[int, str, str]:
    """Run *cmd*, capturing output. Returns (returncode, stdout, stderr); (-1, "", reason) on failure."""
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace",
                                stdin=subprocess.PIPE if input_text is not None else None)
    except (OSError, subprocess.SubprocessError) as exc:  # tool vanished / spawn error
        return -1, "", str(exc)
    with _running_lock:
        _running.add(proc)
    try:
        with proc:                                       # closes the pipes and reaps the process
            try:
                stdout, stderr = proc.communicate(input_text, timeout=timeout)
            except BaseException:
                proc.kill()
                raise
        return proc.returncode, stdout or "", stderr or ""
    except subprocess.TimeoutExpired:
        return -1, "", f"timed out after {timeout:.0f}s"
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)
    finally:
        with _running_lock:
            _running.discard(proc)


def kill_running_tools() -> None:
    """Kill the external tools still running, so none keeps scanning once Hades has exited."""
    with _running_lock:
        for proc in _running:
            if proc.poll() is None:
                proc.kill()


def missing_finding(module: str, tool: str, install_hint: str, what: str) -> Finding:
    """The consistent 'tool not installed' INFO finding (mirrors the sslyze/playwright hints)."""
    return Finding(
        module=module,
        title=f"{tool} Not Installed — {what} Skipped",
        description=(f"{tool} is not installed, so Hades skipped {what}. Install {tool} "
                     f"({install_hint}) to enable this integration; the rest of the scan is unaffected."),
        severity=Severity.INFO,
        recommendation="",
        raw={"tool": tool, "available": False, "confidence": "high"},
    )
