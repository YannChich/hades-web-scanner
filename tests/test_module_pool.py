"""Module threads, process exit and external tools must survive something that hangs."""
import subprocess
import sys
import threading
import time
from concurrent.futures import wait
from pathlib import Path

import pytest

from scanner import engine as engine_mod
from scanner import module_pool
from scanner.engine import Finding, ScanEngine, Severity
from scanner.integrations import _external
from scanner.module_pool import ModulePool

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def gate():
    """An event hung callables wait on; always released so that no thread outlives its test."""
    event = threading.Event()
    yield event
    event.set()


class TestModulePool:
    def test_results_and_errors_reach_the_future(self):
        pool = ModulePool(2)
        ok, bad = pool.submit(lambda x: x + 1, 1), pool.submit(lambda: 1 / 0)
        assert ok.result(5) == 2
        assert isinstance(bad.exception(5), ZeroDivisionError)

    def test_never_exceeds_the_worker_limit(self):
        pool, lock, running, peak = ModulePool(3), threading.Lock(), [], []

        def task(i):
            with lock:
                running.append(i)
                peak.append(len(running))
            time.sleep(0.01)
            with lock:
                running.remove(i)

        done, pending = wait([pool.submit(task, i) for i in range(12)], timeout=10)
        assert not pending and len(done) == 12
        assert max(peak) <= 3

    def test_an_abandoned_task_gives_its_slot_back(self, gate):
        pool = ModulePool(1)
        hung, queued = pool.submit(gate.wait), pool.submit(lambda: "ran")
        assert not wait([queued], timeout=0.1).done
        pool.abandon(hung)
        pool.abandon(hung)  # a second call must not free a second slot
        assert queued.result(5) == "ran"

    def test_the_abandoned_worker_does_not_come_back(self, gate):
        """Once unblocked it must leave the queue to its replacement, or the limit would be exceeded."""
        pool, second_gate = ModulePool(1), threading.Event()
        hung = pool.submit(gate.wait)
        pool.abandon(hung)
        replacement, queued = pool.submit(second_gate.wait), pool.submit(lambda: "ran")
        gate.set()
        hung.result(5)
        assert not wait([queued], timeout=0.1).done
        second_gate.set()
        assert replacement.result(5) and queued.result(5) == "ran"

    def test_shutdown_cancels_what_has_not_started(self, gate):
        pool = ModulePool(1)
        hung, queued = pool.submit(gate.wait), pool.submit(lambda: "ran")
        while not hung.running():
            time.sleep(0.01)
        pool.shutdown()
        assert queued.cancelled() and not hung.done()

    def test_scan_with_one_thread_goes_past_a_hung_module(self, monkeypatch, gate):
        """The module queued behind a hung one used to wait for it, forever if it never returned."""
        monkeypatch.setattr(engine_mod, "MODULE_TIMEOUT", 0.2)
        finding = Finding(module="after", title="t", description="", severity=Severity.LOW)
        monkeypatch.setattr(ScanEngine, "_run_module",
                            lambda self, path: gate.wait() and [] if path == "hang" else [finding])
        with ScanEngine("https://example.com", rate_delay=0, threads=1, modules=["hang", "after"]) as eng:
            assert eng.run_scan() == [finding]
        assert {s["name"]: s["status"] for s in eng._run_stats} == {"hang": "timeout", "after": "ok"}


class TestExitProcess:
    def test_normal_exit_when_nothing_runs(self, monkeypatch):
        monkeypatch.setattr(module_pool, "modules_running", lambda: False)
        with pytest.raises(SystemExit) as exc:
            module_pool.exit_process(3)
        assert exc.value.code == 3

    def test_a_hung_module_does_not_delay_the_exit(self):
        """In a real process: the module hangs inside a pool of its own, which Python joins at exit."""
        script = (
            "import time\n"
            "from concurrent.futures import ThreadPoolExecutor\n"
            "from scanner.module_pool import ModulePool, exit_process, modules_running\n"
            "def module():\n"
            "    with ThreadPoolExecutor(2) as pool:\n"
            "        pool.submit(time.sleep, 60).result()\n"
            "ModulePool(1).submit(module)\n"
            "while not modules_running():\n"
            "    time.sleep(0.01)\n"
            "time.sleep(0.2)\n"
            "print('report written')\n"
            "exit_process(2)\n"
        )
        done = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True, timeout=30)
        assert done.returncode == 2
        assert done.stdout == "report written\n"  # buffered output is not lost


class TestRunTool:
    def _py(self, code: str, **kwargs):
        return _external.run_tool([sys.executable, "-c", code], **{"timeout": 30, **kwargs})

    def test_output_and_exit_code(self):
        code = "import sys; print(sys.stdin.read()); print('err', file=sys.stderr); sys.exit(4)"
        returncode, out, err = self._py(code, input_text="hi")
        assert (returncode, out.strip(), err.strip()) == (4, "hi", "err")

    def test_missing_tool(self):
        returncode, out, reason = _external.run_tool(["hades-no-such-tool"], timeout=5)
        assert returncode == -1 and out == "" and reason

    def test_timeout_kills_the_tool(self):
        start = time.monotonic()
        assert self._py("import time; time.sleep(60)", timeout=0.3) == (-1, "", "timed out after 0s")
        assert time.monotonic() - start < 20
        assert not _external._running

    def test_kill_running_tools(self):
        results: list = []
        thread = threading.Thread(target=lambda: results.append(self._py("import time; time.sleep(60)")))
        thread.start()
        while not _external._running:
            time.sleep(0.01)
        _external.kill_running_tools()
        thread.join(20)
        assert results and results[0][0] != 0
        assert not _external._running
