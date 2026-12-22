"""
module_pool — the worker threads that run scan modules, built to survive one that never returns.

``ThreadPoolExecutor`` assumes every task ends: a hung module keeps its worker for good, so with few
threads the modules queued behind it never start, and the interpreter waits for it before exiting. This
pool runs modules on daemon threads and replaces the worker of a module the engine gives up on.
"""
from __future__ import annotations

import os
import sys
import threading
import weakref
from collections import deque
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any, NoReturn

from loguru import logger

# Every worker of the process still running a module, abandoned ones included.
_busy: weakref.WeakSet[threading.Thread] = weakref.WeakSet()
_busy_lock = threading.Lock()


class ModulePool:
    """Runs submitted callables on at most *workers* threads, not counting abandoned ones."""

    def __init__(self, workers: int) -> None:
        self._limit = max(1, workers)
        self._queue: deque[tuple[Future, Callable[..., Any], tuple]] = deque()
        self._abandoned: set[Future] = set()
        self._workers = 0
        self._lock = threading.Lock()

    def submit(self, fn: Callable[..., Any], *args: Any) -> Future:
        future: Future = Future()
        with self._lock:
            self._queue.append((future, fn, args))
            self._spawn_if_needed()
        return future

    def abandon(self, future: Future) -> None:
        """Stop counting on *future*: its thread is left behind and another one takes its place."""
        with self._lock:
            if future.done() or future in self._abandoned:
                return
            self._abandoned.add(future)
            self._workers -= 1
            self._spawn_if_needed()

    def shutdown(self) -> None:
        """Drop the callables that have not started. Never waits for the running ones."""
        with self._lock:
            while self._queue:
                self._queue.popleft()[0].cancel()

    def _spawn_if_needed(self) -> None:
        if self._queue and self._workers < self._limit:
            self._workers += 1
            threading.Thread(target=self._work, name="hades-module", daemon=True).start()

    def _work(self) -> None:
        while True:
            with self._lock:
                if not self._queue:
                    self._workers -= 1
                    return
                future, fn, args = self._queue.popleft()
            if not future.set_running_or_notify_cancel():
                continue
            with _busy_lock:
                _busy.add(threading.current_thread())
            try:
                result = fn(*args)
            except BaseException as exc:  # noqa: BLE001 — handed to whoever reads the future
                error: BaseException | None = exc
            else:
                error = None
            with _busy_lock:
                _busy.discard(threading.current_thread())
            with self._lock:
                # Settled under the lock, so that abandon() sees either a finished or a running module.
                replaced = future in self._abandoned
                if error is not None:
                    future.set_exception(error)
                else:
                    future.set_result(result)
            if replaced:
                return


def modules_running() -> bool:
    """True when a module is still executing somewhere in the process."""
    with _busy_lock:
        return any(thread.is_alive() for thread in _busy)


def exit_process(code: int) -> NoReturn:
    """End the process with *code* without waiting for a module that is still running.

    Modules use thread pools of their own, which Python joins at exit: a hung module (or Ctrl+C in the
    middle of a scan) would otherwise keep the finished process alive. Reports are already written.
    """
    if not modules_running():
        sys.exit(code)
    from scanner.integrations._external import kill_running_tools  # local import avoids a cycle
    kill_running_tools()
    logger.complete()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):               # closed pipe or stream
            pass
    os._exit(code)
