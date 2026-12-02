"""Session-local, bounded JavaScript execution using a validated NodeRuntime.

Only trusted recorder JavaScript is supported, not arbitrary untrusted
scripts or a sandbox. Each call owns its native child; no process-name or
PID enumeration, shell, system Node discovery or global PATH mutation.
"""
import math
from pathlib import Path
import threading
import time

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_process import run_owned_native
from node_archive import _probe_env
from node_runtime import NodeRuntime

DEFAULT_TIMEOUT = 30.0
MAX_INPUT = 8 * 1024 * 1024
MAX_OUTPUT = 4 * 1024 * 1024


class NodeExecutor:
    def __init__(self, runtime, *, timeout=DEFAULT_TIMEOUT, stop_event=None):
        if not isinstance(runtime, NodeRuntime):
            raise ArchiveError("Validated local Node runtime required")
        path = runtime.executable
        if (not path.is_absolute() or path.name.lower() != "node.exe"
                or path.parent.name.lower() != "node"):
            raise ArchiveError("Explicit local Node executable required")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Positive finite Node timeout required")
        self.runtime = runtime
        self.timeout = timeout
        self._stop = threading.Event()
        self._external_stop = stop_event
        self._idle = threading.Condition()
        self._active = 0

    @property
    def active_count(self):
        with self._idle:
            return self._active

    def check(self):
        if self._stop.is_set() or (self._external_stop is not None
                                   and self._external_stop.is_set()):
            raise ArchiveCancelled("Node session stopping")

    def shutdown(self, timeout=15):
        """Permanently stop admission; wait for this session's owned calls.

        Never kill by PID/name. The running call's owner reaps its child.
        False means not yet drained; caller must not claim shutdown done.
        """
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("Finite nonnegative shutdown timeout required")
        with self._idle:
            self._stop.set()
            return self._idle.wait_for(lambda: self._active == 0, timeout)

    def _run(self, args, *, cwd=None, input_data=None):
        with self._idle:
            self.check()
            self._active += 1
        try:
            self.check()
            output = run_owned_native(
                [str(self.runtime.executable), *args],
                self.runtime.executable.parent.parent if cwd is None else Path(cwd).resolve(strict=True),
                self, timeout=self.timeout, limit=MAX_OUTPUT,
                env=_probe_env(), label="Node", input_data=input_data,
                allow_stderr=True)
            self.check()
            try:
                return output.decode("utf-8", errors="strict")
            except UnicodeError:
                raise ArchiveError("Invalid UTF-8 Node output") from None
        except (OSError, ValueError):
            self.check()
            raise ArchiveError("Node execution input or working directory invalid") from None
        finally:
            with self._idle:
                self._active -= 1
                self._idle.notify_all()

    def run_source(self, source, *, cwd=None):
        """Execute recorder JavaScript via UTF-8 stdin, not a disk script."""
        self.check()
        if not isinstance(source, str):
            raise ArchiveError("Node source must be text")
        try:
            data = source.encode("utf-8", errors="strict")
        except UnicodeError:
            raise ArchiveError("Invalid UTF-8 Node source") from None
        if len(data) > MAX_INPUT:
            raise ArchiveError("Node source size limit exceeded")
        return self._run(["-"], cwd=cwd, input_data=data)

    def run_script(self, script, *args, cwd=None):
        """Run an explicit recorder script path with separate arguments."""
        self.check()
        try:
            script = Path(script).resolve(strict=True)
            if not script.is_file():
                raise OSError
        except (OSError, ValueError, RuntimeError):
            raise ArchiveError("Node script unavailable") from None
        if any(not isinstance(arg, str) or "\0" in arg for arg in args):
            raise ArchiveError("Invalid Node script argument")
        return self._run([str(script), *args], cwd=cwd)
