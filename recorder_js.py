"""Recorder JavaScript binding: one explicit Windows runtime per process.

Windows import is side-effect free. No system runtime lookup, global
ExecJS registration, PATH modification or implicit installer. Non-Windows
keeps the existing upstream execution behavior.
"""
import asyncio
import os
import subprocess

import execjs
from archive_extract import ArchiveCancelled, ArchiveError
from node_runtime import select_node, NodeRuntime, NodeSelection
from pathlib import Path
from node_execution import NodeExecutor
from node_execjs import LocalExecJS

_WINDOWS = os.name == "nt"
_executor = None
_runtime = None


class _StartupCancellation:
    def __init__(self, event):
        self.event = event

    def check(self):
        if self.event is not None and self.event.is_set():
            raise ArchiveCancelled("Node startup cancelled")


def initialize_node_session(recorder_root, *, stop_event=None, validated_runtime=None):
    """Call once from the main thread, before admitting room workers.

    Return the selection (including missing/invalid); do not install or
    repair. A stopped session cannot be rebound in the same process.
    """
    global _executor, _runtime
    if not _WINDOWS:
        return None
    if _executor is not None:
        raise ArchiveError("Node session already initialized")
    cancellation = _StartupCancellation(stop_event)
    cancellation.check()
    if validated_runtime is None:
        selection = select_node(recorder_root, progress=cancellation)
    else:
        # Trusted internal caller: coordinator already checked inventory and
        # compatibility. Do not launch a duplicate native probe.
        expected = Path(recorder_root).resolve(strict=True) / "node" / "node.exe"
        if (not isinstance(validated_runtime, NodeRuntime)
                or validated_runtime.executable != expected):
            raise ArchiveError("Validated Node runtime does not belong to this installation")
        selection = NodeSelection(validated_runtime, "valid")
    cancellation.check()
    if selection.runtime is not None:
        executor = NodeExecutor(selection.runtime, stop_event=stop_event)
        runtime = LocalExecJS(executor)
        executor.check()
        _executor, _runtime = executor, runtime
    return selection


def compile_js(source):
    if not _WINDOWS:
        return execjs.compile(source)
    if _runtime is None:
        raise ArchiveError("Local Node session not initialized")
    _executor.check()
    return _runtime.compile(source)


async def run_js_script(script, *args):
    if not _WINDOWS:
        result = await asyncio.to_thread(
            subprocess.run, ["node", str(script), *args],
            capture_output=True, text=True, check=True)
        return result.stdout.strip()
    if _executor is None:
        raise ArchiveError("Local Node session not initialized")
    return (await asyncio.to_thread(_executor.run_script, script, *args)).strip()


def shutdown_node_session(timeout=15):
    """Stop admission and wait for this process's owned Node calls."""
    return _executor is None or _executor.shutdown(timeout)
