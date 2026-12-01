"""Offline controller, adapter and native pipe regressions."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import execjs
from archive_extract import ArchiveError, ArchiveCancelled
from dependency_process import run_owned_native
from node_runtime import NodeRuntime
from node_execution import NodeExecutor
from node_execjs import LocalExecJS


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.exe = self.root / "node" / "node.exe"
        self.exe.parent.mkdir()
        self.runtime = NodeRuntime(self.exe, "v24.22.0")
        self.executor = NodeExecutor(self.runtime)

    def test_explicit_path_and_utf8_stdin(self):
        with patch("node_execution.run_owned_native", return_value="ä".encode()) as run:
            self.assertEqual(self.executor.run_source("ä"), "ä")
        args, kwargs = run.call_args
        self.assertEqual(args[0], [str(self.exe), "-"])
        self.assertEqual(args[1], self.root)
        self.assertEqual(kwargs["input_data"], "ä".encode())
        self.assertNotIn("NODE_OPTIONS", kwargs["env"])
        self.assertEqual(self.executor.active_count, 0)

    def test_direct_script_arguments(self):
        script = self.root / "script ä.js"
        script.write_text("", encoding="utf-8")
        with patch("node_execution.run_owned_native", return_value=b"ok") as run:
            self.assertEqual(self.executor.run_script(script, "a b", "&x"), "ok")
        self.assertEqual(run.call_args.args[0], [str(self.exe), str(script), "a b", "&x"])

    def test_invalid_source_and_argument_refused(self):
        script = self.root / "script.js"
        script.touch()
        with patch("node_execution.run_owned_native") as run:
            with self.assertRaises(ArchiveError):
                self.executor.run_source(b"not text")
            with self.assertRaises(ArchiveError):
                self.executor.run_script(script, "a\0b")
            with patch("node_execution.MAX_INPUT", 2), self.assertRaises(ArchiveError):
                self.executor.run_source("abc")
            run.assert_not_called()

    def test_shutdown_refuses_new_work(self):
        self.assertTrue(self.executor.shutdown())
        with patch("node_execution.run_owned_native") as run:
            with self.assertRaises(ArchiveCancelled):
                self.executor.run_source("1")
            run.assert_not_called()

    def test_shutdown_is_session_local(self):
        other = NodeExecutor(self.runtime)
        self.assertTrue(self.executor.shutdown())
        with patch("node_execution.run_owned_native", return_value=b"42"):
            self.assertEqual(other.run_source("42"), "42")
        self.assertTrue(other.shutdown())

    def test_active_call_shutdown_and_drain(self):
        entered = threading.Event()
        errors = []
        def run(*args, **kwargs):
            entered.set()
            self.executor._stop.wait(5)
            self.executor.check()
        def worker():
            try:
                self.executor.run_source("42")
            except ArchiveCancelled:
                errors.append("cancelled")
        with patch("node_execution.run_owned_native", side_effect=run):
            thread = threading.Thread(target=worker)
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
                self.assertEqual(self.executor.active_count, 1)
                self.assertTrue(self.executor.shutdown(5))
            finally:
                self.executor.shutdown(5)
                thread.join(5)
        self.assertEqual(errors, ["cancelled"])
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.executor.active_count, 0)

    def test_failed_call_releases_admission(self):
        with patch("node_execution.run_owned_native", side_effect=ArchiveError("failed")):
            with self.assertRaises(ArchiveError):
                self.executor.run_source("42")
        self.assertEqual(self.executor.active_count, 0)
        self.assertTrue(self.executor.shutdown())

    def test_adapter_bypasses_global_discovery(self):
        env = dict(os.environ)
        with patch.object(execjs, "get", side_effect=AssertionError("global runtime")), \
                patch("execjs._external_runtime._which", side_effect=AssertionError("PATH lookup")), \
                patch.object(self.executor, "run_source", return_value='\n["ok",42]\n') as run:
            runtime = LocalExecJS(self.executor)
            self.assertEqual(runtime._binary(), [str(self.exe)])
            self.assertEqual(runtime.eval("6*7"), 42)
            self.assertIn("6*7", run.call_args.args[0])
        self.assertEqual(dict(os.environ), env)

    def test_adapter_call_and_result(self):
        runtime = LocalExecJS(self.executor)
        with patch.object(self.executor, "run_source", return_value='\n["ok","ä"]\n') as run:
            context = runtime.compile("function echo(x){return x;}")
            self.assertEqual(context.call("echo", "ä"), "ä")
            self.assertIn("function echo", run.call_args.args[0])

    def test_adapter_failure_does_not_expose_output(self):
        runtime = LocalExecJS(self.executor)
        for output in ("bad", '\n["err","secret"]\n'):
            with patch.object(self.executor, "run_source", return_value=output):
                with self.assertRaisesRegex(execjs.ProgramError, "^Local JavaScript evaluation failed$"):
                    runtime.eval("1")

    def test_adapter_cancellation_propagates(self):
        runtime = LocalExecJS(self.executor)
        self.executor.shutdown()
        with self.assertRaises(ArchiveCancelled):
            runtime.eval("1")

    def test_native_stdin_and_stderr_policy(self):
        args = [sys._base_executable, "-u", "-c",
                "import sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d); print('warn',file=sys.stderr)"]
        data = b"abc" * 100000
        self.assertEqual(run_owned_native(args, self.root, None, timeout=10,
                         input_data=data, allow_stderr=True), data)
        with self.assertRaises(ArchiveError):
            run_owned_native(args, self.root, None, timeout=10,
                             input_data=data)

    def test_native_blocked_stdin_timeout(self):
        args = [sys._base_executable, "-u", "-c", "import time; time.sleep(30)"]
        real = subprocess.Popen
        children = []
        def launch(*args, **kwargs):
            child = real(*args, **kwargs)
            children.append(child)
            return child
        with patch("dependency_process.subprocess.Popen", side_effect=launch):
            with self.assertRaisesRegex(ArchiveError, "timed out"):
                run_owned_native(args, self.root, None, timeout=0.3,
                                 input_data=b"x" * 1048576)
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())


if __name__ == "__main__":
    unittest.main()
