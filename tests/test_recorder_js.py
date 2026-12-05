"""Windows binding and production call-site checks without importing main/src."""
import ast
import asyncio
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

import recorder_js as js
from archive_extract import ArchiveCancelled, ArchiveError
from node_runtime import NodeRuntime, NodeSelection

ROOT = Path(__file__).resolve().parents[1]


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.runtime = NodeRuntime(self.root / "node" / "node.exe", "v24.22.0")
        self.stop = threading.Event()
        for name, value in (("_WINDOWS", True), ("_executor", None), ("_runtime", None)):
            p = patch.object(js, name, value)
            p.start()
            self.addCleanup(p.stop)

    def bind(self):
        with patch.object(js, "select_node", return_value=NodeSelection(self.runtime, "valid")) as select:
            result = js.initialize_node_session(self.root, stop_event=self.stop)
        self.assertEqual(result.runtime, self.runtime)
        self.assertEqual(select.call_args.args, (self.root,))
        return result

    def test_unbound_refuses_compile_and_direct_script(self):
        with patch.object(js.execjs, "compile") as fallback, patch.object(js.subprocess, "run") as run:
            with self.assertRaises(ArchiveError):
                js.compile_js("1")
            with self.assertRaises(ArchiveError):
                asyncio.run(js.run_js_script("migu.js", "arg"))
            fallback.assert_not_called()
            run.assert_not_called()

    def test_missing_and_invalid_are_not_installed_or_bound(self):
        for status in ("missing", "invalid"):
            with patch.object(js, "select_node", return_value=NodeSelection(None, status)):
                self.assertEqual(js.initialize_node_session(self.root).local_status, status)
            self.assertIsNone(js._executor)
            self.assertIsNone(js._runtime)

    def test_bound_compile_uses_private_runtime(self):
        env = dict(os.environ)
        self.bind()
        with patch.object(js.execjs, "compile", side_effect=AssertionError("global runtime")), \
                patch.object(js._executor, "run_source", return_value='\n["ok",42]\n') as run:
            self.assertEqual(js.compile_js("function f(){return 42;}").call("f"), 42)
            run.assert_called_once()
        self.assertEqual(dict(os.environ), env)

    def test_direct_script_uses_same_executor(self):
        self.bind()
        with patch.object(js._executor, "run_script", return_value=" 42\n") as run:
            self.assertEqual(asyncio.run(js.run_js_script("migu.js", "a b")), "42")
            run.assert_called_once_with("migu.js", "a b")

    def test_shutdown_event_rejects_new_calls_and_existing_context(self):
        self.bind()
        context = js.compile_js("function f(){return 42;}")
        self.stop.set()
        with self.assertRaises(ArchiveCancelled):
            js.compile_js("1")
        with self.assertRaises(ArchiveCancelled):
            context.call("f")
        with self.assertRaises(ArchiveCancelled):
            asyncio.run(js.run_js_script("migu.js", "arg"))
        self.assertTrue(js.shutdown_node_session())

    def test_cannot_rebind_after_shutdown(self):
        self.bind()
        self.assertTrue(js.shutdown_node_session())
        with self.assertRaises(ArchiveError):
            js.initialize_node_session(self.root)

    def test_cancelled_start_never_binds(self):
        self.stop.set()
        with patch.object(js, "select_node", return_value=NodeSelection(self.runtime, "valid")):
            with self.assertRaises(ArchiveCancelled):
                js.initialize_node_session(self.root, stop_event=self.stop)
        self.assertIsNone(js._executor)

    def test_coordinator_runtime_is_reused_without_probe(self):
        with patch.object(js, "select_node") as select:
            result = js.initialize_node_session(
                self.root, stop_event=self.stop, validated_runtime=self.runtime)
            self.assertEqual(result.runtime, self.runtime)
            select.assert_not_called()

    def test_coordinator_runtime_from_other_root_refused(self):
        (self.root / "other").mkdir()
        with patch.object(js, "select_node") as select:
            with self.assertRaises(ArchiveError):
                js.initialize_node_session(self.root / "other",
                                           validated_runtime=self.runtime)
            select.assert_not_called()
        self.assertIsNone(js._executor)

    def test_non_windows_compile_unchanged(self):
        with patch.object(js, "_WINDOWS", False), patch.object(js.execjs, "compile", return_value=42) as run:
            self.assertIsNone(js.initialize_node_session(self.root))
            self.assertEqual(js.compile_js("1"), 42)
            run.assert_called_once_with("1")


class WiringTests(unittest.TestCase):
    def test_all_seven_call_sites(self):
        for filename, expected in (("spider.py", 5), ("room.py", 1)):
            tree = ast.parse((ROOT / "src" / filename).read_text(encoding="utf-8-sig"))
            calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
            self.assertEqual(sum(isinstance(n.func, ast.Name) and n.func.id == "compile_js"
                                 for n in calls), expected)
            self.assertEqual(sum(isinstance(n.func, ast.Name) and n.func.id == "run_js_script"
                                 for n in calls), int(filename == "spider.py"))
            self.assertFalse(any(isinstance(n.func, ast.Attribute)
                                 and isinstance(n.func.value, ast.Name)
                                 and n.func.value.id in ("execjs", "subprocess") for n in calls))

    def test_windows_import_skips_legacy_initializer(self):
        tree = ast.parse((ROOT / "src" / "__init__.py").read_text(encoding="utf-8-sig"))
        guard = next(n for n in tree.body if isinstance(n, ast.If))
        self.assertEqual(ast.unparse(guard.test), "os.name != 'nt'")
        self.assertFalse(guard.orelse)
        self.assertIn("check_node()", ast.unparse(guard))

    def test_startup_and_drain_precede_runtime_events(self):
        tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8-sig"))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        def line(name):
            return next(n.lineno for n in calls if n.func.id == name)
        def event(name):
            return next(n.lineno for n in calls if n.func.id == "emit_runtime_event"
                        and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == name)
        self.assertLess(line("initialize_node_session"), event("runtime_started"))
        self.assertLess(line("shutdown_node_session"), event("runtime_stopped"))


if __name__ == "__main__":
    unittest.main()
