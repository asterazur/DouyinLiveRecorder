"""Offline selection and probe tests (no actual Node executables)."""
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import json

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_install import InstallProgress
import node_runtime as nr
from test_ffmpeg_archive import pe


class NodeRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.local = self.root / "node" / "node.exe"
        self.system = self.root / "system" / "node.exe"

    def make(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pe())
        return path.resolve()

    def test_version_policy(self):
        for version in ("v22.0.0", "v24.22.0", "v26.1.0"):
            self.assertEqual(nr._version(version), version)
        for version in ("v20.99.0", "v24.0.0-rc.1", "24.0.0", "v024.0.0"):
            with self.subTest(version=version), self.assertRaises(ArchiveError):
                nr._version(version)

    def test_compatibility_probe(self):
        path = self.make(self.local)
        data = {"version": "v24.22.0", "platform": "win32", "arch": "x64",
                "value": 42, "hash": nr.EXPECTED_HASH}
        with patch.object(nr, "run_owned_native", side_effect=[
                b"v24.22.0\r\n", json.dumps(data).encode()]) as run:
            self.assertEqual(nr._probe(path), "v24.22.0")
        self.assertEqual(run.call_args_list[0].args[0], [str(path), "--version"])
        self.assertEqual(run.call_args_list[1].args[0], [str(path), "-e", nr.PROBE])

    def test_wrong_probe_rejected(self):
        path = self.make(self.local)
        with patch.object(nr, "run_owned_native", side_effect=[
                b"v24.22.0", b'{"value":42}']):
            with self.assertRaisesRegex(ArchiveError, "compatibility"):
                nr._probe(path)

    def test_bad_pe_not_executed(self):
        self.local.parent.mkdir()
        self.local.write_bytes(b"not PE")
        with patch.object(nr, "run_owned_native") as run:
            with self.assertRaises(ArchiveError):
                nr._probe(self.local)
            run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_local_only(self):
        local = self.make(self.local)
        self.make(self.system)
        with patch.dict(os.environ, {"PATH": str(self.system.parent)}), \
                patch.object(nr, "_probe", return_value="v24.22.0") as probe:
            before = dict(os.environ)
            result = nr.select_node(self.root)
            self.assertEqual(dict(os.environ), before)
        self.assertEqual(result, nr.NodeSelection(
            nr.NodeRuntime(local, "v24.22.0"), "valid"))
        probe.assert_called_once_with(local, None)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_missing_local_ignores_system(self):
        self.make(self.system)
        with patch.dict(os.environ, {"PATH": str(self.system.parent)}), \
                patch.object(nr, "_probe") as run:
            self.assertEqual(nr.select_node(self.root),
                             nr.NodeSelection(None, "missing"))
            run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_invalid_local_ignores_system_and_preserves_files(self):
        local = self.make(self.local)
        self.make(self.system)
        before = local.read_bytes()
        with patch.dict(os.environ, {"PATH": str(self.system.parent)}), \
                patch.object(nr, "_probe", side_effect=ArchiveError("bad")) as run:
            self.assertEqual(nr.select_node(self.root),
                             nr.NodeSelection(None, "invalid"))
            run.assert_called_once_with(local, None)
        self.assertEqual(local.read_bytes(), before)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_partial_local_directory_invalid(self):
        self.local.parent.mkdir()
        with patch.object(nr, "_probe") as run:
            self.assertEqual(nr.select_node(self.root),
                             nr.NodeSelection(None, "invalid"))
            run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_local_directory_is_file(self):
        self.local.parent.write_bytes(b"keep")
        with patch.object(nr, "_probe") as run:
            self.assertEqual(nr.select_node(self.root),
                             nr.NodeSelection(None, "invalid"))
            run.assert_not_called()
        self.assertEqual(self.local.parent.read_bytes(), b"keep")

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_non_plain_local_refused(self):
        self.make(self.local)
        with patch.object(nr, "_plain_local", return_value=False), \
                patch.object(nr, "_probe") as run:
            self.assertEqual(nr.select_node(self.root),
                             nr.NodeSelection(None, "invalid"))
            run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_relocated_root_resolves_new_path(self):
        first = self.root / "first"
        original = self.make(first / "node" / "node.exe")
        second = self.root / "moved \u00e4"
        with patch.object(nr, "_probe", return_value="v24.22.0") as run:
            self.assertEqual(nr.select_node(first).runtime.executable, original)
            first.rename(second)
            moved = (second / "node" / "node.exe").resolve()
            self.assertEqual(nr.select_node(second).runtime.executable, moved)
        self.assertEqual([call.args[0] for call in run.call_args_list],
                         [original, moved])

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_cancel_not_treated_as_incompatible(self):
        self.make(self.local)
        with patch.object(nr, "_probe", side_effect=ArchiveCancelled("stop")) as run:
            with self.assertRaises(ArchiveCancelled):
                nr.select_node(self.root)
        run.assert_called_once()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_cancel_after_probe(self):
        self.make(self.local)
        cancel = threading.Event()
        def probe(*args):
            cancel.set()
            return "v24.22.0"
        with patch.object(nr, "_probe", side_effect=probe):
            with self.assertRaises(ArchiveCancelled):
                nr.select_node(self.root, progress=InstallProgress(cancel_event=cancel))

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_missing_root_is_error_not_missing_dependency(self):
        with self.assertRaisesRegex(ArchiveError, "root unavailable"):
            nr.select_node(self.root / "absent")

    def test_pre_cancel(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(ArchiveCancelled):
            nr.select_node(self.root, progress=InstallProgress(cancel_event=cancel))


if __name__ == "__main__":
    unittest.main()
