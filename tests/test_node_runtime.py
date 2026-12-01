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
    def test_local_preferred(self):
        local = self.make(self.local)
        self.make(self.system)
        with patch.object(nr, "_probe", return_value="v24.22.0") as probe:
            result = nr.select_node(self.root, search_path=str(self.system.parent))
        self.assertEqual(result, nr.NodeSelection(
            nr.NodeRuntime(local, "v24.22.0", "local"), "valid", 0))
        probe.assert_called_once_with(local, None)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_missing_local_uses_system(self):
        system = self.make(self.system)
        with patch.object(nr, "_probe", return_value="v22.1.0"):
            result = nr.select_node(self.root, search_path=str(self.system.parent))
        self.assertEqual(result, nr.NodeSelection(
            nr.NodeRuntime(system, "v22.1.0", "system"), "missing", 1))

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_invalid_local_not_retried_or_changed(self):
        local = self.make(self.local)
        system = self.make(self.system)
        before = local.read_bytes()
        def probe(path, progress):
            if path == local:
                raise ArchiveError("incompatible")
            self.assertEqual(path, system)
            return "v24.22.0"
        with patch.object(nr, "_probe", side_effect=probe) as run:
            result = nr.select_node(self.root, search_path=os.pathsep.join(
                [str(local.parent), str(system.parent)]))
        self.assertEqual(result.local_status, "invalid")
        self.assertEqual(result.runtime.executable, system)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(local.read_bytes(), before)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_partial_local_directory_invalid(self):
        self.local.parent.mkdir()
        result = nr.select_node(self.root, search_path="")
        self.assertEqual(result, nr.NodeSelection(None, "invalid", 0))

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_no_relative_path_or_cwd_search(self):
        with patch.object(nr, "_probe") as run:
            result = nr.select_node(self.root, search_path=";.;relative;")
        self.assertEqual(result, nr.NodeSelection(None, "missing", 0))
        run.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_duplicate_invalid_system_candidate(self):
        self.make(self.system)
        with patch.object(nr, "_probe", side_effect=ArchiveError("bad")) as run:
            result = nr.select_node(self.root, search_path=os.pathsep.join(
                [str(self.system.parent)] * 2))
        self.assertEqual(result, nr.NodeSelection(None, "missing", 1))
        run.assert_called_once()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_cancel_not_treated_as_incompatible(self):
        self.make(self.local)
        self.make(self.system)
        with patch.object(nr, "_probe", side_effect=ArchiveCancelled("stop")) as run:
            with self.assertRaises(ArchiveCancelled):
                nr.select_node(self.root, search_path=str(self.system.parent))
        run.assert_called_once()

    def test_pre_cancel(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(ArchiveCancelled):
            nr.select_node(self.root, progress=InstallProgress(cancel_event=cancel))


if __name__ == "__main__":
    unittest.main()
