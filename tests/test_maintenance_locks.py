"""Offline lock checks on disposable roots. No installed recorder required."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import dependency_download as d
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE


class MaintenanceLocks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.locks = self.root / "maintenance" / ".locks"

    def test_scopes(self):
        scopes = ("archives", "startup", "manifest", "install-ffmpeg",
                  "install-node", "publish-ffmpeg", "publish-node")
        for scope in scopes:
            with d._maintenance_lock(self.root, scope):
                self.assertTrue((self.locks / (scope + ".lock")).is_file())
        self.assertEqual(sorted(p.name for p in self.locks.iterdir()),
                         sorted(s + ".lock" for s in scopes))

    def test_pinned_sources(self):
        ids = [s.download.source_id for s in (*FFMPEG_SOURCES, NODE_SOURCE)]
        self.assertEqual(len(ids), len(set(ids)))
        for key in ids:
            with d._maintenance_lock(self.root, "download", source_id=key):
                self.assertTrue((self.locks / f"download-{key}.lock").is_file())

    def test_invalid_before_creation(self):
        for scope, key in [("other", None), ("archives", "a"), ("../a", None),
                           ("download", None), (None, None)] + [
                ("download", k) for k in ("", ".", "..", "node.", "a/b", "a:b",
                                          "A", "con.txt", "lpt1", "x"*101, "a\\b")]:
            with self.assertRaises(d.DownloadError):
                with d._maintenance_lock(self.root, scope, source_id=key):
                    self.fail("unexpected acquisition")
        self.assertFalse(self.locks.parent.exists())

    def test_independent_and_busy(self):
        with d._maintenance_lock(self.root, "archives"):
            with d._maintenance_lock(self.root, "manifest"):
                with self.assertRaises(d.CacheBusy):
                    with d._maintenance_lock(self.root, "archives"):
                        self.fail("double acquisition")

    def test_download_isolation(self):
        with d._maintenance_lock(self.root, "download", source_id="one"):
            with d._maintenance_lock(self.root, "download", source_id="two"):
                with self.assertRaises(d.CacheBusy):
                    with d._maintenance_lock(self.root, "download", source_id="one"):
                        self.fail("double acquisition")

    def test_release_preserves_bytes(self):
        self.locks.mkdir(parents=True)
        path = self.locks / "startup.lock"
        path.write_bytes(b"fixture")
        with self.assertRaisesRegex(ValueError, "fixture"):
            with d._maintenance_lock(self.root, "startup"):
                raise ValueError("fixture")
        with d._maintenance_lock(self.root, "startup"):
            pass
        self.assertEqual(path.read_bytes(), b"fixture")

    def test_wrong_parent_type(self):
        self.locks.parent.write_bytes(b"keep")
        with self.assertRaises(d.DownloadError):
            with d._maintenance_lock(self.root, "archives"):
                self.fail("unsafe parent")
        self.assertEqual(self.locks.parent.read_bytes(), b"keep")

    def test_wrong_lock_type(self):
        (self.locks / "archives.lock").mkdir(parents=True)
        with self.assertRaises(d.DownloadError):
            with d._maintenance_lock(self.root, "archives"):
                self.fail("unsafe lock")

    def test_legacy_identity(self):
        directory = self.root / ".dependency-locks" / "archives"
        with d._locked(directory):
            self.assertTrue((directory / "download.lock").is_file())
            with self.assertRaises(d.CacheBusy):
                with d._lock_file(directory / "download.lock"):
                    self.fail("legacy lock bypassed")
        self.assertFalse(self.locks.parent.exists())

    def test_other_process(self):
        code = """
import sys
sys.path.insert(0, sys.argv[1])
import dependency_download as d
try:
    with d._maintenance_lock(sys.argv[2], "archives"):
        print("free")
except d.CacheBusy:
    print("busy")
"""
        def probe():
            return subprocess.check_output(
                [sys.executable, "-I", "-B", "-c", code,
                 str(Path(d.__file__).resolve().parent), str(self.root)],
                text=True, timeout=20).strip()
        with d._maintenance_lock(self.root, "archives"):
            self.assertEqual(probe(), "busy")
        self.assertEqual(probe(), "free")
