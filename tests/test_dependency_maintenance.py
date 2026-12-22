"""Offline maintenance tests. All data belongs to temporary installations."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import dependency_download as d
import dependency_install as inst


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.data = b"offline archive"
        self.spec = d.DownloadSpec("offline", "https://example.test/a",
                                   hashlib.sha256(self.data).hexdigest(),
                                   len(self.data), {"example.test"})
        self.old = self.root / ".dependency-cache" / "offline"
        self.current = self.root / "maintenance" / ".cache" / "offline"
        mock = patch.object(d, "_open_response", side_effect=AssertionError("network"))
        mock.start()
        self.addCleanup(mock.stop)

    def seed(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        state = dict(d._identity(self.spec), mode="persistent", etag='"test"',
                     resource="a" * 64)
        (directory / "download_state.json").write_text(json.dumps(state), encoding="utf-8")
        (directory / "archive.verified").write_bytes(self.data)

    def test_each_scope_creates_only_its_named_file(self):
        for scope in sorted(d._MAINTENANCE_SCOPES):
            with d._maintenance_lock(self.root, scope):
                self.assertTrue((self.root / "maintenance/.locks" / (scope + ".lock")).is_file())
        self.assertEqual(list(self.root.iterdir()), [self.root / "maintenance"])

    def test_arbitrary_directory_refused_before_creation(self):
        with self.assertRaises(d.DownloadError):
            d.download(self.spec, self.root / "unmanaged" / "offline")
        self.assertFalse(list(self.root.iterdir()))

    def test_install_and_publication_are_independent(self):
        for name in ("ffmpeg", "node"):
            with inst._destination_lock(self.root / name), inst._publication_lock(self.root / name):
                for prefix in ("install-", "publish-"):
                    with self.assertRaises(d.CacheBusy), d._maintenance_lock(self.root, prefix + name):
                        self.fail("unlocked")

    def test_busy_before_cache_io(self):
        with d._maintenance_lock(self.root, "download", source_id="offline"):
            with self.assertRaises(d.CacheBusy):
                d.download(self.spec, self.current)
        self.assertFalse(self.current.exists())
        self.assertFalse(self.old.exists())

    def test_unrelated_data_is_ignored(self):
        self.seed(self.current)
        self.seed(self.old)
        self.assertEqual(d.download(self.spec, self.current), self.current / "archive.verified")
        self.assertEqual({p.name for p in self.old.iterdir()},
                         {"archive.verified", "download_state.json"})

    def test_only_current_layout_is_created(self):
        with d._cache_owner(self.spec, self.current):
            self.assertEqual(list(self.root.iterdir()), [self.root / "maintenance"])
            self.assertEqual({p.name for p in (self.root / "maintenance").iterdir()},
                             {".locks", ".cache"})

    def test_ownership_through_consume_and_cleanup(self):
        self.seed(self.current)
        discard = d._discard
        def owned():
            with self.assertRaises(d.CacheBusy), d._maintenance_lock(
                    self.root, "download", source_id="offline"):
                self.fail("released early")
        def consume(path):
            owned()
            return path.read_bytes()
        def cleanup(directory, spec):
            owned()
            discard(directory, spec)
        with patch.object(d, "_discard", side_effect=cleanup):
            result = d.consume_verified(self.spec, self.current, consume)
        self.assertEqual(result.result, self.data)
        self.assertFalse(result.cache_cleanup_pending)
        self.assertFalse(list(self.current.iterdir()))
        self.assertFalse(self.old.parent.exists())
        self.assertTrue((self.root / "maintenance/.locks/download-offline.lock").is_file())

    def test_consumer_failure_retains_current_bytes(self):
        self.seed(self.current)
        def fail(path):
            raise ValueError("fixture")
        with self.assertRaises(ValueError):
            d.consume_verified(self.spec, self.current, fail)
        self.assertEqual(d.download(self.spec, self.current).read_bytes(), self.data)

    def test_mismatched_identity_refused(self):
        with self.assertRaises(d.DownloadError):
            d.download(self.spec, self.current.parent / "other")
        self.assertFalse(self.current.parent.exists())

    def test_unsafe_cache_parent_preserved(self):
        self.current.parent.parent.mkdir()
        self.current.parent.write_bytes(b"keep")
        with self.assertRaises(d.DownloadError):
            d.download(self.spec, self.current)
        self.assertEqual(self.current.parent.read_bytes(), b"keep")

    def test_new_source_uses_separate_lock(self):
        with d._cache_owner(self.spec, self.current) as directory:
            self.assertEqual(directory, self.current)
            self.assertFalse((directory / "download.lock").exists())

    def test_obsolete_entries_cannot_block_new_work(self):
        for name in (".dependency-locks", ".dependency-cache"):
            (self.root / name).write_bytes(b"untouched")
        with d._maintenance_lock(self.root, "startup"), d._cache_owner(self.spec, self.current):
            self.assertTrue(self.current.is_dir())
        for name in (".dependency-locks", ".dependency-cache"):
            self.assertEqual((self.root / name).read_bytes(), b"untouched")
