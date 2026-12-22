"""Retained archive scanning, publication and cache-consumer wiring."""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_download import CacheConsumption
from dependency_install import InstallProgress, install_cached
from dependency_sources import NODE_SOURCE, FFMPEG_SOURCES
import dependency_archives as archives
import dependency_install as inst


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.directory = self.root / "archives"
        self.data = b"fixture pinned archive"
        self.source = replace(NODE_SOURCE, download=replace(
            NODE_SOURCE.download, size=len(self.data),
            sha256=hashlib.sha256(self.data).hexdigest()))
        self.spec = self.source.download
        self.cache = self.root / "maintenance" / ".cache"
        self.cache.mkdir(parents=True)
        self.verified = self.cache / "archive.verified"
        self.verified.write_bytes(self.data)
        self.filename = "node-v24.22.0-win-x64.zip"

    def test_absent_directory_does_not_create(self):
        self.assertIsNone(archives.find_archive(self.root, (self.source,)))
        self.assertFalse(self.directory.exists())

    def test_renamed_verified_archive_found_and_corrupt_preserved(self):
        self.directory.mkdir()
        invalid = self.directory / "aaa.zip"
        invalid.write_bytes(b"x" * len(self.data))
        valid = self.directory / "zzz renamed"
        valid.write_bytes(self.data)
        self.assertEqual(archives.find_archive(self.root, (self.source,)),
                         (valid, self.source))
        self.assertEqual(invalid.read_bytes(), b"x" * len(self.data))

    def test_wrong_size_and_hash_not_used(self):
        self.directory.mkdir()
        (self.directory / "small.zip").write_bytes(b"x")
        (self.directory / "bad.zip").write_bytes(b"x" * len(self.data))
        self.assertIsNone(archives.find_archive(self.root, (self.source,)))

    def test_unsafe_archive_directory_refused(self):
        self.directory.write_bytes(b"not directory")
        with self.assertRaises(ArchiveError):
            archives.find_archive(self.root, (self.source,))

    def test_subdirectories_not_searched(self):
        nested = self.directory / "nested"
        nested.mkdir(parents=True)
        (nested / self.filename).write_bytes(self.data)
        self.assertIsNone(archives.find_archive(self.root, (self.source,)))

    def test_cancel_scan(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            archives.find_archive(self.root, (self.source,),
                                  progress=InstallProgress(cancel_event=stop))

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_retain_and_reuse_original_cache_untouched(self):
        path = archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(path, self.directory / self.filename)
        self.assertEqual(path.read_bytes(), self.data)
        self.assertEqual(archives.retain_download(self.root, self.spec, self.verified), path)
        self.assertEqual(list(self.directory.iterdir()), [path])
        self.assertEqual(self.verified.read_bytes(), self.data)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_collision_preserves_user_bytes(self):
        self.directory.mkdir()
        original = self.directory / self.filename
        original.write_bytes(b"original")
        path = archives.retain_download(self.root, self.spec, self.verified)
        self.assertNotEqual(path, original)
        self.assertEqual(original.read_bytes(), b"original")
        self.assertEqual(path.read_bytes(), self.data)
        self.assertEqual(archives.retain_download(self.root, self.spec, self.verified), path)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_bad_cache_does_not_publish(self):
        self.verified.write_bytes(b"x" * len(self.data))
        with self.assertRaises(ArchiveError):
            archives.retain_download(self.root, self.spec, self.verified)
        self.assertFalse(list(self.directory.iterdir()))
        self.assertTrue(self.verified.exists())

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_cancel_copy_does_not_publish(self):
        stop = threading.Event()
        def progress(snapshot):
            if snapshot["phase"] == "retaining_archive":
                stop.set()
        with self.assertRaises(ArchiveCancelled):
            archives.retain_download(self.root, self.spec, self.verified,
                                     progress=InstallProgress(progress, stop))
        self.assertFalse(list(self.directory.iterdir()))
        self.assertEqual(self.verified.read_bytes(), self.data)

    @unittest.skipUnless(os.name == "nt", "Windows coordinator")
    def test_retention_before_install_and_cache_cleanup(self):
        order = []
        def consume(spec, directory, consumer, **kwargs):
            result = consumer(self.verified)
            order.append("cleanup")
            return CacheConsumption(result, False)
        def installer(archive, target, warnings):
            self.assertEqual((self.directory / self.filename).read_bytes(), self.data)
            order.append("install")
            return "ready"
        with patch.object(inst, "consume_verified", side_effect=consume):
            result = install_cached(self.spec, self.cache, self.root / "node",
                                    installer, retain_archive=True)
        self.assertEqual(result.result, "ready")
        self.assertEqual(order, ["install", "cleanup"])

    @unittest.skipUnless(os.name == "nt", "Windows coordinator")
    def test_retention_failure_prevents_install_and_cleanup(self):
        def consume(spec, directory, consumer, **kwargs):
            consumer(self.verified)
            self.fail("cache cleanup must not run")
        with patch.object(inst, "consume_verified", side_effect=consume), \
                patch.object(archives, "retain_download", side_effect=ArchiveError("fixture")):
            with self.assertRaisesRegex(ArchiveError, "fixture"):
                install_cached(self.spec, self.cache, self.root / "node",
                               lambda *args: self.fail("install"), retain_archive=True)
        self.assertEqual(self.verified.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
