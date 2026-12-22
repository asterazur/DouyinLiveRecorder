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
        self.directory = self.root / "maintenance" / "archives"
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


    def test_root_level_archives_ignored(self):
        obsolete = self.root / "archives"
        obsolete.mkdir()
        (obsolete / self.filename).write_bytes(self.data)
        self.assertIsNone(archives.find_archive(self.root, (self.source,)))
        self.assertFalse(self.directory.exists())

    def test_unsafe_maintenance_refused(self):
        root = self.root / "other"
        root.mkdir()
        (root / "maintenance").write_bytes(b"keep")
        with self.assertRaises(ArchiveError):
            archives.find_archive(root, (self.source,))

    def test_preference_and_duplicate_pins(self):
        self.directory.mkdir()
        (self.directory / "aaa").write_bytes(b"x" * len(self.data))
        (self.directory / "zzz").write_bytes(self.data)
        other = replace(self.source, download=replace(
            self.spec, sha256=hashlib.sha256(b"x" * len(self.data)).hexdigest()))
        with patch.object(archives, "verify_file", wraps=inst.verify_file) as check:
            result = archives.find_archive(self.root, (self.source, self.source, other))
        self.assertEqual(result, (self.directory / "zzz", self.source))
        self.assertEqual(check.call_count, 2)
        (self.directory / "zzz").unlink()
        with patch.object(archives, "verify_file", wraps=inst.verify_file) as check:
            result = archives.find_archive(self.root, (self.source, self.source, other))
        self.assertEqual(result, (self.directory / "aaa", other))
        self.assertEqual(check.call_count, 2)

    def test_read_failure_is_not_a_miss(self):
        self.directory.mkdir()
        (self.directory / "candidate").write_bytes(self.data)
        for error in (PermissionError(), FileNotFoundError(), ArchiveError("short read")):
            with patch.object(archives, "verify_file", side_effect=error):
                with self.assertRaisesRegex(ArchiveError, "Could not verify"):
                    archives.find_archive(self.root, (self.source,))

    def test_unreadable_then_valid(self):
        self.directory.mkdir()
        for name in ("a", "b"):
            (self.directory / name).write_bytes(self.data)
        def verify(path, *args, **kwargs):
            if path.name == "a":
                raise PermissionError()
            inst.verify_file(path, *args, **kwargs)
        with patch.object(archives, "verify_file", side_effect=verify):
            match = archives.find_archive(self.root, (self.source,))
        self.assertEqual(match[0], self.directory / "b")

    def test_cancel_after_match(self):
        self.directory.mkdir()
        (self.directory / "copy").write_bytes(self.data)
        stop = threading.Event()
        def report(event):
            if event["phase"] == "retained_archive_verified":
                stop.set()
        with self.assertRaises(ArchiveCancelled):
            archives.find_archive(self.root, (self.source,), progress=InstallProgress(report, stop))

    def test_offline_placeholder_never_opened(self):
        from types import SimpleNamespace
        self.directory.mkdir()
        path = self.directory / "offline"
        path.write_bytes(self.data)
        original = Path.lstat
        def stat(item, *args, **kwargs):
            info = original(item, *args, **kwargs)
            if item == path:
                return SimpleNamespace(st_mode=info.st_mode, st_size=info.st_size,
                                       st_nlink=1, st_file_attributes=0x1000)
            return info
        with patch.object(Path, "lstat", stat), patch.object(archives, "verify_file") as verify:
            with self.assertRaises(ArchiveError):
                archives.find_archive(self.root, (self.source,))
            verify.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_renamed_copy_rechecked_under_lock(self):
        from dependency_download import CacheBusy, _maintenance_lock
        self.directory.mkdir()
        renamed = self.directory / "completely renamed"
        self.assertIsNone(archives.find_archive(self.root, (self.source,)))
        renamed.write_bytes(self.data)
        def verify(*args, **kwargs):
            with self.assertRaises(CacheBusy), _maintenance_lock(self.root, "archives"):
                self.fail("writer lock missing")
            return inst.verify_file(*args, **kwargs)
        with patch.object(archives, "verify_file", side_effect=verify), \
                patch.object(archives, "copy_and_verify", side_effect=AssertionError("copied")):
            result = archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(result, renamed)
        self.assertEqual(list(self.directory.iterdir()), [renamed])

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_suffix_gap_does_not_duplicate(self):
        self.directory.mkdir()
        (self.directory / self.filename).write_bytes(b"keep")
        canonical = Path(self.filename)
        retained = self.directory / f"{canonical.stem}-{self.spec.sha256[:12]}-009.zip"
        retained.write_bytes(self.data)
        self.assertEqual(archives.retain_download(self.root, self.spec, self.verified), retained)
        self.assertEqual(len(list(self.directory.iterdir())), 2)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_busy_writer_refused(self):
        from dependency_download import CacheBusy, _maintenance_lock
        with _maintenance_lock(self.root, "archives"), self.assertRaises(CacheBusy):
            archives.retain_download(self.root, self.spec, self.verified)
        self.assertFalse(self.directory.exists())
        self.assertEqual(self.verified.read_bytes(), self.data)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_unreadable_match_blocks_publication(self):
        self.directory.mkdir()
        retained = self.directory / "renamed"
        retained.write_bytes(self.data)
        with patch.object(archives, "verify_file", side_effect=PermissionError()):
            with self.assertRaises(ArchiveError):
                archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(list(self.directory.iterdir()), [retained])
        self.assertEqual(self.verified.read_bytes(), self.data)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_private_stage_failure_preserves_cache(self):
        with patch.object(archives.os, "fsync", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(self.verified.read_bytes(), self.data)
        self.assertFalse(list(self.directory.iterdir()))

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_collision_at_rename_is_not_replaced(self):
        target = self.directory / self.filename
        def collide(path, *args, **kwargs):
            inst.verify_file(path, *args, **kwargs)
            if path.name == "archive.partial":
                target.write_bytes(b"keep")
        with patch.object(archives, "verify_file", side_effect=collide):
            with self.assertRaises(FileExistsError):
                archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(target.read_bytes(), b"keep")
        self.assertEqual(self.verified.read_bytes(), self.data)

    @unittest.skipUnless(os.name == "nt", "Windows archive publication")
    def test_failed_readback_preserves_source(self):
        def readback(path, *args, **kwargs):
            if path.parent == self.directory:
                raise ArchiveError("readback")
            inst.verify_file(path, *args, **kwargs)
        with patch.object(archives, "verify_file", side_effect=readback):
            with self.assertRaisesRegex(ArchiveError, "readback"):
                archives.retain_download(self.root, self.spec, self.verified)
        self.assertEqual(self.verified.read_bytes(), self.data)


if __name__ == "__main__":
    unittest.main()
