"""Offline coordination checks; no network or third-party executables."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

from archive_extract import ArchiveError, ArchiveCancelled
import dependency_download as dl
import dependency_install as inst
import ffmpeg_archive as ff
from dependency_sources import DependencySource
from test_ffmpeg_archive import pe


def digest(data):
    return hashlib.sha256(data).hexdigest()


class CoordinationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cache_root = self.root / "maintenance" / ".cache"
        self.cache_root.mkdir(parents=True)
        self.destination = self.root / "ffmpeg"
        self.payload = b"pinned test data"
        self.spec = dl.DownloadSpec("test-source", "https://example.test/asset",
                                    digest(self.payload), len(self.payload),
                                    frozenset({"example.test"}))
        self.seed(self.spec, self.payload)
        self.cache = self.cache_root / self.spec.source_id
        self.archive = self.cache / "archive.verified"
        self.network = patch.object(dl, "_open_response",
                                    side_effect=AssertionError("Unexpected network"))
        self.open_response = self.network.start()
        self.addCleanup(self.network.stop)

    def seed(self, spec, payload):
        cache = self.cache_root / spec.source_id
        cache.mkdir(exist_ok=True)
        state = dict(dl._identity(spec), mode="persistent", etag='"test"',
                     resource="a" * 64)
        (cache / "download_state.json").write_text(json.dumps(state), encoding="utf-8")
        blocks = cache / "blocks"
        blocks.mkdir(exist_ok=True)
        for index in range(dl._block_count(spec)):
            offset = index * dl.BLOCK_SIZE
            dl._commit_block(blocks, spec, state, index,
                             payload[offset:offset + dl.BLOCK_SIZE])
        (cache / "archive.verified").write_bytes(payload)

    def consume(self, callback):
        return dl.consume_verified(self.spec, self.cache, callback)

    def test_cache_lock_held_through_consumer_and_cleanup(self):
        original = dl._discard
        def assert_locked():
            with self.assertRaises(dl.CacheBusy):
                dl.download(self.spec, self.cache)
        def consume(path):
            self.assertEqual(path.read_bytes(), self.payload)
            assert_locked()
            return "published"
        def discard(directory, spec):
            assert_locked()
            original(directory, spec)
        with patch.object(dl, "_discard", side_effect=discard):
            result = self.consume(consume)
        self.assertEqual(result, dl.CacheConsumption("published", False))
        self.assertEqual({p.name for p in self.cache.iterdir()}, set())
        with dl._maintenance_lock(self.root, "download", source_id=self.spec.source_id):
            pass

    def test_consumer_failure_and_cancel_retain_cache(self):
        for error in (ArchiveError("test"), ArchiveCancelled("test"),
                      dl.DownloadCancelled("consumer test"), OSError("test")):
            before = {p.relative_to(self.cache): p.read_bytes()
                      for p in self.cache.rglob("*") if p.is_file()}
            def fail(path):
                raise error
            with self.subTest(error=type(error)), self.assertRaises(type(error)):
                self.consume(fail)
            after = {p.relative_to(self.cache): p.read_bytes()
                     for p in self.cache.rglob("*") if p.is_file()}
            self.assertEqual(before, after)
        with dl._maintenance_lock(self.root, "download", source_id=self.spec.source_id):
            pass

    def test_cache_cleanup_failure_is_success_warning(self):
        with patch.object(dl, "_discard", side_effect=PermissionError("test")):
            with self.assertLogs("dependency_download", level="WARNING"):
                result = self.consume(lambda path: "published")
        self.assertEqual(result, dl.CacheConsumption("published", True))
        self.assertTrue(self.archive.is_file())

    def test_download_pause_retains_cache_without_consumer(self):
        event = threading.Event()
        event.set()
        with patch.object(dl, "_discard") as discard:
            with self.assertRaises(dl.DownloadPaused):
                dl.consume_verified(self.spec, self.cache,
                    lambda path: self.fail("Consumer called"),
                    progress=dl.DownloadProgress(pause_event=event))
            discard.assert_not_called()
        self.assertTrue(self.archive.is_file())

    def test_download_cancel_uses_existing_discard_policy(self):
        event = threading.Event()
        event.set()
        with self.assertRaises(dl.DownloadCancelled):
            dl.consume_verified(self.spec, self.cache,
                lambda path: self.fail("Consumer called"),
                progress=dl.DownloadProgress(cancel_event=event))
        self.assertEqual({p.name for p in self.cache.iterdir()}, set())

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_destination_busy_precedes_cache_access(self):
        with inst._destination_lock(self.destination):
            with patch.object(inst, "consume_verified") as consume:
                with self.assertRaises(inst.DestinationBusy):
                    inst.install_cached(self.spec, self.cache_root,
                        self.destination, lambda *args: self.fail())
                consume.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_existing_destination_preserved_before_cache_access(self):
        self.destination.mkdir()
        marker = self.destination / "keep"
        marker.write_bytes(b"keep")
        with patch.object(inst, "consume_verified") as consume:
            with self.assertRaisesRegex(ArchiveError, "already exists"):
                inst.install_cached(self.spec, self.cache_root,
                    self.destination, lambda *args: self.fail())
            consume.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"keep")

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_cache_busy_releases_destination(self):
        with dl._maintenance_lock(self.root, "download", source_id=self.spec.source_id):
            with self.assertRaises(dl.CacheBusy):
                inst.install_cached(self.spec, self.cache_root,
                    self.destination, lambda *args: self.fail())
        with inst._destination_lock(self.destination):
            pass

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_coordinated_pinned_zip_publication(self):
        import io
        stream = io.BytesIO()
        files = {"ffmpeg.exe": pe(), "ffplay.exe": pe(),
                 "ffprobe.exe": pe(), "LICENSE": b"test licence"}
        with zipfile.ZipFile(stream, "w") as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        payload = stream.getvalue()
        spec = dl.DownloadSpec("zip-test", "https://example.test/asset.zip",
                               digest(payload), len(payload),
                               frozenset({"example.test"}))
        self.seed(spec, payload)
        source = DependencySource("ffmpeg", "9.1", "zip", spec)
        pins = {name: (len(data), digest(data)) for name, data in files.items()}
        def runtime(base):
            self.assertFalse(self.destination.exists())
            with self.assertRaises(inst.DestinationBusy):
                with inst._destination_lock(self.destination):
                    pass
            with self.assertRaises(dl.CacheBusy):
                dl.download(spec, self.cache_root / spec.source_id)
            return "ffmpeg version 9.1-test"
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", pins), \
                patch.object(ff, "_run_checks", side_effect=runtime):
            result = ff.install_pinned_dependency(
                source, self.cache_root, self.destination)
        self.assertEqual(result, inst.CoordinatedInstall("ffmpeg version 9.1-test",
                                                         False, False))
        self.assertEqual({p.name for p in self.destination.iterdir()}, set(files))
        self.assertEqual({p.name for p in (self.cache_root / spec.source_id).iterdir()},
                         set())
        self.assertTrue(self.archive.is_file())  # different source untouched

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_staging_cleanup_warning_after_publication(self):
        warnings = []
        events = []
        def extract(archive, unpacked):
            unpacked.mkdir()
            (unpacked / "marker").write_bytes(b"installed")
        original = tempfile.TemporaryDirectory.cleanup
        def cleanup(temp):
            original(temp)
            raise PermissionError("injected post-cleanup failure")
        with patch.object(tempfile.TemporaryDirectory, "cleanup", cleanup):
            with self.assertLogs("dependency_install", level="WARNING"):
                result = inst.install_staged(
                    self.destination, archive_name="verified.zip",
                    stage_prefix=".test-stage-",
                    acquire=lambda path: path.write_bytes(b"archive"),
                    extract=extract, validate=lambda base: (base, "ok"),
                    progress=ff.InstallProgress(events.append),
                    cleanup_warnings=warnings)
        self.assertEqual(result, "ok")
        self.assertEqual(warnings, ["staging"])
        self.assertEqual(events[-1]["phase"], "staging_cleanup_warning")
        self.assertEqual((self.destination / "marker").read_bytes(), b"installed")

    @unittest.skipUnless(os.name == "nt", "Windows destination publication")
    def test_cache_root_cannot_be_destination(self):
        self.destination.mkdir()
        with patch.object(inst, "consume_verified") as consume:
            with self.assertRaisesRegex(ArchiveError, "separate"):
                inst.install_cached(self.spec, self.destination, self.destination,
                                    lambda *args: self.fail())
            consume.assert_not_called()


if __name__ == "__main__":
    unittest.main()
