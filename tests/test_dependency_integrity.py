"""Offline integrity envelope, readback and publication regressions."""
import copy
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
import dependency_integrity as di
import dependency_install as inst
import node_runtime as nr
import ffmpeg_runtime as fr


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.node = self.root / "node"
        self.node.mkdir()
        (self.node / "node.exe").write_bytes(b"fixture")
        (self.node / "empty").mkdir()
        (self.root / "config").mkdir()
        self.inventory = di.inventory_tree(self.node)
        self.manifest = {"schema": 1, "components": {"node": {
            "version": "test", "source": "fixture",
            "reference": "pinned_archive", "verified_at": "2026-12-03T00:00:00Z",
            "inventory": self.inventory}}}

    def test_roundtrip_random_nonce_and_no_plaintext(self):
        first = di.seal_manifest(self.manifest)
        second = di.seal_manifest(self.manifest)
        self.assertNotEqual(first, second)
        self.assertNotIn(b"node.exe", first)
        self.assertEqual(di.open_manifest(first), self.manifest)
        self.assertEqual(di.open_manifest(second), self.manifest)

    def test_corruption_and_truncation_rejected(self):
        value = di.seal_manifest(self.manifest)
        for index in (0, len(di.MAGIC), len(di.MAGIC)+12, len(value)-1):
            corrupt = bytearray(value)
            corrupt[index] ^= 1
            with self.assertRaises(ArchiveError):
                di.open_manifest(bytes(corrupt))
        with self.assertRaises(ArchiveError):
            di.open_manifest(value[:-1])

    def test_missing_and_invalid_manifest_are_distinct(self):
        self.assertIsNone(di.load_manifest(self.root))
        di.save_manifest(self.root, self.manifest)
        self.assertEqual(di.load_manifest(self.root), self.manifest)
        (self.root / "config" / di.MANIFEST_NAME).write_bytes(b"bad")
        with self.assertRaises(ArchiveError):
            di.load_manifest(self.root)

    def test_atomic_save_failure_preserves_previous_manifest(self):
        di.save_manifest(self.root, self.manifest)
        path = self.root / "config" / di.MANIFEST_NAME
        original = path.read_bytes()
        with patch.object(di, "_atomic_replace", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                di.save_manifest(self.root, self.manifest)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse(list(path.parent.glob(".integrity-*.tmp")))

    def test_unsafe_inventory_paths_rejected(self):
        for name in ("../escape", "/absolute", "a\\b", "C:evil", "NODE.EXE"):
            value = copy.deepcopy(self.manifest)
            files = value["components"]["node"]["inventory"]["files"]
            files[name] = copy.deepcopy(files["node.exe"])
            with self.assertRaises(ArchiveError):
                di.seal_manifest(value)

    def test_same_size_change_and_missing_extra_files(self):
        (self.node / "node.exe").write_bytes(b"changed")
        (self.node / "extra").write_bytes(b"new")
        (self.node / "empty").rmdir()
        observed = di.inventory_tree(self.node)
        diff = di.compare_inventory(self.inventory, observed)
        self.assertEqual(diff["changed_files"], ["node.exe"])
        self.assertEqual(diff["extra_files"], ["extra"])
        self.assertEqual(diff["missing_directories"], ["empty"])
        with self.assertRaisesRegex(ArchiveError, "changed_files=1"):
            di.require_inventory(self.inventory, observed)
        (self.node / "node.exe").unlink()
        self.assertEqual(di.compare_inventory(self.inventory, di.inventory_tree(self.node))
                         ["missing_files"], ["node.exe"])

    def test_inventory_relocatable(self):
        moved = self.root / "moved folder"
        self.node.rename(moved)
        di.require_inventory(self.inventory, di.inventory_tree(moved))

    def test_mutable_config_outside_protected_tree(self):
        (self.root / "config" / "config.ini").write_bytes(b"changed")
        di.require_inventory(self.inventory, di.inventory_tree(self.node))

    def test_hardlinked_file_refused(self):
        try:
            os.link(self.node / "node.exe", self.root / "other.exe")
        except OSError:
            self.skipTest("Filesystem does not support hard links")
        with self.assertRaises(ArchiveError):
            di.inventory_tree(self.node)

    def enroll(self, dest, inventory):
        return di.enroll_pinned_component(dest, version="test",
                                          source="fixture", inventory=inventory)

    def test_enrollment_preserves_other_components(self):
        di.save_manifest(self.root, self.manifest)
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        dest.mkdir()
        (dest / "ffmpeg.exe").write_bytes(b"fixture")
        self.enroll(dest, di.inventory_tree(dest))
        value = di.load_manifest(self.root)
        self.assertEqual(value["components"]["node"], self.manifest["components"]["node"])
        self.assertEqual(value["components"]["ffmpeg"]["reference"], "pinned_archive")
        self.assertTrue(di.publication_pending(dest))
        di.finish_publication(dest)
        self.assertEqual(di.verify_dependency_inventory(self.root, "ffmpeg"),
                         value["components"]["ffmpeg"])

    def test_enrollment_requires_marker(self):
        with self.assertRaisesRegex(ArchiveError, "pending publication"):
            self.enroll(self.node, self.inventory)
        self.assertIsNone(di.load_manifest(self.root))

    def test_enrollment_refuses_invalid_manifest(self):
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        dest.mkdir()
        path = self.root / "config" / di.MANIFEST_NAME
        path.write_bytes(b"damaged")
        with self.assertRaises(ArchiveError):
            self.enroll(dest, di.inventory_tree(dest))
        self.assertEqual(path.read_bytes(), b"damaged")
        self.assertTrue(di.publication_pending(dest))

    def test_enrollment_readback_mismatch_refused(self):
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        dest.mkdir()
        with patch.object(di, "load_manifest", return_value=None):
            with self.assertRaisesRegex(ArchiveError, "readback mismatch"):
                self.enroll(dest, di.inventory_tree(dest))
        self.assertTrue(di.publication_pending(dest))

    def test_manifest_lock_conflict_refused(self):
        from dependency_download import _locked
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        dest.mkdir()
        with _locked(self.root / ".dependency-locks" / "manifest"):
            with self.assertRaisesRegex(ArchiveError, "enrollment failed"):
                self.enroll(dest, di.inventory_tree(dest))
        self.assertIsNone(di.load_manifest(self.root))

    def test_verify_dependency_requires_baseline(self):
        with self.assertRaisesRegex(ArchiveError, "baseline unavailable"):
            di.verify_dependency_inventory(self.root, "node")

    def test_verify_dependency_rejects_modified_file_without_rebaseline(self):
        di.save_manifest(self.root, self.manifest)
        self.assertEqual(di.verify_dependency_inventory(self.root, "node"),
                         self.manifest["components"]["node"])
        (self.node / "node.exe").write_bytes(b"changed")
        with self.assertRaisesRegex(ArchiveError, "changed_files=1"):
            di.verify_dependency_inventory(self.root, "node")
        self.assertEqual(di.load_manifest(self.root), self.manifest)

    def test_marker_name_case_normalized(self):
        self.assertEqual(di.publication_marker(self.root / "NODE"),
                         di.publication_marker(self.root / "node"))

    def test_inventory_cancellation(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            di.inventory_tree(self.node, progress=inst.InstallProgress(cancel_event=stop))

    def test_late_cancel_readback_finishes(self):
        stop = threading.Event()
        stop.set()
        observed = di.inventory_tree(self.node, progress=di.PublicationReadback(
            inst.InstallProgress(cancel_event=stop)))
        di.require_inventory(self.inventory, observed)


@unittest.skipUnless(os.name == "nt", "Windows publication")
class PublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.dest = self.root / "node"

    def install(self, verify, publish=inst.publish_new):
        def extract(_archive, base):
            base.mkdir()
            (base / "node.exe").write_bytes(b"fixture")
        return inst.install_staged(
            self.dest, archive_name="verified.zip", stage_prefix=".test-stage-",
            acquire=lambda path: path.write_bytes(b"archive"),
            extract=extract, validate=lambda base: (base, "ok"),
            verify_published=verify, publish=publish)

    def test_marker_exists_before_rename_and_during_readback(self):
        def publish(base, dest):
            self.assertTrue(di.publication_pending(dest))
            inst.publish_new(base, dest)
        def verify(_archive, dest):
            self.assertTrue(di.publication_pending(dest))
            self.assertTrue(dest.is_dir())
        self.assertEqual(self.install(verify, publish), "ok")
        self.assertFalse(di.publication_pending(self.dest))

    def test_failed_publication_readback_rejects_runtime(self):
        def verify(_archive, _dest):
            raise ArchiveError("injected readback failure")
        with self.assertRaisesRegex(ArchiveError, "readback failure"):
            self.install(verify)
        self.assertTrue(self.dest.is_dir())
        self.assertTrue(di.publication_pending(self.dest))
        with patch.object(nr, "_probe") as probe:
            self.assertEqual(nr.select_node(self.root).local_status, "invalid")
            probe.assert_not_called()

    def test_stale_marker_without_destination_allows_protected_retry(self):
        di.begin_publication(self.dest)
        self.assertEqual(nr.select_node(self.root).local_status, "missing")
        self.assertEqual(self.install(lambda *args: None), "ok")
        self.assertFalse(di.publication_pending(self.dest))

    def test_publication_lock_excludes_other_publisher(self):
        with inst._publication_lock(self.dest):
            with self.assertRaises(inst.DestinationBusy):
                self.install(lambda *args: None)
        self.assertFalse(self.dest.exists())

    def test_ffmpeg_marker_rejects_working_pair_before_probe(self):
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        dest.mkdir()
        for name in ("ffmpeg.exe", "ffprobe.exe"):
            (dest / name).write_bytes(b"fixture")
        with patch.object(fr, "_probe") as probe:
            self.assertEqual(fr.select_ffmpeg(self.root).local_status, "invalid")
            probe.assert_not_called()

    def test_marker_write_failure_prevents_publication(self):
        with patch.object(di, "_atomic_replace", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                self.install(lambda *args: None)
        self.assertFalse(self.dest.exists())

    def test_marker_clear_failure_refuses_success(self):
        with patch.object(inst, "finish_publication", side_effect=OSError("test")):
            with self.assertRaises(OSError):
                self.install(lambda *args: None)
        self.assertTrue(self.dest.is_dir())
        self.assertTrue(di.publication_pending(self.dest))


if __name__ == "__main__":
    unittest.main()
