"""Verified replacement publication and interruption safeguards."""
from datetime import datetime, timezone
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_install import InstallProgress
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection
from node_runtime import NodeRuntime, NodeSelection
import dependency_integrity as di
import dependency_replacement as dr


@unittest.skipUnless(os.name == "nt", "Windows replacement publication")
class ReplacementTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.removals = self.root / "maintenance" / "removed_dependencies"
        (self.root / "config").mkdir()
        self.archive = self.root / "fixture.zip"
        self.archive.write_bytes(b"fixture")
        self.name = "ffmpeg"
        self.source = FFMPEG_SOURCES[2]
        self.old = self.root / "ffmpeg"
        self.old.mkdir()
        (self.old / "ffmpeg.exe").write_bytes(b"old")
        self.stop = threading.Event()
        self.removed_paths = []
        self.probe = patch.object(dr.ffmpeg_archive, "install_pinned_archive",
                                  side_effect=self.install)
        self.installer = self.probe.start()
        self.addCleanup(self.probe.stop)

    def make_stage(self, destination, source):
        self.assertTrue(self.old.is_dir())
        self.assertEqual((self.old / (self.name + ".exe")).read_bytes(), b"old")
        di.begin_publication(destination)
        destination.mkdir()
        (destination / (self.name + ".exe")).write_bytes(b"verified")
        if self.name == "ffmpeg":
            (destination / "ffprobe.exe").write_bytes(b"verified")
        di.enroll_pinned_component(destination, version=source.version,
                                  source=source.download.source_id,
                                  inventory=di.inventory_tree(destination))
        di.finish_publication(destination)

    def install(self, archive, source, destination, **kwargs):
        self.make_stage(destination, source)

    def select(self, root, **kwargs):
        self.assertNotEqual(root, self.root)
        self.assertTrue(self.old.is_dir())
        if self.name == "node":
            return NodeSelection(NodeRuntime(root / "node/node.exe", "v24.22.0"), "valid")
        return FFmpegSelection(FFmpegRuntime(root / "ffmpeg/ffmpeg.exe",
                                             root / "ffmpeg/ffprobe.exe", "9.1"), "valid")

    def replace(self, **kwargs):
        kwargs.setdefault("select", self.select)
        kwargs.setdefault("check_existing", lambda: None)
        kwargs.setdefault("progress", InstallProgress(cancel_event=self.stop))
        kwargs.setdefault("on_removed", lambda name, path: self.removed_paths.append(path))
        return dr.replace_dependency(self.root, self.name, self.archive, self.source, **kwargs)

    def test_verified_swap_and_manifest(self):
        removed = self.replace()
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"old")
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"verified")
        self.assertEqual(self.removed_paths, [removed])
        self.assertEqual(removed.parent, self.removals)
        self.assertRegex(removed.name, r"^ffmpeg_removed--[0-9]{8}-[0-9]{6}\.[0-9]{4}Z$")
        self.assertFalse((self.root / "ffmpeg_new").exists())
        self.assertFalse(di.publication_pending(self.old))
        self.assertEqual(di.verify_dependency_inventory(self.root, "ffmpeg")["reference"],
                         "pinned_archive")

    def test_node_uses_same_swap(self):
        self.name = "node"
        self.source = NODE_SOURCE
        self.old = self.root / "node"
        self.old.mkdir()
        (self.old / "node.exe").write_bytes(b"old")
        with patch.object(dr.node_archive, "install_pinned_archive",
                          side_effect=lambda archive, dest, **kw: self.make_stage(dest, self.source)):
            removed = self.replace()
        self.assertEqual(removed.parent, self.removals)
        self.assertRegex(removed.name, r"^node_removed--[0-9]{8}-[0-9]{6}\.[0-9]{4}Z$")
        self.assertEqual((removed / "node.exe").read_bytes(), b"old")
        self.assertEqual((self.old / "node.exe").read_bytes(), b"verified")
        self.assertFalse(di.publication_pending(self.old))

    def test_removal_timestamp_utc_milliseconds_and_collision_counter(self):
        fixed = datetime(2026, 12, 8, 12, 50, 25, 169987, tzinfo=timezone.utc)
        existing = self.removals / "ffmpeg_removed--20261208-125025.1690Z"
        existing.mkdir(parents=True)
        (existing / "keep").write_bytes(b"untouched")
        with patch.object(dr, "datetime") as clock:
            clock.now.return_value = fixed
            removed = self.replace()
            clock.now.assert_called_once_with(timezone.utc)
        self.assertEqual(removed.name, "ffmpeg_removed--20261208-125025.1691Z")
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"old")
        self.assertEqual((existing / "keep").read_bytes(), b"untouched")

    def test_all_ten_removal_names_occupied_preserves_both(self):
        fixed = datetime(2026, 12, 8, 12, 50, 25, 169987, tzinfo=timezone.utc)
        for counter in range(10):
            occupied = self.removals / f"ffmpeg_removed--20261208-125025.169{counter}Z"
            occupied.mkdir(parents=True)
            (occupied / "keep").write_bytes(b"untouched")
        with patch.object(dr, "datetime") as clock:
            clock.now.return_value = fixed
            with self.assertRaisesRegex(ArchiveError, "all ten removal names"):
                self.replace()
            clock.now.assert_called_once_with(timezone.utc)
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertEqual((self.root / "ffmpeg_new/ffmpeg.exe").read_bytes(), b"verified")
        self.assertFalse(di.publication_pending(self.old))
        self.assertFalse(self.removed_paths)
        for occupied in self.removals.glob("ffmpeg_removed--*"):
            self.assertEqual((occupied / "keep").read_bytes(), b"untouched")

    def test_destination_appears_before_removal_rename(self):
        real = dr.publish_new
        def publish(base, destination):
            if base == self.old:
                destination.mkdir()
                (destination / "keep").write_bytes(b"untouched")
            return real(base, destination)
        with patch.object(dr, "publish_new", side_effect=publish):
            with self.assertRaisesRegex(ArchiveError, "destination already exists"):
                self.replace()
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertEqual((self.root / "ffmpeg_new/ffmpeg.exe").read_bytes(), b"verified")
        self.assertTrue(di.publication_pending(self.old))
        self.assertFalse(self.removed_paths)
        occupied = next(self.removals.glob("ffmpeg_removed--*"))
        self.assertEqual((occupied / "keep").read_bytes(), b"untouched")

    def test_stage_failure_leaves_old_and_no_marker(self):
        self.installer.side_effect = ArchiveError("fixture")
        with self.assertRaisesRegex(ArchiveError, "fixture"):
            self.replace()
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(di.publication_pending(self.old))
        self.assertFalse(self.removed_paths)

    def test_full_probe_failure_leaves_old(self):
        with self.assertRaisesRegex(ArchiveError, "compatibility"):
            self.replace(select=lambda *a, **k: FFmpegSelection(None, "invalid"))
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(di.publication_pending(self.old))

    def test_existing_new_directory_not_overwritten(self):
        stale = self.root / "ffmpeg_new"
        stale.mkdir()
        (stale / "keep").write_bytes(b"stale")
        self.replace()
        self.assertEqual((stale / "keep").read_bytes(), b"stale")
        self.assertFalse((self.root / "ffmpeg_new-001").exists())

    def test_cancel_before_swap_preserves_original(self):
        def progress(snapshot):
            if snapshot["phase"] == "replacement_verified":
                self.stop.set()
        with self.assertRaises(ArchiveCancelled):
            self.replace(progress=InstallProgress(progress, self.stop))
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(di.publication_pending(self.old))
        self.assertTrue((self.root / "ffmpeg_new").is_dir())

    def test_late_cancel_finishes_readback(self):
        def progress(snapshot):
            if snapshot["phase"] == "swapping_replacement":
                self.stop.set()
        removed = self.replace(progress=InstallProgress(progress, self.stop))
        self.assertTrue(self.stop.is_set())
        self.assertTrue(removed.is_dir())
        self.assertFalse(di.publication_pending(self.old))
        di.verify_dependency_inventory(self.root, "ffmpeg")

    def test_second_rename_failure_restores_old_and_retains_marker(self):
        real = dr.publish_new
        def publish(base, destination):
            if base.name == "ffmpeg_new":
                raise ArchiveError("second rename fixture")
            return real(base, destination)
        with patch.object(dr, "publish_new", side_effect=publish):
            with self.assertRaisesRegex(ArchiveError, "second rename"):
                self.replace()
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertTrue((self.root / "ffmpeg_new").is_dir())
        self.assertTrue(di.publication_pending(self.old))
        self.assertIsNone(di.load_manifest(self.root))
        self.assertFalse(self.removed_paths)
        self.assertFalse(list(self.removals.iterdir()))

    def test_post_swap_enrollment_failure_preserves_both(self):
        with patch.object(dr, "enroll_pinned_component", side_effect=ArchiveError("fixture")):
            with self.assertRaisesRegex(ArchiveError, "fixture"):
                self.replace()
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"verified")
        self.assertTrue(di.publication_pending(self.old))
        self.assertEqual((self.removed_paths[0] / "ffmpeg.exe").read_bytes(), b"old")

    def test_state_change_before_swap_leaves_old(self):
        calls = []
        def check():
            calls.append(True)
            if len(calls) == 2:
                raise ArchiveError("changed fixture")
        with self.assertRaisesRegex(ArchiveError, "changed"):
            self.replace(check_existing=check)
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(di.publication_pending(self.old))

    def test_removal_parent_file_stops_before_marker(self):
        self.removals.parent.mkdir()
        self.removals.write_bytes(b"keep")
        with self.assertRaises(ArchiveError):
            self.replace()
        self.assertEqual(self.removals.read_bytes(), b"keep")
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(di.publication_pending(self.old))
        self.assertFalse(self.removed_paths)

    def test_different_volume_refused_before_marker(self):
        from types import SimpleNamespace
        def inspect(path, **kwargs):
            info = di._regular(path, **kwargs)
            if path == self.removals:
                return SimpleNamespace(st_dev=info.st_dev + 1)
            return info
        with patch.object(dr, "_regular", side_effect=inspect):
            with self.assertRaisesRegex(ArchiveError, "installation volume"):
                self.replace()
        self.assertFalse(di.publication_pending(self.old))
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")

    def test_parent_change_before_marker_preserves_original(self):
        def report(event):
            if event["phase"] == "replacement_verified":
                self.removals.rmdir()
                self.removals.write_bytes(b"keep")
        with self.assertRaises(ArchiveError):
            self.replace(progress=InstallProgress(report))
        self.assertEqual(self.removals.read_bytes(), b"keep")
        self.assertFalse(di.publication_pending(self.old))
        self.assertEqual((self.old / "ffmpeg.exe").read_bytes(), b"old")

    def test_occupied_runtime_blocks_restore_without_overwrite(self):
        real = dr.publish_new
        def publish(base, destination):
            if base.name == "ffmpeg_new":
                destination.mkdir()
                (destination / "keep").write_bytes(b"unexpected")
            return real(base, destination)
        with patch.object(dr, "publish_new", side_effect=publish):
            with self.assertRaisesRegex(ArchiveError, "destination already exists"):
                self.replace()
        self.assertEqual((self.old / "keep").read_bytes(), b"unexpected")
        self.assertTrue(di.publication_pending(self.old))
        self.assertEqual(len(self.removed_paths), 1)
        removed = self.removed_paths[0]
        self.assertEqual(removed.parent, self.removals)
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"old")
        self.assertTrue((self.root / "ffmpeg_new").is_dir())

    def test_restore_failure_preserves_both_and_reports_exact_path(self):
        real = dr.publish_new
        attempted = []
        def publish(base, destination):
            if base.name == "ffmpeg_new":
                raise ArchiveError("activation failed")
            if base.parent == self.removals:
                attempted.append(base)
                raise OSError("restore failed")
            return real(base, destination)
        with patch.object(dr, "publish_new", side_effect=publish):
            with self.assertRaisesRegex(ArchiveError, "activation failed"):
                self.replace()
        self.assertEqual(len(attempted), 1)
        self.assertEqual(attempted, self.removed_paths)
        self.assertEqual((attempted[0] / "ffmpeg.exe").read_bytes(), b"old")
        self.assertFalse(self.old.exists())
        self.assertTrue(di.publication_pending(self.old))
        self.assertEqual((self.root / "ffmpeg_new/ffmpeg.exe").read_bytes(), b"verified")

    def test_interrupt_between_renames_preserves_marker_and_both_trees(self):
        real = dr.publish_new
        class Interrupted(BaseException):
            pass
        def publish(base, destination):
            if base.name == "ffmpeg_new":
                raise Interrupted()
            return real(base, destination)
        with patch.object(dr, "publish_new", side_effect=publish):
            with self.assertRaises(Interrupted):
                self.replace()
        self.assertFalse(self.old.exists())
        self.assertTrue(di.publication_pending(self.old))
        self.assertEqual(di.publication_marker(self.old).parent, self.root)
        removed, = self.removals.iterdir()
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"old")
        self.assertEqual((self.root / "ffmpeg_new/ffmpeg.exe").read_bytes(), b"verified")

    def test_no_root_fallback_or_old_layout_collision(self):
        fixed = datetime(2026, 12, 8, 12, 50, 25, 169987, tzinfo=timezone.utc)
        leftover = self.root / "ffmpeg_removed--20261208-125025.1690Z"
        leftover.mkdir()
        (leftover / "keep").write_bytes(b"untouched")
        with patch.object(dr, "datetime") as clock:
            clock.now.return_value = fixed
            removed = self.replace()
        self.assertEqual(removed, self.removals / leftover.name)
        self.assertEqual((leftover / "keep").read_bytes(), b"untouched")
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
