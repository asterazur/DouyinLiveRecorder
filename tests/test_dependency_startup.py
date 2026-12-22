"""Startup policy, repair approval and actual coordinator dispatch (offline)."""
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_download import DownloadPaused, IntegrityError
from dependency_install import InstallProgress
import dependency_integrity as di
import dependency_startup as ds
from dependency_sources import FFMPEG_SOURCES
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection
from node_runtime import NodeRuntime, NodeSelection


class StartupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "config").mkdir()
        self.runtime = {
            "ffmpeg": FFmpegRuntime(self.root / "ffmpeg/ffmpeg.exe",
                                    self.root / "ffmpeg/ffprobe.exe", "9.1"),
            "node": NodeRuntime(self.root / "node/node.exe", "v24.22.0")}
        for name, result in (("select_ffmpeg", FFmpegSelection(self.runtime["ffmpeg"], "valid")),
                             ("select_node", NodeSelection(self.runtime["node"], "valid"))):
            p = patch.object(ds, name, return_value=result)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)

    def enroll(self, name):
        dest = self.root / name
        di.begin_publication(dest)
        dest.mkdir()
        (dest / (name + ".exe")).write_bytes(b"fixture")
        if name == "ffmpeg":
            (dest / "ffprobe.exe").write_bytes(b"fixture")
        di.enroll_pinned_component(dest, version="test", source="fixture",
                                  inventory=di.inventory_tree(dest))
        di.finish_publication(dest)

    def test_missing_dependency_no_probe(self):
        self.assertEqual(ds.assess_dependency(self.root, "node").status, "missing")
        self.select_node.assert_not_called()

    def test_unregistered_existing_no_probe(self):
        (self.root / "node").mkdir()
        self.assertEqual(ds.assess_dependency(self.root, "node").status, "unregistered")
        self.select_node.assert_not_called()
        self.assertIsNone(di.load_manifest(self.root))

    def test_enrolled_dependency_ready(self):
        self.enroll("node")
        result = ds.assess_dependency(self.root, "node")
        self.assertEqual(result.status, "ready")
        self.assertEqual(result.runtime, self.runtime["node"])

    def test_damaged_dependency_no_probe(self):
        self.enroll("node")
        before = di.load_manifest(self.root)
        (self.root / "node/node.exe").write_bytes(b"changed")
        self.assertEqual(ds.assess_dependency(self.root, "node").status, "repair_required")
        self.select_node.assert_not_called()
        self.assertEqual(di.load_manifest(self.root), before)

    def test_marked_dependency_no_probe(self):
        dest = self.root / "node"
        di.begin_publication(dest)
        dest.mkdir()
        self.assertEqual(ds.assess_dependency(self.root, "node").status, "repair_required")
        self.select_node.assert_not_called()

    def test_runtime_failure_requires_repair(self):
        self.enroll("ffmpeg")
        self.select_ffmpeg.return_value = FFmpegSelection(None, "invalid", "test failure")
        result = ds.assess_dependency(self.root, "ffmpeg")
        self.assertEqual((result.status, result.reason), ("repair_required", "test failure"))

    def test_bad_manifest_global_failure_even_if_dependency_missing(self):
        (self.root / "config" / di.MANIFEST_NAME).write_bytes(b"bad")
        with self.assertRaises(ArchiveError):
            ds.assess_dependency(self.root, "node")
        self.select_node.assert_not_called()

    def test_cancel_before_inspection(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            ds.assess_dependency(self.root, "node",
                                 progress=InstallProgress(cancel_event=stop))

    def test_source_prefers_zip_when_no_extractor(self):
        self.assertEqual(ds._source(None, None, None), FFMPEG_SOURCES[2])

    def test_bad_extractor_does_not_fall_back_to_zip(self):
        with patch.object(ds, "verify_file", side_effect=ArchiveError("bad extractor")):
            with self.assertRaisesRegex(ArchiveError, "bad extractor"):
                ds._source(None, self.root / "7zr.exe", None)


class WindowsCoordinatorTests(unittest.TestCase):
    setUp = StartupTests.setUp
    enroll = StartupTests.enroll

    def fake_ffmpeg(self, source, cache, destination, **kwargs):
        self.assertTrue(kwargs["enroll_manifest"])
        self.assertTrue(kwargs["retain_archive"])
        self.assertEqual(source, FFMPEG_SOURCES[2])
        self.assertEqual(destination, self.root / "ffmpeg")
        self.enroll("ffmpeg")

    def fake_local_replacement(self, archive, source, destination, **kwargs):
        self.assertTrue((self.root / "ffmpeg").is_dir())
        self.assertNotEqual(destination.parent, self.root)
        self.assertTrue(kwargs["enroll_manifest"])
        di.begin_publication(destination)
        destination.mkdir()
        (destination / "ffmpeg.exe").write_bytes(b"new")
        (destination / "ffprobe.exe").write_bytes(b"new")
        di.enroll_pinned_component(destination, version=source.version,
                                  source=source.download.source_id,
                                  inventory=di.inventory_tree(destination))
        di.finish_publication(destination)

    def fake_node(self, cache, destination, **kwargs):
        self.assertTrue(kwargs["enroll_manifest"])
        self.assertTrue(kwargs["retain_archive"])
        self.assertEqual(destination, self.root / "node")
        self.enroll("node")

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_missing_installs_in_order_and_ready_reuses(self):
        order = []
        def ff(*args, **kwargs):
            order.append("ffmpeg")
            self.fake_ffmpeg(*args, **kwargs)
        def node(*args, **kwargs):
            order.append("node")
            self.fake_node(*args, **kwargs)
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency", side_effect=ff) as f, \
                patch.object(ds.node_archive, "install_pinned_dependency", side_effect=node) as n:
            self.assertEqual(ds.prepare_dependencies(self.root), self.runtime)
            self.assertEqual(ds.prepare_dependencies(self.root), self.runtime)
            f.assert_called_once()
            n.assert_called_once()
        self.assertEqual(order, ["ffmpeg", "node"])

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_unregistered_without_approval_preserved(self):
        dest = self.root / "ffmpeg"
        dest.mkdir()
        (dest / "keep").write_bytes(b"original")
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as install:
            with self.assertRaises(ds.DependencyActionRequired) as result:
                ds.prepare_dependencies(self.root)
            self.assertEqual(result.exception.assessment.status, "unregistered")
            install.assert_not_called()
        self.assertEqual((dest / "keep").read_bytes(), b"original")

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_approved_repair_preserves_old_component(self):
        self.enroll("ffmpeg")
        self.enroll("node")
        (self.root / "ffmpeg/ffmpeg.exe").write_bytes(b"changed")
        node_record = di.load_manifest(self.root)["components"]["node"]
        removed_paths = []
        with patch.object(ds, "find_archive", return_value=(self.root / "fixture.zip", FFMPEG_SOURCES[2])), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive",
                             side_effect=self.fake_local_replacement) as f, \
                patch.object(ds.node_archive, "install_pinned_dependency") as n:
            result = ds.prepare_dependencies(self.root, authorize_repair=lambda _: True,
                                             on_removed=lambda name, path: removed_paths.append((name, path)))
            self.assertEqual(result, self.runtime)
            f.assert_called_once()
            n.assert_not_called()
        self.assertEqual(len(removed_paths), 1)
        self.assertEqual(removed_paths[0][0], "ffmpeg")
        self.assertEqual(removed_paths[0][1].parent, self.root / "maintenance/removed_dependencies")
        self.assertEqual((removed_paths[0][1] / "ffmpeg.exe").read_bytes(), b"changed")
        self.assertEqual(di.load_manifest(self.root)["components"]["node"], node_record)

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_repair_failure_preserves_original_and_stops_before_node(self):
        self.enroll("ffmpeg")
        (self.root / "ffmpeg/ffmpeg.exe").write_bytes(b"changed")
        with patch.object(ds, "find_archive", return_value=(self.root / "fixture.zip", FFMPEG_SOURCES[2])), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive",
                             side_effect=IntegrityError("test")) as f, \
                patch.object(ds.node_archive, "install_pinned_dependency") as n:
            with self.assertRaises(IntegrityError):
                ds.prepare_dependencies(self.root, authorize_repair=lambda _: True)
            f.assert_called_once()
            n.assert_not_called()
        self.assertEqual((self.root / "ffmpeg/ffmpeg.exe").read_bytes(), b"changed")
        self.assertFalse(list((self.root / "maintenance/removed_dependencies").glob("ffmpeg_removed--*")))

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_paused_download_does_not_switch_source_or_continue(self):
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency",
                          side_effect=DownloadPaused("test")) as f, \
                patch.object(ds.node_archive, "install_pinned_dependency") as n:
            with self.assertRaises(DownloadPaused):
                ds.prepare_dependencies(self.root)
            f.assert_called_once()
            n.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_lifetime_stop_pauses_download_without_cancel(self):
        stop = threading.Event()
        def install(*args, **kwargs):
            stop.set()
            with self.assertRaises(ArchiveCancelled):
                kwargs["install_progress"].check()
            kwargs["download_progress"].check()
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency", side_effect=install), \
                patch.object(ds.node_archive, "install_pinned_dependency") as node:
            with self.assertRaises(DownloadPaused):
                ds.prepare_dependencies(self.root, stop_event=stop,
                                        preserve_download_on_stop=True)
            node.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_approval_state_change_refused(self):
        dest = self.root / "ffmpeg"
        dest.mkdir()
        def approve(_):
            dest.rmdir()
            self.enroll("ffmpeg")
            return True
        with patch.object(ds, "find_archive", return_value=(self.root / "fixture.zip", FFMPEG_SOURCES[2])), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive") as f:
            with self.assertRaisesRegex(ArchiveError, "state changed"):
                ds.prepare_dependencies(self.root, authorize_repair=approve)
            f.assert_not_called()
        self.assertTrue(dest.is_dir())
        self.assertFalse(list((self.root / "maintenance/removed_dependencies").glob("ffmpeg_removed--*")))

    @unittest.skipUnless(os.name == "nt", "Windows startup coordination")
    def test_invalid_manifest_no_install_no_repair(self):
        path = self.root / "config" / di.MANIFEST_NAME
        path.write_bytes(b"bad")
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as f, \
                patch.object(ds.node_archive, "install_pinned_dependency") as n:
            with self.assertRaises(ArchiveError):
                ds.prepare_dependencies(self.root, authorize_repair=lambda _: self.fail("approval"))
            f.assert_not_called()
            n.assert_not_called()
        self.assertEqual(path.read_bytes(), b"bad")

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_restart_after_gap_uses_pinned_install_and_leaves_both_trees(self):
        self.enroll("node")
        self.enroll("ffmpeg")
        dest = self.root / "ffmpeg"
        removed = self.root / "maintenance/removed_dependencies/ffmpeg_removed--20261208-125025.1690Z"
        removed.parent.mkdir(parents=True)
        di.begin_publication(dest, replacing=True)
        dest.rename(removed)
        candidate = self.root / "ffmpeg_new"
        candidate.mkdir()
        (candidate / "ffmpeg.exe").write_bytes(b"stale")
        def install(*args, **kwargs):
            self.assertTrue(di.publication_pending(dest))
            self.select_ffmpeg.assert_not_called()
            self.fake_ffmpeg(*args, **kwargs)
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency", side_effect=install) as run:
            self.assertEqual(ds.prepare_dependencies(self.root), self.runtime)
            run.assert_called_once()
        self.assertFalse(di.publication_pending(dest))
        self.assertEqual((removed / "ffmpeg.exe").read_bytes(), b"fixture")
        self.assertEqual((candidate / "ffmpeg.exe").read_bytes(), b"stale")

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_failed_restart_keeps_marker_and_stale_candidate(self):
        dest = self.root / "ffmpeg"
        di.begin_publication(dest)
        candidate = self.root / "ffmpeg_new"
        candidate.mkdir()
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency",
                          side_effect=DownloadPaused("fixture")):
            with self.assertRaises(DownloadPaused):
                ds.prepare_dependencies(self.root)
        self.assertTrue(di.publication_pending(dest))
        self.assertTrue(candidate.is_dir())
        self.assertFalse(dest.exists())
        self.select_ffmpeg.assert_not_called()


if __name__ == "__main__":
    unittest.main()
