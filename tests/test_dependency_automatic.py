"""Production automatic recovery policy (isolated synthetic fixtures)."""
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_download import CacheConsumption, DownloadPaused
from dependency_sources import FFMPEG_SOURCES
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection
from node_runtime import NodeRuntime, NodeSelection
import dependency_integrity as di
import dependency_startup as ds


@unittest.skipUnless(os.name == "nt", "Windows automatic recovery")
class AutomaticTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.removals = self.root / "maintenance" / "removed_dependencies"
        (self.root / "config").mkdir()
        self.ffmpeg = self.root / "ffmpeg"
        self.node = self.root / "node"
        self.manifest = self.root / "config" / di.MANIFEST_NAME
        self.archive = self.root / "fixture.zip"
        self.archive.write_bytes(b"fixture")
        self.runtime = {
            "ffmpeg": FFmpegRuntime(self.ffmpeg / "ffmpeg.exe",
                                    self.ffmpeg / "ffprobe.exe", "9.1"),
            "node": NodeRuntime(self.node / "node.exe", "v24.22.0")}
        for name, result in (
                ("select_ffmpeg", FFmpegSelection(self.runtime["ffmpeg"], "valid")),
                ("select_node", NodeSelection(self.runtime["node"], "valid"))):
            p = patch.object(ds, name, return_value=result)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        self.enroll("node")

    def create(self, name):
        dest = self.root / name
        dest.mkdir()
        (dest / (name + ".exe")).write_bytes(b"original")
        if name == "ffmpeg":
            (dest / "ffprobe.exe").write_bytes(b"original")

    def enroll(self, name):
        dest = self.root / name
        di.begin_publication(dest)
        self.create(name)
        di.enroll_pinned_component(dest, version="fixture", source="fixture",
                                  inventory=di.inventory_tree(dest))
        di.finish_publication(dest)

    def fake_install(self, archive, source, destination, **kwargs):
        self.assertEqual(archive, self.archive)
        self.assertEqual(source, FFMPEG_SOURCES[2])
        self.assertEqual(destination.name, "ffmpeg")
        self.assertNotEqual(destination.parent, self.root)
        self.assertTrue(self.ffmpeg.is_dir())
        self.assertTrue(kwargs["enroll_manifest"])
        di.begin_publication(destination)
        destination.mkdir()
        (destination / "ffmpeg.exe").write_bytes(b"replacement")
        (destination / "ffprobe.exe").write_bytes(b"replacement")
        di.enroll_pinned_component(destination, version=source.version,
                                  source=source.download.source_id,
                                  inventory=di.inventory_tree(destination))
        di.finish_publication(destination)

    def prepare(self, **kwargs):
        kwargs.setdefault("authorize_action", lambda _: self.fail("unexpected requester"))
        return ds.prepare_dependencies(self.root, automatic_recovery=True, **kwargs)

    def test_ready_does_not_acquire_or_request(self):
        self.enroll("ffmpeg")
        with patch.object(ds, "find_archive") as find, \
                patch.object(ds, "consume_verified") as consume:
            self.assertEqual(self.prepare(), self.runtime)
            find.assert_not_called()
            consume.assert_not_called()

    def test_unregistered_exact_match_reconstructs_without_removal(self):
        self.create("ffmpeg")
        with patch.object(ds, "find_archive", return_value=(self.archive, FFMPEG_SOURCES[2])), \
                patch.object(ds, "reconstruct_pinned_component",
                             return_value=self.runtime["ffmpeg"]) as reconstruct, \
                patch.object(ds, "replace_dependency") as replacement, \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive") as install:
            self.assertEqual(self.prepare(), self.runtime)
            reconstruct.assert_called_once()
            replacement.assert_not_called()
            install.assert_not_called()

    def test_unregistered_mismatch_replaces_and_preserves(self):
        self.create("ffmpeg")
        (self.ffmpeg / "keep").write_bytes(b"old")
        with patch.object(ds, "find_archive", return_value=(self.archive, FFMPEG_SOURCES[2])), \
                patch.object(ds, "reconstruct_pinned_component", return_value=None), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive", side_effect=self.fake_install):
            self.assertEqual(self.prepare(), self.runtime)
        self.assertEqual(len(list(self.removals.glob("ffmpeg_removed--*"))), 1)
        self.assertEqual(next(self.removals.glob("ffmpeg_removed--*")).joinpath("keep").read_bytes(),
                         b"old")

    def test_damaged_enrolled_dependency_replaced_without_rebaseline(self):
        self.enroll("ffmpeg")
        (self.ffmpeg / "ffmpeg.exe").write_bytes(b"damaged")
        with patch.object(ds, "find_archive", return_value=(self.archive, FFMPEG_SOURCES[2])), \
                patch.object(ds, "reconstruct_pinned_component") as reconstruct, \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive", side_effect=self.fake_install):
            self.assertEqual(self.prepare(), self.runtime)
            reconstruct.assert_not_called()
        self.assertEqual(next(self.removals.glob("ffmpeg_removed--*")).joinpath("ffmpeg.exe").read_bytes(),
                         b"damaged")

    def test_missing_reference_acquired_before_rename(self):
        self.create("ffmpeg")
        order = []
        def acquire(spec, directory, consumer, **kwargs):
            self.assertTrue(self.ffmpeg.is_dir())
            order.append("acquired")
            return CacheConsumption(consumer(self.archive), False)
        def retain(root, spec, archive, **kwargs):
            self.assertTrue(self.ffmpeg.is_dir())
            order.append("retained")
            return archive
        def reconstruct(*args, **kwargs):
            self.assertTrue(self.ffmpeg.is_dir())
            order.append("compared")
            return None
        def install(*args, **kwargs):
            self.assertTrue(self.ffmpeg.is_dir())
            order.append("installed")
            self.fake_install(*args, **kwargs)
        with patch.object(ds, "find_archive", return_value=None), \
                patch.object(ds, "consume_verified", side_effect=acquire), \
                patch.object(ds, "retain_download", side_effect=retain), \
                patch.object(ds, "reconstruct_pinned_component", side_effect=reconstruct), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive", side_effect=install):
            self.assertEqual(self.prepare(), self.runtime)
        self.assertEqual(order, ["acquired", "retained", "compared", "installed"])

    def test_failed_preparation_keeps_original_and_manifest(self):
        self.enroll("ffmpeg")
        (self.ffmpeg / "ffmpeg.exe").write_bytes(b"damaged")
        original = self.manifest.read_bytes()
        with patch.object(ds, "find_archive", return_value=(self.archive, FFMPEG_SOURCES[2])), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive",
                             side_effect=ArchiveError("fixture")):
            with self.assertRaisesRegex(ArchiveError, "fixture"):
                self.prepare()
        self.assertEqual((self.ffmpeg / "ffmpeg.exe").read_bytes(), b"damaged")
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertFalse(list(self.removals.glob("ffmpeg_removed--*")))

    def test_paused_acquisition_preserves_original_location(self):
        self.create("ffmpeg")
        with patch.object(ds, "find_archive", return_value=None), \
                patch.object(ds, "consume_verified", side_effect=DownloadPaused("fixture")), \
                patch.object(ds, "replace_dependency") as replacement:
            with self.assertRaises(DownloadPaused):
                self.prepare()
            replacement.assert_not_called()
        self.assertTrue(self.ffmpeg.is_dir())

    def test_invalid_manifest_preserved_and_both_reconstructed(self):
        self.create("ffmpeg")
        self.manifest.write_bytes(b"bad")
        calls = []
        def reconstruct(root, name, *args, **kwargs):
            calls.append(name)
            self.assertFalse(self.manifest.exists())
            return self.runtime[name]
        def find(root, sources, **kwargs):
            return self.archive, sources[0]
        with patch.object(ds, "find_archive", side_effect=find), \
                patch.object(ds, "reconstruct_pinned_component", side_effect=reconstruct), \
                patch.object(ds, "replace_dependency") as replacement:
            self.assertEqual(self.prepare(), self.runtime)
            replacement.assert_not_called()
        self.assertEqual(calls, ["ffmpeg", "node"])
        preserved = next((self.root / "config").glob("DLR_Integrity.invalid-*"))
        self.assertEqual((preserved / di.MANIFEST_NAME).read_bytes(), b"bad")

    def test_manual_request_only_for_selected_unregistered_component(self):
        self.create("ffmpeg")
        calls = []
        def choose(assessment):
            calls.append(assessment.component)
            return "manual"
        with patch.object(ds, "find_archive") as find:
            self.assertEqual(self.prepare(manual_components=("ffmpeg",),
                                          authorize_action=choose), self.runtime)
            find.assert_not_called()
        self.assertEqual(calls, ["ffmpeg"])
        self.assertEqual(di.load_manifest(self.root)["components"]["ffmpeg"]["reference"],
                         "authorized_manual")

    def test_manual_request_cannot_rebaseline_damaged_component(self):
        self.enroll("ffmpeg")
        (self.ffmpeg / "ffmpeg.exe").write_bytes(b"damaged")
        with self.assertRaises(ds.DependencyActionRequired):
            self.prepare(manual_components=("ffmpeg",))
        self.select_ffmpeg.assert_not_called()

    def test_manual_abort_does_not_repair(self):
        self.create("ffmpeg")
        with patch.object(ds, "find_archive") as find:
            with self.assertRaises(ds.DependencyActionRequired):
                self.prepare(manual_components=("ffmpeg",), authorize_action=lambda _: "abort")
            find.assert_not_called()
        self.assertTrue(self.ffmpeg.is_dir())

    def test_invalid_explicit_path_does_not_fall_back(self):
        self.create("ffmpeg")
        (self.root / "config" / "config.ini").write_text(
            "[Dependencies]\nffmpeg_archive = missing.zip\n", encoding="utf-8")
        with patch.object(ds, "consume_verified") as consume:
            with self.assertRaises(ArchiveError):
                self.prepare()
            consume.assert_not_called()
        self.assertTrue(self.ffmpeg.is_dir())

    def test_unsafe_manifest_is_not_automatically_recovered(self):
        self.manifest.unlink()
        self.manifest.mkdir()
        with patch.object(ds, "find_archive") as find:
            with self.assertRaises(ArchiveError):
                self.prepare()
            find.assert_not_called()
        self.assertTrue(self.manifest.is_dir())


if __name__ == "__main__":
    unittest.main()
