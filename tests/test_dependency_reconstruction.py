"""Archive-derived integrity reconstruction, synthetic pinned bytes."""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_install import InstallProgress
from dependency_sources import NODE_SOURCE, FFMPEG_SOURCES
from node_runtime import NodeRuntime, NodeSelection
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection
import dependency_integrity as di
import dependency_reconstruction as dr


@unittest.skipUnless(os.name == "nt", "Windows reconstruction")
class ReconstructionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "config").mkdir()
        (self.root / ".dependency-locks").mkdir()
        self.archive = self.root / "reference.zip"
        data = b"trusted archive fixture"
        self.archive.write_bytes(data)
        def pin(source):
            return replace(source, download=replace(
                source.download, size=len(data),
                sha256=hashlib.sha256(data).hexdigest()))
        self.node_source = pin(NODE_SOURCE)
        self.ffmpeg_source = pin(FFMPEG_SOURCES[2])
        self.node = self.root / "node"
        self.ffmpeg = self.root / "ffmpeg"
        self.node_files = {"node.exe": b"node", "LICENSE": b"notice",
                           "npm/file.js": b"js"}
        self.ffmpeg_files = {"ffmpeg.exe": b"ff", "ffprobe.exe": b"probe",
                             "ffplay.exe": b"play", "LICENSE": b"notice"}

        def write_tree(base, files):
            base.mkdir(parents=True)
            for relative, content in files.items():
                path = base / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            (base / "empty").mkdir()
        self.write_tree = write_tree
        write_tree(self.node, self.node_files)
        write_tree(self.ffmpeg, self.ffmpeg_files)
        self.node_runtime = NodeRuntime(self.node / "node.exe", "v24.22.0")
        self.ffmpeg_runtime = FFmpegRuntime(self.ffmpeg / "ffmpeg.exe",
                                           self.ffmpeg / "ffprobe.exe", "9.1")
        def fake_extract_node(archive, unpacked, progress):
            self.assertEqual(archive.read_bytes(), data)
            write_tree(unpacked / "wrapper", self.node_files)
        def fake_extract_ffmpeg(archive, unpacked, **kwargs):
            self.assertEqual(archive.read_bytes(), data)
            write_tree(unpacked / "wrapper", self.ffmpeg_files)
        def start_patch(module, name, **kwargs):
            p = patch.object(module, name, **kwargs)
            result = p.start()
            self.addCleanup(p.stop)
            return result
        start_patch(dr, "NODE_SOURCE", new=self.node_source)
        start_patch(dr, "FFMPEG_SOURCES", new=(self.ffmpeg_source,))
        self.extract_node = start_patch(dr.node_archive, "_extract", side_effect=fake_extract_node)
        self.extract_ffmpeg = start_patch(dr.ffmpeg_archive, "_extract_verified",
                                          side_effect=fake_extract_ffmpeg)
        start_patch(dr.node_archive, "_layout", side_effect=lambda p: p / "wrapper")
        start_patch(dr.node_archive, "NODE_SIZE", new=4)
        start_patch(dr.node_archive, "NODE_SHA256",
                    new=hashlib.sha256(b"node").hexdigest())
        start_patch(dr.ffmpeg_archive, "_PINNED_FILES", new={
            name: (len(content), hashlib.sha256(content).hexdigest())
            for name, content in self.ffmpeg_files.items()})
        self.select_node = start_patch(dr, "select_node",
                                       return_value=NodeSelection(self.node_runtime, "valid"))
        self.select_ffmpeg = start_patch(dr, "select_ffmpeg",
                                         return_value=FFmpegSelection(self.ffmpeg_runtime, "valid"))

    def reconstruct(self, name="node", **kwargs):
        source = self.node_source if name == "node" else self.ffmpeg_source
        return dr.reconstruct_pinned_component(self.root, name, self.archive, source, **kwargs)

    def test_exact_node_match_reconstructs_without_replacement(self):
        before = di.inventory_tree(self.node)
        self.assertEqual(self.reconstruct(), self.node_runtime)
        record = di.load_manifest(self.root)["components"]["node"]
        self.assertEqual(record["reference"], "pinned_archive")
        self.assertEqual(record["source"], self.node_source.download.source_id)
        self.assertEqual(record["inventory"], before)
        self.assertEqual(di.inventory_tree(self.node), before)
        self.assertFalse(list(self.root.glob(".dependency-reference-*")))

    def test_exact_ffmpeg_match_preserves_node_record(self):
        self.reconstruct()
        node_record = di.load_manifest(self.root)["components"]["node"]
        self.assertEqual(self.reconstruct("ffmpeg"), self.ffmpeg_runtime)
        value = di.load_manifest(self.root)
        self.assertEqual(value["components"]["node"], node_record)
        self.assertEqual(value["components"]["ffmpeg"]["inventory"], di.inventory_tree(self.ffmpeg))

    def test_same_size_changed_non_executable_refused_before_probe(self):
        (self.node / "npm/file.js").write_bytes(b"xx")
        self.assertIsNone(self.reconstruct())
        self.select_node.assert_not_called()
        self.assertIsNone(di.load_manifest(self.root))

    def test_extra_file_refused_before_probe(self):
        (self.node / "extra").write_bytes(b"extra")
        self.assertIsNone(self.reconstruct())
        self.select_node.assert_not_called()

    def test_missing_empty_directory_refused(self):
        (self.node / "empty").rmdir()
        self.assertIsNone(self.reconstruct())
        self.select_node.assert_not_called()

    def test_missing_file_refused(self):
        (self.ffmpeg / "LICENSE").unlink()
        self.assertIsNone(self.reconstruct("ffmpeg"))
        self.select_ffmpeg.assert_not_called()

    def test_bad_archive_never_extracted(self):
        self.archive.write_bytes(b"x" * self.archive.stat().st_size)
        with self.assertRaises(ArchiveError):
            self.reconstruct()
        self.extract_node.assert_not_called()
        self.select_node.assert_not_called()

    def test_marked_installation_refused(self):
        di.publication_marker(self.node).write_bytes(b"incomplete")
        with self.assertRaisesRegex(ArchiveError, "Incomplete"):
            self.reconstruct()
        self.extract_node.assert_not_called()
        self.select_node.assert_not_called()

    def test_existing_record_not_overwritten(self):
        self.reconstruct()
        before = di.load_manifest(self.root)
        with self.assertRaisesRegex(ArchiveError, "unregistered"):
            self.reconstruct()
        self.assertEqual(di.load_manifest(self.root), before)

    def test_invalid_manifest_not_overwritten(self):
        path = self.root / "config" / di.MANIFEST_NAME
        path.write_bytes(b"bad")
        with self.assertRaises(ArchiveError):
            self.reconstruct()
        self.assertEqual(path.read_bytes(), b"bad")
        self.extract_node.assert_not_called()

    def test_compatibility_failure_never_enrolls(self):
        self.select_node.return_value = NodeSelection(None, "invalid")
        self.assertIsNone(self.reconstruct())
        self.assertIsNone(di.load_manifest(self.root))

    def test_probe_modification_refused(self):
        def probe(*args, **kwargs):
            (self.node / "LICENSE").write_bytes(b"change")
            return NodeSelection(self.node_runtime, "valid")
        self.select_node.side_effect = probe
        with self.assertRaisesRegex(ArchiveError, "mismatch"):
            self.reconstruct()
        self.assertIsNone(di.load_manifest(self.root))

    def test_cancel_before_extraction(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            self.reconstruct(progress=InstallProgress(cancel_event=stop))
        self.extract_node.assert_not_called()
        self.select_node.assert_not_called()

    def test_unapproved_source_refused(self):
        with self.assertRaisesRegex(ArchiveError, "Unapproved"):
            dr.reconstruct_pinned_component(self.root, "node", self.archive,
                                            NODE_SOURCE)
        self.extract_node.assert_not_called()

    def test_manifest_state_change_prevents_commit(self):
        def probe(*args, **kwargs):
            di.save_manifest(self.root, {"schema": 1, "components": {"ffmpeg": {
                "version": "fixture", "source": "fixture", "reference": "pinned_archive",
                "verified_at": "fixture", "inventory": di.inventory_tree(self.ffmpeg)}}})
            return NodeSelection(self.node_runtime, "valid")
        self.select_node.side_effect = probe
        with self.assertRaisesRegex(ArchiveError, "state changed"):
            self.reconstruct()
        self.assertEqual(set(di.load_manifest(self.root)["components"]), {"ffmpeg"})


if __name__ == "__main__":
    unittest.main()
