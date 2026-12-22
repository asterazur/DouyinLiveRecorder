"""User archive settings and offline startup acquisition (synthetic pins)."""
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
import dependency_integrity as di
import dependency_local_archive as la
import dependency_startup as ds
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection
from node_runtime import NodeRuntime, NodeSelection


class LocalArchiveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "config").mkdir()
        self.config = self.root / "config" / "config.ini"
        self.archives = self.root / "archives 100%"
        self.archives.mkdir()
        self.ffzip = self.archives / "ffmpeg renamed"
        self.ff7z = self.archives / "ffmpeg 7z"
        self.nodezip = self.archives / "node renamed"
        for path, data in ((self.ffzip, b"zip fixture"),
                           (self.ff7z, b"seven zip fixture"),
                           (self.nodezip, b"node archive fixture")):
            path.write_bytes(data)
        def pin(source, path):
            data = path.read_bytes()
            return replace(source, download=replace(source.download,
                           size=len(data), sha256=hashlib.sha256(data).hexdigest()))
        self.zip_source = pin(FFMPEG_SOURCES[2], self.ffzip)
        self.seven_source = pin(FFMPEG_SOURCES[0], self.ff7z)
        self.node_source = pin(NODE_SOURCE, self.nodezip)
        for mod, name, value in ((la, "FFMPEG_SOURCES", (self.seven_source, self.zip_source)),
                                 (ds, "FFMPEG_SOURCES", (self.seven_source, self.zip_source)),
                                 (la, "NODE_SOURCE", self.node_source),
                                 (ds, "NODE_SOURCE", self.node_source)):
            p = patch.object(mod, name, value)
            p.start()
            self.addCleanup(p.stop)

    def settings(self, ffmpeg="", node=""):
        self.config.write_text("[Dependencies]\nffmpeg_archive = " + str(ffmpeg)
                               + "\nnode_archive = " + str(node) + "\n",
                               encoding="utf-8-sig")

    def test_missing_and_blank_settings(self):
        self.assertEqual(la.read_archive_paths(self.root), {})
        self.settings()
        self.assertEqual(la.read_archive_paths(self.root), {"ffmpeg": "", "node": ""})

    def test_literal_relative_and_absolute_paths(self):
        self.settings(self.ffzip.relative_to(self.root), self.nodezip)
        paths = la.read_archive_paths(self.root)
        self.assertEqual(la.identify_local_archive(self.root, "ffmpeg", paths["ffmpeg"]),
                         (self.ffzip, self.zip_source))
        self.assertEqual(la.identify_local_archive(self.root, "node", paths["node"]),
                         (self.nodezip, self.node_source))

    def test_archive_format_matches_bytes_not_filename(self):
        self.assertEqual(la.identify_local_archive(self.root, "ffmpeg", self.ff7z),
                         (self.ff7z, self.seven_source))

    def test_wrong_size_and_same_size_corruption_refused(self):
        for data in (b"wrong", b"x" * self.nodezip.stat().st_size):
            self.nodezip.write_bytes(data)
            with self.assertRaises(ArchiveError):
                la.identify_local_archive(self.root, "node", self.nodezip)

    def test_missing_archive_refused(self):
        with self.assertRaises(ArchiveError):
            la.identify_local_archive(self.root, "ffmpeg", self.archives / "missing")

    def test_managed_archive_path_refused(self):
        directory = self.root / "node"
        directory.mkdir()
        path = directory / "archive"
        path.write_bytes(self.nodezip.read_bytes())
        with self.assertRaisesRegex(ArchiveError, "managed"):
            la.identify_local_archive(self.root, "node", path)

    def test_only_flat_retained_files_allowed_inside_maintenance(self):
        for folder in (".cache", ".locks", "backup_core", "removed_dependencies",
                       "archives/nested", "archives"):
            path = self.root / "maintenance" / folder / "fixture.zip"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.nodezip.read_bytes())
            if folder == "archives":
                la.identify_local_archive(self.root, "node", path)
            else:
                with self.assertRaisesRegex(ArchiveError, "managed"):
                    la.identify_local_archive(self.root, "node", path)

    def test_cancel_before_archive_verification(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            la.identify_local_archive(self.root, "node", self.nodezip,
                                      progress=InstallProgress(cancel_event=stop))

    def test_config_parser_error_does_not_expose_raw_config(self):
        self.config.write_text("invalid secret line", encoding="utf-8")
        with self.assertRaises(ArchiveError) as result:
            la.read_archive_paths(self.root)
        self.assertNotIn("secret", str(result.exception))

    def fake_install(self, name):
        destination = self.root / name
        di.begin_publication(destination)
        destination.mkdir()
        (destination / (name + ".exe")).write_bytes(b"fixture")
        if name == "ffmpeg":
            (destination / "ffprobe.exe").write_bytes(b"fixture")
        di.enroll_pinned_component(destination, version="test", source="fixture",
                                   inventory=di.inventory_tree(destination))
        di.finish_publication(destination)

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_both_local_archives_no_download_or_cache(self):
        self.settings(self.ffzip, self.nodezip)
        originals = [p.read_bytes() for p in (self.ffzip, self.nodezip)]
        ff = FFmpegRuntime(self.root / "ffmpeg/ffmpeg.exe",
                            self.root / "ffmpeg/ffprobe.exe", "9.1")
        node = NodeRuntime(self.root / "node/node.exe", "v24.22.0")
        def install_ff(archive, source, dest, **kw):
            self.assertEqual((archive, source, dest),
                             (self.ffzip, self.zip_source, self.root / "ffmpeg"))
            self.assertTrue(kw["enroll_manifest"])
            self.fake_install("ffmpeg")
        def install_node(archive, dest, **kw):
            self.assertEqual((archive, dest), (self.nodezip, self.root / "node"))
            self.assertTrue(kw["enroll_manifest"])
            self.fake_install("node")
        with patch.object(ds, "select_ffmpeg", return_value=FFmpegSelection(ff, "valid")), \
                patch.object(ds, "select_node", return_value=NodeSelection(node, "valid")), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive", side_effect=install_ff) as f, \
                patch.object(ds.node_archive, "install_pinned_archive", side_effect=install_node) as n, \
                patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as df, \
                patch.object(ds.node_archive, "install_pinned_dependency") as dn:
            self.assertEqual(ds.prepare_dependencies(self.root), {"ffmpeg": ff, "node": node})
            # Stale acquisition paths don't matter for ready dependencies.
            self.settings("missing", "missing")
            self.assertEqual(ds.prepare_dependencies(self.root), {"ffmpeg": ff, "node": node})
            f.assert_called_once()
            n.assert_called_once()
            df.assert_not_called()
            dn.assert_not_called()
        self.assertFalse((self.root / ".dependency-cache").exists())
        self.assertFalse((self.root / "maintenance" / ".cache").exists())
        self.assertEqual([p.read_bytes() for p in (self.ffzip, self.nodezip)], originals)

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_retained_archives_used_before_network(self):
        folder = self.root / "maintenance" / "archives"
        folder.mkdir(parents=True)
        ff = folder / "renamed ffmpeg"
        node = folder / "renamed node"
        ff.write_bytes(self.ffzip.read_bytes())
        node.write_bytes(self.nodezip.read_bytes())
        ff_runtime = FFmpegRuntime(self.root / "ffmpeg/ffmpeg.exe",
                                    self.root / "ffmpeg/ffprobe.exe", "9.1")
        node_runtime = NodeRuntime(self.root / "node/node.exe", "v24.22.0")
        with patch.object(ds, "select_ffmpeg", return_value=FFmpegSelection(ff_runtime, "valid")), \
                patch.object(ds, "select_node", return_value=NodeSelection(node_runtime, "valid")), \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive",
                             side_effect=lambda *a, **k: self.fake_install("ffmpeg")) as f, \
                patch.object(ds.node_archive, "install_pinned_archive",
                             side_effect=lambda *a, **k: self.fake_install("node")) as n, \
                patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as df, \
                patch.object(ds.node_archive, "install_pinned_dependency") as dn:
            self.assertEqual(ds.prepare_dependencies(self.root),
                             {"ffmpeg": ff_runtime, "node": node_runtime})
            self.assertEqual(f.call_args.args[0], ff)
            self.assertEqual(n.call_args.args[0], node)
            df.assert_not_called()
            dn.assert_not_called()
        self.assertFalse((self.root / ".dependency-cache").exists())
        self.assertFalse((self.root / "maintenance" / ".cache").exists())

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_bad_local_archive_never_downloads_or_removes_existing(self):
        dest = self.root / "ffmpeg"
        dest.mkdir()
        (dest / "keep").write_bytes(b"original")
        self.settings("missing")
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as download, \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive") as install:
            with self.assertRaises(ArchiveError):
                ds.prepare_dependencies(self.root, authorize_repair=lambda _: True)
            download.assert_not_called()
            install.assert_not_called()
        self.assertEqual((dest / "keep").read_bytes(), b"original")
        self.assertFalse(list((self.root / "maintenance/removed_dependencies").glob("ffmpeg_removed--*")))

    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_local_seven_zip_requires_extractor_no_fallback(self):
        self.settings(self.ff7z)
        with patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as download, \
                patch.object(ds.ffmpeg_archive, "install_pinned_archive") as install:
            with self.assertRaisesRegex(ArchiveError, "extractor"):
                ds.prepare_dependencies(self.root)
            download.assert_not_called()
            install.assert_not_called()


    @unittest.skipUnless(os.name == "nt", "Windows startup")
    def test_retained_access_failure_or_cancel_never_downloads(self):
        for error in (ArchiveError("unreadable"), ArchiveCancelled("stop"), PermissionError()):
            with patch.object(ds, "find_archive", side_effect=error), \
                    patch.object(ds.ffmpeg_archive, "install_pinned_dependency") as download, \
                    patch.object(ds, "consume_verified") as consume:
                with self.assertRaises(type(error)):
                    ds.prepare_dependencies(self.root)
                download.assert_not_called()
                consume.assert_not_called()
                self.assertFalse((self.root / "maintenance/.cache").exists())


if __name__ == "__main__":
    unittest.main()
