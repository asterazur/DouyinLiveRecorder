"""Tests for the catalogue-pinned FFmpeg installation path."""
import hashlib
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

import ffmpeg_archive as ff
from archive_extract import ArchiveError, ArchiveCancelled
from dependency_download import DownloadSpec
from dependency_sources import DependencySource, FFMPEG_SOURCES
from dependency_install import verify_file
from dependency_integrity import publication_pending, verify_dependency_inventory
from test_ffmpeg_archive import pe


def digest(data):
    return hashlib.sha256(data).hexdigest()


class PinnedInstallTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.archive = self.root / "archive.verified"
        self.dest = self.root / "ffmpeg"
        self.files = {"ffmpeg.exe": pe(), "ffplay.exe": pe(),
                      "ffprobe.exe": pe(), "LICENSE": b"test licence"}
        self.pins = {name: (len(data), digest(data))
                     for name, data in self.files.items()}

    def source(self, fmt, data):
        return DependencySource("ffmpeg", "9.1", fmt,
            DownloadSpec("test-source", "https://example.test/test." + fmt,
                         digest(data), len(data), frozenset({"example.test"})))

    def test_unknown_source(self):
        with self.assertRaisesRegex(ArchiveError, "Unapproved"):
            ff.install_pinned_archive(self.archive, object(), self.dest)
        self.assertFalse(self.dest.exists())

    def test_missing_extractor(self):
        with self.assertRaisesRegex(ArchiveError, "extractor"):
            ff.install_pinned_archive(self.archive, FFMPEG_SOURCES[0], self.dest)
        self.assertFalse(self.dest.exists())

    def test_verify_file_hash_and_size(self):
        self.archive.write_bytes(b"abc")
        verify_file(self.archive, 3, digest(b"abc"))
        with self.assertRaisesRegex(ArchiveError, "size"):
            verify_file(self.archive, 4, digest(b"abc"))
        with self.assertRaisesRegex(ArchiveError, "SHA-256"):
            verify_file(self.archive, 3, digest(b"abd"))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_size_mismatch_before_extraction(self):
        self.archive.write_bytes(b"abc")
        with patch.object(ff, "_extract_verified") as extract:
            with self.assertRaisesRegex(ArchiveError, "size mismatch"):
                ff.install_pinned_archive(self.archive, FFMPEG_SOURCES[2], self.dest)
            extract.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))

    def make_zip(self):
        with zipfile.ZipFile(self.archive, "w") as z:
            for name, data in self.files.items():
                relative = ("bin/" if name.endswith(".exe") else "") + name
                z.writestr("build/" + relative, data)
        return self.source("zip", self.archive.read_bytes())

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_pinned_zip_install(self):
        source = self.make_zip()
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.1-test"):
            result = ff.install_pinned_archive(self.archive, source, self.dest)
        self.assertEqual(result, "ffmpeg version 9.1-test")
        for name, data in self.files.items():
            self.assertEqual((self.dest / name).read_bytes(), data)
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))
        self.assertFalse(publication_pending(self.dest))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_pinned_install_enrolls_complete_inventory(self):
        source = self.make_zip()
        (self.root / "config").mkdir()
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.1-test"):
            ff.install_pinned_archive(self.archive, source, self.dest, enroll_manifest=True)
        record = verify_dependency_inventory(self.root, "ffmpeg")
        self.assertEqual(set(record["inventory"]["files"]), set(self.files))
        self.assertEqual(record["source"], source.download.source_id)
        self.assertFalse(publication_pending(self.dest))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_enrollment_failure_leaves_ffmpeg_marked(self):
        source = self.make_zip()
        (self.root / "config").mkdir()
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.1-test"), \
                patch.object(ff, "enroll_pinned_component",
                             side_effect=ArchiveError("manifest test failure")):
            with self.assertRaisesRegex(ArchiveError, "manifest test failure"):
                ff.install_pinned_archive(self.archive, source, self.dest, enroll_manifest=True)
        self.assertTrue(publication_pending(self.dest))
        self.assertTrue(self.dest.is_dir())

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_postpublication_same_size_damage_rejected(self):
        source = self.make_zip()
        original_publish = ff._publish

        def damaged(base, destination):
            original_publish(base, destination)
            (destination / "LICENSE").write_bytes(b"X" * len(self.files["LICENSE"]))

        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.1-test"), \
                patch.object(ff, "_publish", side_effect=damaged):
            with self.assertRaisesRegex(ArchiveError, "changed_files=1"):
                ff.install_pinned_archive(self.archive, source, self.dest)
        self.assertTrue(publication_pending(self.dest))
        self.assertTrue(self.dest.is_dir())
        self.assertTrue(self.archive.is_file())

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_pinned_7z_dispatch(self):
        data = b"synthetic 7z data"
        self.archive.write_bytes(data)
        source = self.source("7z", data)
        tool = self.root / "7zr.exe"

        def extract(archive, unpacked, *, extractor, progress):
            self.assertEqual(archive.name, "verified.7z")
            self.assertEqual(archive.read_bytes(), data)
            self.assertEqual(extractor, tool)
            unpacked.mkdir()
            for name, payload in self.files.items():
                (unpacked / name).write_bytes(payload)

        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff.archive_7z, "ARCHIVE_SHA256", digest(data)), \
                patch.object(ff.archive_7z, "extract_7z", side_effect=extract) as run, \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.1-test"):
            ff.install_pinned_archive(self.archive, source, self.dest, extractor=tool)
            run.assert_called_once()
        self.assertTrue((self.dest / "ffmpeg.exe").is_file())
        self.assertEqual(self.archive.read_bytes(), data)

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_fingerprint_mismatch_before_runtime(self):
        source = self.make_zip()
        bad = dict(self.pins)
        bad["ffmpeg.exe"] = (len(pe()), "0" * 64)
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", bad), \
                patch.object(ff, "_run_checks") as run:
            with self.assertRaisesRegex(ArchiveError, "SHA-256"):
                ff.install_pinned_archive(self.archive, source, self.dest)
            run.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_runtime_version_mismatch_before_publication(self):
        source = self.make_zip()
        with patch.object(ff, "FFMPEG_SOURCES", (source,)), \
                patch.object(ff, "_PINNED_FILES", self.pins), \
                patch.object(ff, "_run_checks", return_value="ffmpeg version 9.10-test"):
            with self.assertRaisesRegex(ArchiveError, "version mismatch"):
                ff.install_pinned_archive(self.archive, source, self.dest)
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))


if __name__ == "__main__":
    unittest.main()
