"""Offline checks for pinned extractor orchestration and extracted inventory."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zlib

import archive_7z as seven
from archive_extract import ArchiveError, ArchiveCancelled
from ffmpeg_archive import InstallProgress


class SevenZipExtractionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.base = self.root / "unpacked"
        self.base.mkdir()
        (self.base / "wrapper").mkdir()
        self.file = self.base / "wrapper" / "data.bin"
        self.file.write_bytes(b"abc")
        self.entries = (
            seven.SevenZipEntry(("wrapper",), True, 0, "", None),
            seven.SevenZipEntry(("wrapper", "data.bin"), False, 3,
                                f"{zlib.crc32(b'abc'):08X}", 0),
        )

    def test_exact_tree_and_progress(self):
        events = []
        seven.verify_tree(self.base, self.entries, progress=InstallProgress(events.append))
        self.assertEqual(events[-1]["phase"], "verifying_extraction")
        self.assertEqual(events[-1]["bytes_processed"], 3)
        self.assertEqual(events[-1]["bytes_total"], 3)

    def test_crc_and_size_refusal(self):
        for bad in (b"abd", b"ab", b"abcd"):
            with self.subTest(bad=bad), self.assertRaises(ArchiveError):
                self.file.write_bytes(bad)
                seven.verify_tree(self.base, self.entries)

    def test_unexpected_and_missing_entries(self):
        extra = self.base / "extra"
        extra.mkdir()
        with self.assertRaises(ArchiveError):
            seven.verify_tree(self.base, self.entries)
        extra.rmdir()
        self.file.unlink()
        with self.assertRaises(ArchiveError):
            seven.verify_tree(self.base, self.entries)

    def test_hardlink_refused(self):
        link = self.root / "other.bin"
        try:
            os.link(self.file, link)
        except OSError:
            self.skipTest("Hard links not supported by this test volume")
        with self.assertRaises(ArchiveError):
            seven.verify_tree(self.base, self.entries)

    def test_file_directory_conflict(self):
        self.file.unlink()
        self.file.mkdir()
        with self.assertRaises(ArchiveError):
            seven.verify_tree(self.base, self.entries)

    def test_tree_cancel(self):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(ArchiveCancelled):
            seven.verify_tree(self.base, self.entries,
                              progress=InstallProgress(cancel_event=cancel))

    def test_pinned_input_size_and_hash(self):
        digest = hashlib.sha256(b"abc").hexdigest()
        seven._verify_pinned(self.file, 3, digest, None)
        with self.assertRaisesRegex(ArchiveError, "size"):
            seven._verify_pinned(self.file, 4, digest, None)
        with self.assertRaisesRegex(ArchiveError, "SHA-256"):
            seven._verify_pinned(self.file, 3, "0" * 64, None)

    @unittest.skipUnless(os.name == "nt", "Windows SDK integration")
    def test_unapproved_archive_never_launches_tool(self):
        with patch.object(seven, "_run_owned") as launch:
            with self.assertRaises(ArchiveError):
                seven.extract_7z(self.file, self.root / "new", extractor=self.file)
            launch.assert_not_called()
        self.assertFalse((self.root / "new").exists())

    @unittest.skipUnless(os.name == "nt", "Windows SDK integration")
    def test_unapproved_extractor_never_launches_tool(self):
        digest = hashlib.sha256(b"abc").hexdigest()
        with patch.object(seven, "ARCHIVE_SIZE", 3), \
                patch.object(seven, "ARCHIVE_SHA256", digest), \
                patch.object(seven, "_run_owned") as launch:
            with self.assertRaises(ArchiveError):
                seven.extract_7z(self.file, self.root / "new", extractor=self.file)
            launch.assert_not_called()
        self.assertFalse((self.root / "new").exists())

    @unittest.skipUnless(os.name == "nt", "Windows SDK integration")
    def test_existing_root_never_replaced(self):
        with patch.object(seven, "_run_owned") as launch:
            with self.assertRaises(ArchiveError):
                seven.extract_7z(self.file, self.base, extractor=self.file)
            launch.assert_not_called()
        self.assertEqual(self.file.read_bytes(), b"abc")

    def run_child(self, code, progress=None, timeout=5, limit=1024):
        # Direct base interpreter avoids the Windows venv launcher.
        args = [sys._base_executable, "-u", "-c", code]
        real_popen = subprocess.Popen
        children = []

        def launch(*args, **kwargs):
            child = real_popen(*args, **kwargs)
            children.append(child)
            return child

        try:
            with patch.object(seven.subprocess, "Popen", side_effect=launch):
                return seven._run_owned(args, self.root, progress,
                                        timeout=timeout, limit=limit)
        finally:
            for child in children:
                alive = child.poll() is None
                if alive:
                    child.kill()
                    child.wait(timeout=10)
                self.assertFalse(alive, "Owned child was left running")

    def test_owned_output(self):
        self.assertEqual(self.run_child("print('ok')").strip(), b"ok")

    def test_owned_failure_and_stderr(self):
        for code in ("raise SystemExit(1)", "import sys; print('bad',file=sys.stderr)"):
            with self.subTest(code=code), self.assertRaises(ArchiveError):
                self.run_child(code)

    def test_owned_output_limit(self):
        with self.assertRaises(ArchiveError):
            self.run_child("import sys,time; sys.stdout.write('x'*100000); time.sleep(20)")
        with self.assertRaises(ArchiveError):
            self.run_child("import sys,time; sys.stderr.write('x'*100000); time.sleep(20)")

    def test_owned_timeout(self):
        with self.assertRaisesRegex(ArchiveError, "timed out"):
            self.run_child("import time; time.sleep(20)", timeout=0.2)

    def test_owned_cancel(self):
        cancel = threading.Event()
        timer = threading.Timer(0.3, cancel.set)
        timer.start()
        try:
            with self.assertRaises(ArchiveCancelled):
                self.run_child("import time; time.sleep(20)",
                               progress=InstallProgress(cancel_event=cancel))
        finally:
            timer.cancel()
            timer.join()


if __name__ == "__main__":
    unittest.main()
