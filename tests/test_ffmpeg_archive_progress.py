"""Independent progress/cancellation regression tests.

No live network or downloaded executables are used.
"""
import hashlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch
import zipfile

import ffmpeg_archive as archive


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ProgressTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cancel = threading.Event()
        self.events = []
        self.progress = archive.InstallProgress(self.events.append, self.cancel)

    def test_unknown_total_and_throttling(self):
        with patch.object(archive.time, "monotonic", return_value=100):
            progress = archive.InstallProgress(self.events.append)
            progress.report("downloading", 0)
            progress.report("downloading", 10)
            progress.report("downloading", 20, force=True)
            progress.report("verifying")
        self.assertEqual([e["phase"] for e in self.events],
                         ["downloading", "downloading", "verifying"])
        self.assertEqual(self.events[1]["bytes_processed"], 20)
        self.assertIsNone(self.events[1]["bytes_total"])

    def test_copy_reports_verified_bytes(self):
        data = b"example"
        archive._copy_and_verify(io.BytesIO(data), self.root / "copy",
                                 sha(data), length=len(data), progress=self.progress)
        self.assertEqual([e["phase"] for e in self.events],
                         ["copying", "copying", "verifying"])
        self.assertEqual(self.events[1]["bytes_processed"], len(data))
        self.assertEqual(self.events[1]["bytes_total"], len(data))

    def test_callback_failure_isolated(self):
        callback = MagicMock(side_effect=RuntimeError("broken consumer"))
        progress = archive.InstallProgress(callback)
        data = b"example"
        archive._copy_and_verify(io.BytesIO(data), self.root / "copy",
                                 sha(data), progress=progress)
        self.assertEqual((self.root / "copy").read_bytes(), data)

    def test_cancel_before_io(self):
        self.cancel.set()
        with self.assertRaises(archive.ArchiveCancelled):
            archive.install_from_archive(self.root / "nonexistent.zip", "0" * 64,
                                         self.root / "ffmpeg", progress=self.progress)
        self.assertEqual(self.events[-1]["phase"], "cancelled")
        self.assertFalse((self.root / "ffmpeg").exists())

    def test_cancel_during_transfer_read(self):
        reader = MagicMock()
        def read(_size):
            self.cancel.set()
            return b"data"
        reader.read1.side_effect = read
        with self.assertRaises(archive.ArchiveCancelled):
            archive._copy_and_verify(reader, self.root / "partial", sha(b"data"),
                                     progress=self.progress, phase="downloading")
        self.assertEqual((self.root / "partial").stat().st_size, 0)

    def test_cancel_after_https_connect(self):
        response = MagicMock()
        def connect(*args, **kwargs):
            self.cancel.set()
            return response
        with patch.object(archive, "build_opener") as opener:
            opener.return_value.open.side_effect = connect
            with self.assertRaises(archive.ArchiveCancelled):
                archive._download_verified("https://example.test/archive.zip",
                                           self.root / "copy", "0" * 64,
                                           {"example.test"}, progress=self.progress)
        response.__exit__.assert_called_once()
        self.assertFalse((self.root / "copy").exists())
        self.assertEqual(self.events[0]["phase"], "connecting")

    def test_cancel_during_extraction(self):
        zip_path = self.root / "test.zip"
        with zipfile.ZipFile(zip_path, "w") as z:
            z.writestr("file.bin", b"data")
        def callback(event):
            self.events.append(event)
            if event["phase"] == "extracting":
                self.cancel.set()
        progress = archive.InstallProgress(callback, self.cancel)
        output = self.root / "unpacked"
        with self.assertRaises(archive.ArchiveCancelled):
            archive._extract_verified(zip_path, output, progress=progress)
        self.assertFalse((output / "file.bin").exists())

    def test_cancel_terminates_only_validation_child(self):
        child = MagicMock()
        child.__enter__.return_value = child
        child.poll.return_value = None
        def waiting(*args, **kwargs):
            self.cancel.set()
            raise subprocess.TimeoutExpired("ffmpeg", 0.25)
        child.communicate.side_effect = [subprocess.TimeoutExpired("ffmpeg", .25),
                                         ("", None)]
        # Set cancellation during the first communication attempt.
        def communicate(*args, **kwargs):
            if kwargs:
                return waiting(*args, **kwargs)
            return "", None
        child.communicate.side_effect = communicate
        with patch.object(archive.subprocess, "Popen", return_value=child) as popen:
            with self.assertRaises(archive.ArchiveCancelled):
                archive._run_cancellable(self.root / "ffmpeg.exe", self.root,
                                         "-version", self.progress)
        popen.assert_called_once()
        child.kill.assert_called_once()
        self.assertEqual(child.communicate.call_count, 2)

    def test_outcome_distinguishes_failure_and_cancellation(self):
        with self.assertRaises(archive.ArchiveError):
            archive._with_outcome(self.progress, MagicMock(
                side_effect=archive.ArchiveError("invalid archive")))
        self.assertEqual(self.events[-1]["phase"], "failed")
        with self.assertRaises(archive.ArchiveCancelled):
            archive._with_outcome(self.progress, MagicMock(side_effect=KeyboardInterrupt))
        self.assertEqual(self.events[-1]["phase"], "cancelled")

    @unittest.skipUnless(os.name == "nt", "Windows publication semantics")
    def test_cancel_cleans_staging_before_publication(self):
        zip_path = self.root / "test.zip"
        with zipfile.ZipFile(zip_path, "w") as z:
            z.writestr("ffmpeg.exe", b"synthetic")
            z.writestr("LICENSE", b"test")
        def callback(event):
            self.events.append(event)
            if event["phase"] == "publishing":
                self.cancel.set()
        progress = archive.InstallProgress(callback, self.cancel)
        with patch.object(archive, "_check_binaries"), \
                patch.object(archive, "_run_checks", return_value="test"), \
                patch.object(archive, "_publish") as publish:
            with self.assertRaises(archive.ArchiveCancelled):
                archive.install_from_archive(zip_path, sha(zip_path.read_bytes()),
                                             self.root / "ffmpeg", progress=progress)
        publish.assert_not_called()
        self.assertEqual(self.events[-1]["phase"], "cancelled")
        self.assertFalse((self.root / "ffmpeg").exists())
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))
        self.assertTrue(zip_path.exists())

    @unittest.skipUnless(os.name == "nt", "Windows publication semantics")
    def test_cancel_racing_successful_publication_keeps_success(self):
        zip_path = self.root / "test.zip"
        with zipfile.ZipFile(zip_path, "w") as z:
            z.writestr("ffmpeg.exe", b"synthetic")
            z.writestr("LICENSE", b"test")
        original_publish = archive._publish
        def publish(base, dest):
            original_publish(base, dest)
            self.cancel.set()
        with patch.object(archive, "_check_binaries"), \
                patch.object(archive, "_run_checks", return_value="test"), \
                patch.object(archive, "_publish", side_effect=publish):
            result = archive.install_from_archive(zip_path, sha(zip_path.read_bytes()),
                                                  self.root / "ffmpeg",
                                                  progress=self.progress)
        self.assertEqual(result, "test")
        self.assertEqual(self.events[-1]["phase"], "completed")
        self.assertTrue((self.root / "ffmpeg" / "ffmpeg.exe").exists())
        self.assertFalse(list(self.root.glob(".ffmpeg-stage-*")))


if __name__ == "__main__":
    unittest.main()
