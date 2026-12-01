"""Offline regression tests for the pinned SDK's native progress format."""
import subprocess
import sys
import tempfile
import threading
import unittest

import archive_7z as seven
from archive_extract import ArchiveError, ArchiveCancelled
from ffmpeg_archive import InstallProgress


# Sanitized observed stream: CR-space-CR erasures, no private paths.
STREAM = (b"\r\nScanning the drive for archives:\r\n  0M Scan archive.7z"
          b"\r          \r1 file\r\nBlocks = 2\r\n\r\n  0%"
          b"\r    \r  8% 46 - bin\\ffmpeg.exe"
          b"\r            \r 13% 46 - bin\\ffmpeg.exe"
          b"\r            \r 95% 48 - bin\\ffprobe.exe"
          b"\r            \rEverything is Ok\r\n")


class NativeProgressTests(unittest.TestCase):
    def test_reference_stream_all_split_points(self):
        for split in range(len(STREAM) + 1):
            parser = seven._NativePercent()
            self.assertEqual(parser.feed(STREAM[:split]) +
                             parser.feed(STREAM[split:]), [0, 8, 13, 95])

    def test_single_byte_reads(self):
        parser = seven._NativePercent()
        values = []
        for byte in STREAM:
            values.extend(parser.feed(bytes([byte])))
        self.assertEqual(values, [0, 8, 13, 95])

    def test_ignore_noise_duplicates_regressions_and_native_100(self):
        parser = seven._NativePercent()
        self.assertEqual(parser.feed(
            b"path 80%\r  5%\r  5%\r  4%\r 99%\r100%\r999%"
            b"\r 1x%\r    8%\r 97%\r\n"), [5, 99])

    def test_bounded_prefix(self):
        parser = seven._NativePercent()
        self.assertEqual(parser.feed(b"x" * 100000 + b"\r 42%"), [42])
        self.assertLessEqual(len(parser.prefix), 4)

    def test_percent_event_not_bytes(self):
        events = []
        progress = InstallProgress(events.append)
        progress.report_percent("extracting", 42, source="native")
        event = events[-1]
        self.assertEqual(event["percent"], 42)
        self.assertEqual(event["percent_source"], "native")
        for field in ("bytes_processed", "bytes_total", "bytes_per_second"):
            self.assertIsNone(event[field])
        progress.report("verifying_extraction", 3, 10)
        self.assertNotIn("percent", events[-1])
        self.assertEqual(events[-1]["bytes_total"], 10)

    def run_child(self, code, progress):
        with tempfile.TemporaryDirectory() as root:
            return seven._run_owned(
                [sys._base_executable, "-u", "-c", code], root, progress,
                timeout=5, numeric_progress=True)

    def test_owned_success_and_callback_thread(self):
        events = []
        owner = threading.get_ident()

        def report(event):
            events.append((threading.get_ident(), event))

        self.run_child("import sys,time; sys.stdout.write(' 12%'); "
                       "time.sleep(.15); sys.stdout.write('\\r 84%')",
                       InstallProgress(report))
        self.assertTrue(all(thread == owner for thread, _ in events))
        self.assertEqual([(e["percent"], e["percent_source"]) for _, e in events],
                         [(12, "native"), (84, "native"), (100, "process_exit")])

    def test_failure_never_reports_completion(self):
        for code in ("print('100%'); raise SystemExit(1)",
                     "import sys; print('100%'); print('bad',file=sys.stderr)"):
            events = []
            with self.subTest(code=code), self.assertRaises(ArchiveError):
                self.run_child(code, InstallProgress(events.append))
            self.assertFalse(any(e.get("percent") == 100 for e in events))

    def test_cancel_from_native_callback(self):
        events = []
        cancel = threading.Event()

        def report(event):
            events.append(event)
            if event.get("percent_source") == "native":
                cancel.set()

        with self.assertRaises(ArchiveCancelled):
            self.run_child("import time; print(' 12%'); time.sleep(20)",
                           InstallProgress(report, cancel))
        self.assertEqual([e["percent"] for e in events], [12])

    def test_legacy_progress_protocol(self):
        class Legacy:
            def check(self):
                pass

        self.assertEqual(self.run_child("print(' 12%')", Legacy()).strip(), b"12%")

    def test_no_native_percent_still_completes_on_exit(self):
        events = []
        self.run_child("print('Everything is Ok')", InstallProgress(events.append))
        self.assertEqual([(e["percent"], e["percent_source"]) for e in events],
                         [(100, "process_exit")])


if __name__ == "__main__":
    unittest.main()
