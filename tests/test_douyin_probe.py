"""Offline tests for local FFprobe invocation and sanitized stream metadata."""
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveCancelled, ArchiveError
from douyin_probe import inspect_stream, parse_probe_output, ProbeRuntimeError


URL = "https://example.invalid/live.m3u8?secret=test"


def video(**changes):
    result = {"codec_type": "video", "codec_name": "h264", "profile": "High",
              "width": 1080, "height": 1920, "avg_frame_rate": "60000/1001",
              "r_frame_rate": "120/1", "bit_rate": "5504000", "pix_fmt": "yuv420p"}
    result.update(changes)
    return result


def payload(*streams):
    return json.dumps({"streams": streams}).encode()


class MetadataTests(unittest.TestCase):
    def test_portrait_and_average_frame_rate(self):
        result = parse_probe_output(payload(video(), {"codec_type": "audio"}))
        self.assertTrue(result.ok)
        self.assertEqual(result.video.resolution, 1080)
        self.assertAlmostEqual(result.video.fps, 59.94005994)
        self.assertEqual(result.video.bitrate, 5504000)

    def test_landscape_non_widescreen(self):
        result = parse_probe_output(payload(video(width=1440, height=1080)))
        self.assertEqual(result.video.resolution, 1080)

    def test_missing_average_and_bitrate_not_invented(self):
        result = parse_probe_output(payload(video(avg_frame_rate="0/0", bit_rate="N/A")))
        self.assertTrue(result.ok)
        self.assertIsNone(result.video.fps)
        self.assertIsNone(result.video.bitrate)

    def test_audio_only_and_attached_art(self):
        audio = {"codec_type": "audio"}
        cover = video(disposition={"attached_pic": 1})
        self.assertEqual(parse_probe_output(payload(audio, cover)).status, "no_video")

    def test_missing_dimensions(self):
        self.assertEqual(parse_probe_output(payload(video(width=0))).status, "unknown_dimensions")

    def test_multiple_video_tracks_are_not_guessed(self):
        result = parse_probe_output(payload(video(), video(width=720, height=1280)))
        self.assertEqual(result.status, "ambiguous_video")
        self.assertFalse(result.ok)

    def test_malformed_output(self):
        for data in (b"bad", b"[]", b"{}", b'{"streams":null}', b"\xff"):
            self.assertEqual(parse_probe_output(data).status, "invalid_output")

    def test_metadata_does_not_echo_arbitrary_text(self):
        result = parse_probe_output(payload(video(profile=URL, codec_name=URL, pix_fmt="x\nsecret")))
        self.assertIsNone(result.video.codec)
        self.assertIsNone(result.video.profile)
        self.assertIsNone(result.video.pixel_format)
        self.assertNotIn("secret", repr(result))


class InvocationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.exe = Path(self.temp.name) / "ffprobe.exe"
        self.exe.touch()

    @patch("douyin_probe.run_owned_native")
    def test_explicit_path_exact_signed_url_and_bounds(self, run):
        run.return_value = payload(video())
        result = inspect_stream(self.exe, URL, user_agent="DLR test",
                                http_proxy="http://127.0.0.1:8080")
        self.assertTrue(result.ok)
        args, cwd, cancellation = run.call_args.args
        self.assertEqual(args[0], str(self.exe))
        self.assertEqual(cwd, self.exe.parent)
        self.assertEqual(args[-2:], ["-i", URL])
        self.assertIn("DLR test", args)
        self.assertIn("http://127.0.0.1:8080", args)
        protocols = args[args.index("-protocol_whitelist") + 1].split(",")
        self.assertNotIn("file", protocols)
        self.assertEqual(run.call_args.kwargs["timeout"], 15.0)
        self.assertEqual(run.call_args.kwargs["limit"], 256 * 1024)
        self.assertTrue(run.call_args.kwargs["allow_stderr"])

    @patch("douyin_probe.run_owned_native")
    def test_authenticated_http_proxy_is_allowed(self, run):
        run.return_value = payload(video())
        proxy = "http://user:password@example.invalid:8080"
        result = inspect_stream(self.exe, URL, http_proxy=proxy)
        self.assertTrue(result.ok)
        self.assertIn(proxy, run.call_args.args[0])
        self.assertNotIn("password", repr(result))
        self.assertIn("httpproxy", run.call_args.args[0][
            run.call_args.args[0].index("-protocol_whitelist") + 1
        ].split(","))

    @patch("douyin_probe.run_owned_native")
    def test_missing_or_relative_executable_never_runs(self, run):
        for path in ("ffprobe.exe", self.exe.parent / "missing" / "ffprobe.exe",
                     self.exe.parent / "ffmpeg.exe"):
            with self.assertRaises(ProbeRuntimeError):
                inspect_stream(path, URL)
        run.assert_not_called()

    @patch("douyin_probe.run_owned_native")
    def test_invalid_urls_never_run(self, run):
        for url in ("file:///x", "concat:http://x", "https://user:pass@example.invalid/x",
                    "https://example.invalid/\n"):
            self.assertEqual(inspect_stream(self.exe, url).status, "invalid_url")
        run.assert_not_called()

    @patch("douyin_probe.run_owned_native")
    def test_pre_cancel_never_runs(self, run):
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(ArchiveCancelled):
            inspect_stream(self.exe, URL, cancel_event=cancel)
        run.assert_not_called()

    @patch("douyin_probe.run_owned_native")
    def test_cancel_during_probe_propagates(self, run):
        cancel = threading.Event()
        def execute(args, cwd, progress, **kwargs):
            cancel.set()
            progress.check()
        run.side_effect = execute
        with self.assertRaises(ArchiveCancelled):
            inspect_stream(self.exe, URL, cancel_event=cancel)

    @patch("douyin_probe.run_owned_native")
    def test_probe_failure_safe_and_inconclusive(self, run):
        run.side_effect = ArchiveError("failure: " + URL)
        result = inspect_stream(self.exe, URL)
        self.assertEqual(result.status, "probe_failed")
        self.assertNotIn("secret", repr(result))

    @patch("douyin_probe.run_owned_native")
    def test_invalid_timeout_and_headers_rejected(self, run):
        for timeout in (0, 31, float("nan"), True):
            with self.assertRaises(ValueError):
                inspect_stream(self.exe, URL, timeout=timeout)
        with self.assertRaises(ValueError):
            inspect_stream(self.exe, URL, user_agent="bad\r\nCookie: secret")
        with self.assertRaises(ValueError):
            inspect_stream(self.exe, URL, http_proxy="socks5://example.invalid")
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
