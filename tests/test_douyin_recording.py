"""Offline adapter and recorder wiring tests; never import main or src."""
import ast
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from archive_extract import ArchiveCancelled
from douyin_probe import ProbeResult, VideoInfo
from douyin_recording import (
    DOUYIN_USER_AGENT, RoomProbeCancellation, normalize_http_proxy,
    normalize_policy, room_status, select_room_stream, selection_event_fields,
    use_verified_douyin,
)

ROOT = Path(__file__).resolve().parents[1]


def fixture():
    return {
        "anchor_name": "test", "status": 2, "title": "test title",
        "stream_url": {"live_core_sdk_data": {"pull_data": {"stream_data": {
            "data": {"origin": {"main": {
                "flv": "http://example.invalid/origin.flv?sig=secret",
                "hls": "http://example.invalid/origin.m3u8?sig=secret",
                "sdk_params": {"resolution": "1080x1920", "VCodec": "h264"}
            }}}
        }}}}
    }


class AdapterTests(unittest.TestCase):
    def test_video_only_windows_scope(self):
        for fmt in ("TS", "MKV", "FLV", "MP4", "ts"):
            self.assertTrue(use_verified_douyin("nt", fmt))
        for fmt in ("MP3", "MP3音频", "M4A", "M4A音频"):
            self.assertFalse(use_verified_douyin("nt", fmt))
        self.assertFalse(use_verified_douyin("posix", "TS"))

    def test_policy_default_and_normalization(self):
        for value in (None, "", "garbage"):
            self.assertEqual(normalize_policy(value), "up_then_down")
        self.assertEqual(normalize_policy(" DOWN_ONLY "), "down_only")
        self.assertEqual(normalize_policy("down_then_up"), "down_then_up")

    def test_proxy_normalization_and_credentials(self):
        self.assertIsNone(normalize_http_proxy(""))
        self.assertEqual(normalize_http_proxy("127.0.0.1:8080"), "http://127.0.0.1:8080")
        p = "http://user:password@example.invalid:8080"
        self.assertEqual(normalize_http_proxy(p), p)
        for value in ("socks5://example.invalid", "http://", "http://x:bad", "x\n"):
            with self.assertRaises(ValueError):
                normalize_http_proxy(value)

    def test_room_status_does_not_depend_on_streams(self):
        self.assertEqual(room_status({"anchor_name": "test", "status": 2}),
                         {"anchor_name": "test", "is_live": True, "title": ""})
        self.assertFalse(room_status(None)["is_live"])
        self.assertFalse(room_status({"status": 4})["is_live"])

    @patch("douyin_recording.inspect_stream")
    def test_selected_exact_url_and_probe_metadata(self, inspect):
        inspect.return_value = ProbeResult("ok", VideoInfo(1080, 1920, "h264", 60))
        result = select_room_stream(fixture(), "local-ffprobe", "OD", "up_then_down",
                                    http_proxy="http://localhost:8080", force_https=True)
        self.assertEqual(result.status, "selected")
        self.assertEqual(result.choice.url, "https://example.invalid/origin.flv?sig=secret")
        inspect.assert_called_once()
        self.assertEqual(inspect.call_args.args, ("local-ffprobe", result.choice.url))
        self.assertEqual(inspect.call_args.kwargs["user_agent"], DOUYIN_USER_AGENT)
        self.assertEqual(inspect.call_args.kwargs["http_proxy"], "http://localhost:8080")
        fields = selection_event_fields("OD", result.choice)
        self.assertEqual(fields["quality_actual_resolution"], 1080)
        self.assertEqual(fields["quality_actual_fps"], 60)
        self.assertEqual(fields["quality_verification"], "ffprobe_preflight")
        self.assertNotIn("secret", json.dumps(fields))

    @patch("douyin_recording.inspect_stream")
    def test_failed_probe_keeps_room_live_and_has_no_choice(self, inspect):
        inspect.return_value = ProbeResult("probe_failed")
        data = fixture()
        result = select_room_stream(data, "local-ffprobe", "OD", "up_then_down")
        self.assertEqual(result.status, "no_candidate")
        self.assertIsNone(result.choice)
        self.assertTrue(room_status(data)["is_live"])

    @patch("douyin_recording.inspect_stream")
    def test_room_disable_cancels_before_probe(self, inspect):
        cancel = RoomProbeCancellation(lambda: True)
        with self.assertRaises(ArchiveCancelled):
            select_room_stream(fixture(), "local-ffprobe", "OD", "up_then_down",
                               cancel_event=cancel)
        inspect.assert_not_called()


class WiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8-sig"))
        cls.functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        cls.worker = cls.functions["start_record"]

    def test_verified_selection_after_push_only_check(self):
        nodes = list(ast.walk(self.worker))
        selector = next(n for n in nodes if isinstance(n, ast.Call)
                        and isinstance(n.func, ast.Name) and n.func.id == "select_room_stream")
        push_only = next(n for n in nodes if isinstance(n, ast.If)
                         and isinstance(n.test, ast.Name) and n.test.id == "disable_record")
        self.assertGreater(selector.lineno, push_only.lineno)
        self.assertIn("cancel_event", [k.arg for k in selector.keywords])

    def test_recording_uses_choice_url_without_legacy_reselection(self):
        branches = [n for n in ast.walk(self.worker) if isinstance(n, ast.If)
                    and isinstance(n.test, ast.Name) and n.test.id == "verified_douyin"]
        selected = next(n for n in branches if any(
            isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
            and child.func.id == "select_room_stream" for child in ast.walk(n)))
        body = ast.Module(body=selected.body, type_ignores=[])
        self.assertIn("real_url = outcome.choice.url", ast.unparse(body))
        self.assertNotIn("select_source_url(", ast.unparse(body))
        self.assertIn("select_source_url(", ast.unparse(ast.Module(body=selected.orelse, type_ignores=[])))

    def test_shared_recording_command_omits_obsolete_input_queue_option(self):
        commands = [
            n.value for n in ast.walk(self.worker)
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.List)
            and any(isinstance(target, ast.Name) and target.id == "ffmpeg_command"
                    for target in n.targets)
        ]
        self.assertEqual(len(commands), 1)
        elements = commands[0].elts
        self.assertIsInstance(elements[0], ast.Name)
        self.assertEqual(elements[0].id, "bundled_ffmpeg_executable")
        literals = [n.value for n in elements if isinstance(n, ast.Constant)]
        self.assertNotIn("-thread_queue_size", literals)
        self.assertIn("-i", literals)
        self.assertIn("-max_muxing_queue_size", literals)

    def test_quality_metadata_forwarded_to_all_ffmpeg_formats(self):
        calls = [n for n in ast.walk(self.worker) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "check_subprocess"]
        self.assertEqual(len(calls), 6)
        for call in calls:
            self.assertIn("quality_details", [k.arg for k in call.keywords])
            self.assertIn("on_natural_recording_end", [k.arg for k in call.keywords])
        func = self.functions["check_subprocess"]
        event = next(n for n in ast.walk(func) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Name) and n.func.id == "emit_runtime_event"
                     and n.args and isinstance(n.args[0], ast.Constant)
                     and n.args[0].value == "recording_started")
        self.assertTrue(any(k.arg is None and "quality_details" in ast.unparse(k.value)
                            for k in event.keywords))

    def test_web_and_app_can_return_unmodified_room_data(self):
        tree = ast.parse((ROOT / "src" / "spider.py").read_text(encoding="utf-8-sig"))
        for name in ("get_douyin_web_stream_data", "get_douyin_app_stream_data"):
            func = next(n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name == name)
            self.assertIn("raw_streams", [a.arg for a in func.args.kwonlyargs])
            self.assertTrue(any(isinstance(n, ast.If) and isinstance(n.test, ast.Name)
                                and n.test.id == "raw_streams"
                                and any(isinstance(c, ast.Return) and isinstance(c.value, ast.Name)
                                        and c.value.id == "room_data" for c in n.body)
                                for n in ast.walk(func)))


if __name__ == "__main__":
    unittest.main()
