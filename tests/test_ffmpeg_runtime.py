"""Offline local-pair selection and bounded media probe regression tests."""
import ast
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_install import InstallProgress
import ffmpeg_runtime as fr
from test_ffmpeg_archive import pe

ROOT = Path(__file__).resolve().parents[1]


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.local = self.root / "ffmpeg"
        self.ffmpeg = self.local / "ffmpeg.exe"
        self.ffprobe = self.local / "ffprobe.exe"
        self.sample = b"\x47" + b"\x00" * 187
        self.media = {"streams": [
            {"codec_type": "video", "codec_name": "h264", "width": 64,
             "height": 64, "nb_read_packets": "5"},
            {"codec_type": "audio", "codec_name": "aac", "nb_read_packets": "20"}]}

    def make_pair(self):
        self.local.mkdir()
        self.ffmpeg.write_bytes(pe())
        self.ffprobe.write_bytes(pe())

    def outputs(self):
        return [b"ffmpeg version 9.1-essentials_build-www.gyan.dev\n",
                b"ffprobe version 9.1-essentials_build-www.gyan.dev\n",
                b" V....D libx264 H264\n A..... aac AAC\n A....D libmp3lame MP3\n",
                self.sample, json.dumps(self.media).encode()]

    def test_roundtrip_probe_explicit_paths_and_bounded_pipe(self):
        self.make_pair()
        with patch.object(fr, "run_owned_native", side_effect=self.outputs()) as run:
            self.assertEqual(fr._probe(self.ffmpeg, self.ffprobe),
                             "9.1-essentials_build-www.gyan.dev")
        calls = run.call_args_list
        self.assertEqual([c.args[0][0] for c in calls],
                         [str(self.ffmpeg), str(self.ffprobe), str(self.ffmpeg),
                          str(self.ffmpeg), str(self.ffprobe)])
        self.assertEqual(calls[-1].kwargs["input_data"], self.sample)
        self.assertIn("pipe:0", calls[-1].args[0])
        for call in calls:
            self.assertEqual(call.kwargs["timeout"], 15)
            self.assertEqual(call.kwargs["limit"], 1024 * 1024)

    def test_bad_probe_pe_prevents_both_executions(self):
        self.make_pair()
        self.ffprobe.write_bytes(b"bad")
        with patch.object(fr, "run_owned_native") as run:
            with self.assertRaises(ArchiveError):
                fr._probe(self.ffmpeg, self.ffprobe)
            run.assert_not_called()

    def test_mismatched_version_refused(self):
        self.make_pair()
        with patch.object(fr, "run_owned_native", side_effect=[
                b"ffmpeg version 9.1", b"ffprobe version 9.0"]):
            with self.assertRaisesRegex(ArchiveError, "versions differ"):
                fr._probe(self.ffmpeg, self.ffprobe)

    def test_required_encoders(self):
        self.make_pair()
        for name in (b"libx264", b"aac", b"libmp3lame"):
            outputs = self.outputs()
            outputs[2] = outputs[2].replace(name, b"other")
            with patch.object(fr, "run_owned_native", side_effect=outputs):
                with self.assertRaisesRegex(ArchiveError, "encoder missing"):
                    fr._probe(self.ffmpeg, self.ffprobe)

    def test_invalid_media_rejected(self):
        self.make_pair()
        outputs = self.outputs()
        outputs[3] = b"bad"
        with patch.object(fr, "run_owned_native", side_effect=outputs):
            with self.assertRaisesRegex(ArchiveError, "not MPEG-TS"):
                fr._probe(self.ffmpeg, self.ffprobe)

    def test_invalid_probe_metadata_rejected(self):
        self.make_pair()
        for raw in (b"bad", b'{"streams":[]}', b'{"streams":null}'):
            outputs = self.outputs()
            outputs[4] = raw
            with patch.object(fr, "run_owned_native", side_effect=outputs):
                with self.assertRaisesRegex(ArchiveError, "test media"):
                    fr._probe(self.ffmpeg, self.ffprobe)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_local_pair_only_and_environment_unchanged(self):
        self.make_pair()
        before = dict(os.environ)
        with patch.object(fr, "_probe", return_value="9.1") as probe:
            result = fr.select_ffmpeg(self.root)
        self.assertEqual(result, fr.FFmpegSelection(
            fr.FFmpegRuntime(self.ffmpeg, self.ffprobe, "9.1"), "valid"))
        probe.assert_called_once_with(self.ffmpeg, self.ffprobe, None)
        self.assertEqual(dict(os.environ), before)

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_missing_local_ignores_path(self):
        other = self.root / "system"
        other.mkdir()
        for exe in ("ffmpeg.exe", "ffprobe.exe"):
            (other / exe).write_bytes(pe())
        with patch.dict(os.environ, {"PATH": str(other)}), patch.object(fr, "_probe") as probe:
            self.assertEqual(fr.select_ffmpeg(self.root).local_status, "missing")
            probe.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_partial_pair_preserved(self):
        self.local.mkdir()
        self.ffmpeg.write_bytes(pe())
        with patch.object(fr, "_probe") as probe:
            result = fr.select_ffmpeg(self.root)
            self.assertEqual(result.local_status, "invalid")
            self.assertIsNone(result.runtime)
            probe.assert_not_called()
        self.assertEqual(self.ffmpeg.read_bytes(), pe())

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_non_plain_paths_refused(self):
        self.make_pair()
        with patch.object(fr, "_plain_local", return_value=False), patch.object(fr, "_probe") as probe:
            self.assertEqual(fr.select_ffmpeg(self.root).local_status, "invalid")
            probe.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_probe_failure_reports_invalid_without_modification(self):
        self.make_pair()
        with patch.object(fr, "_probe", side_effect=ArchiveError("test failure")):
            result = fr.select_ffmpeg(self.root)
        self.assertEqual(result, fr.FFmpegSelection(None, "invalid", "test failure"))
        self.assertEqual(self.ffmpeg.read_bytes(), pe())
        self.assertEqual(self.ffprobe.read_bytes(), pe())

    @unittest.skipUnless(os.name == "nt", "Windows discovery")
    def test_cancel_during_probe_propagates(self):
        self.make_pair()
        with patch.object(fr, "_probe", side_effect=ArchiveCancelled("stop")):
            with self.assertRaises(ArchiveCancelled):
                fr.select_ffmpeg(self.root)

    def test_pre_cancel(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ArchiveCancelled):
            fr.select_ffmpeg(self.root, progress=InstallProgress(cancel_event=stop))


class WiringTests(unittest.TestCase):
    def test_windows_startup_assigns_both_validated_paths(self):
        tree = ast.parse((ROOT / "main.py").read_text(encoding="utf-8-sig"))
        func = next(n for n in tree.body if isinstance(n, ast.FunctionDef)
                    and n.name == "check_ffmpeg_existence")
        guard = next(n for n in func.body if isinstance(n, ast.If))
        self.assertEqual(ast.unparse(guard.test), "os_type == 'nt'")
        body = ast.unparse(guard)
        self.assertIn("select_ffmpeg(", body)
        self.assertIn("bundled_ffmpeg_executable = str(selection.runtime.ffmpeg)", body)
        self.assertIn("bundled_ffprobe_executable = str(selection.runtime.ffprobe)", body)
        self.assertNotIn("check_ffmpeg()", body)
        self.assertNotIn("subprocess.run(", body)

    def test_legacy_windows_installer_has_no_download(self):
        tree = ast.parse((ROOT / "ffmpeg_install.py").read_text(encoding="utf-8-sig"))
        funcs = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("get_lanzou_download_link", funcs)
        self.assertNotIn("unzip_file", funcs)
        func = funcs["install_ffmpeg_windows"]
        self.assertTrue(any(isinstance(n, ast.Return) and isinstance(n.value, ast.Constant)
                            and n.value.value is False for n in ast.walk(func)))


if __name__ == "__main__":
    unittest.main()
