"""Offline deterministic tests: no actual network or recorder startup."""
import hashlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import dependency_download as d


DATA = b"abcdefghij"
URL = "https://example.test/release/file.7z"
HOSTS = {"example.test", "cdn.example.test"}
ETAG = '"version-1"'


class Response(io.BytesIO):
    def __init__(self, data, *, status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = {"Content-Type": "application/x-7z-compressed",
                        "Content-Length": str(len(data)), "ETag": ETAG}
        if headers is not None:
            self.headers.update(headers)


class Interrupted(Response):
    def __init__(self, data, *, headers=None):
        super().__init__(data, headers=headers)
        self.reads = 0

    def read1(self, n):
        self.reads += 1
        if self.reads > 1:
            raise OSError("synthetic network interruption")
        return super().read1(min(n, 4))


def resume_response(offset=4, **headers):
    return Response(DATA[offset:], status=206, headers={
        "Content-Range": f"bytes {offset}-9/10", **headers})


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cache = Path(self.tmp.name) / "cache"
        self.part = self.cache / "archive.part"
        self.state = self.cache / "download_state.json"
        self.spec = d.DownloadSpec("gyan-test-7z", URL,
                                   hashlib.sha256(DATA).hexdigest(), len(DATA), HOSTS)
        self.opener = patch.object(d, "build_opener").start()
        self.addCleanup(patch.stopall)
        self.open = self.opener.return_value.open
        patch.object(d, "RETRY_DELAY", 0).start()
        patch.object(d, "CHUNK", 4).start()

    def seed(self, *, etag=ETAG):
        self.cache.mkdir(exist_ok=True)
        self.part.write_bytes(DATA[:4])
        self.state.write_text(json.dumps({
            **d._identity(self.spec), "etag": etag,
            "resource": d._resource_id(URL),
        }), encoding="utf-8")

    def run_download(self, **kw):
        return d.download(self.spec, self.cache, **kw)

    def test_fresh_and_verified_cache_reuse(self):
        self.open.return_value = Response(DATA)
        self.assertEqual(self.run_download(), self.part)
        self.assertEqual(self.part.read_bytes(), DATA)
        self.open.reset_mock()
        self.assertEqual(self.run_download(), self.part)
        self.open.assert_not_called()
        state = json.loads(self.state.read_text())
        self.assertNotIn(URL, self.state.read_text())
        self.assertEqual(state["sha256"], self.spec.sha256)

    def test_slow_active_transfer_has_no_overall_deadline(self):
        self.open.return_value = Response(DATA)
        times = iter(range(0, 1000000, 4000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            self.assertEqual(self.run_download().read_bytes(), DATA)

    def test_retry_after_interruption(self):
        self.open.side_effect = [Interrupted(DATA), resume_response()]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        req = self.open.call_args.args[0]
        self.assertEqual(req.get_header("Range"), "bytes=4-")
        self.assertEqual(req.get_header("If-range"), ETAG)

    def test_pause_then_new_operation_resumes(self):
        pause = threading.Event()
        snapshots = []

        def callback(s):
            snapshots.append(s)
            if s["phase"] == "downloading" and s["bytes_processed"] == 4:
                pause.set()

        self.open.return_value = Response(DATA)
        times = iter(range(10000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            with self.assertRaises(d.DownloadPaused):
                self.run_download(progress=d.DownloadProgress(callback, pause_event=pause))
        self.assertEqual(self.part.read_bytes(), DATA[:4])
        self.assertEqual(snapshots[-1]["phase"], "paused")
        self.open.return_value = resume_response()
        self.assertEqual(self.run_download().read_bytes(), DATA)

    def test_resume_speed_excludes_existing_bytes(self):
        self.seed()
        self.open.return_value = resume_response()
        snapshots = []
        times = iter(range(10000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            self.run_download(progress=d.DownloadProgress(snapshots.append))
        reports = [s for s in snapshots if s["phase"] == "downloading"]
        self.assertEqual(reports[0]["bytes_processed"], 4)
        for s in reports[1:]:
            elapsed = s["phase_elapsed_seconds"]
            if elapsed:
                self.assertAlmostEqual(s["bytes_per_second"],
                                       (s["bytes_processed"] - 4) / elapsed)

    def test_server_ignores_range_preserves_partial(self):
        self.seed()
        self.open.return_value = Response(DATA)
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertEqual(self.part.read_bytes(), DATA[:4])
        self.assertEqual(self.open.call_count, 1)

    def test_changed_validator_and_range_preserve_partial(self):
        for headers in ({"ETag": '"changed"'}, {"ETag": 'W/"version-1"'},
                        {"Content-Range": "bytes 3-8/10"},
                        {"Content-Range": "bytes 4-9/11"}):
            with self.subTest(headers=headers):
                self.seed()
                self.open.return_value = resume_response(**headers)
                with self.assertRaises(d.RestartRequired):
                    self.run_download()
                self.assertEqual(self.part.read_bytes(), DATA[:4])

    def test_weak_or_missing_validator_requires_restart(self):
        self.seed(etag=None)
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.open.assert_not_called()
        self.assertEqual(self.part.read_bytes(), DATA[:4])

    def test_explicit_restart(self):
        self.seed(etag=None)
        self.open.return_value = Response(DATA)
        self.assertEqual(self.run_download(restart=True).read_bytes(), DATA)
        self.assertIsNone(self.open.call_args.args[0].get_header("Range"))

    def test_wrong_asset_never_discards_cache(self):
        self.seed()
        spec = d.DownloadSpec("other", URL, self.spec.sha256, self.spec.size, HOSTS)
        with self.assertRaises(d.RestartRequired):
            d.download(spec, self.cache, restart=True)
        self.assertEqual(self.part.read_bytes(), DATA[:4])
        self.open.assert_not_called()

    def test_missing_or_corrupt_metadata(self):
        self.seed()
        for state in (None, "{broken", "[]", '{"schema": 1}'):
            with self.subTest(state=state):
                if state is None:
                    self.state.unlink()
                else:
                    self.state.write_text(state)
                with self.assertRaises(d.RestartRequired):
                    self.run_download()
                self.assertEqual(self.part.read_bytes(), DATA[:4])
        self.open.assert_not_called()

    def test_cancel_discards_matching_partial(self):
        self.seed()
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(d.DownloadCancelled):
            self.run_download(progress=d.DownloadProgress(cancel_event=cancel))
        self.assertFalse(self.part.exists())
        self.assertFalse(self.state.exists())
        self.open.assert_not_called()

    def test_cancel_during_transfer(self):
        cancel = threading.Event()
        self.open.return_value = Response(DATA)
        def callback(s):
            if s["phase"] == "downloading" and s["bytes_processed"] == 4:
                cancel.set()
        times = iter(range(10000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            with self.assertRaises(d.DownloadCancelled):
                self.run_download(progress=d.DownloadProgress(callback, cancel_event=cancel))
        self.assertFalse(self.part.exists())
        self.assertFalse(self.state.exists())

    def test_complete_cache_rehashed_and_mismatch_discarded(self):
        self.seed()
        self.part.write_bytes(b"0" * 10)
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertFalse(self.part.exists())
        self.assertFalse(self.state.exists())
        self.open.assert_not_called()

    def test_digest_failure_never_retries(self):
        self.open.return_value = Response(b"0" * 10)
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertEqual(self.open.call_count, 1)
        self.assertFalse(self.part.exists())

    def test_oversized_body_refused(self):
        self.open.return_value = Response(DATA + b"x", headers={"Content-Length": "10"})
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertFalse(self.part.exists())

    def test_wrong_length_encoding_type(self):
        for headers in ({"Content-Length": "999"}, {"Content-Type": "text/html"},
                        {"Content-Encoding": "gzip"}):
            with self.subTest(headers=headers):
                self.open.return_value = Response(DATA, headers=headers)
                with self.assertRaises(d.DownloadError):
                    self.run_download()
                self.assertFalse(self.part.exists())

    def test_retries_bounded_and_partial_retained(self):
        self.open.side_effect = [Interrupted(DATA)] + [
            URLError("synthetic") for _ in range(d.MAX_ATTEMPTS - 1)]
        with self.assertRaisesRegex(d.DownloadError, "attempts exhausted"):
            self.run_download()
        self.assertEqual(self.open.call_count, d.MAX_ATTEMPTS)
        self.assertEqual(self.part.read_bytes(), DATA[:4])

    def test_early_eof_without_strong_validator(self):
        self.open.return_value = Response(DATA[:4], headers={
            "Content-Length": "10", "ETag": 'W/"weak"'})
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertEqual(self.part.read_bytes(), DATA[:4])
        self.assertEqual(self.open.call_count, 1)

    def test_signed_redirect_query_not_persisted(self):
        target = "https://cdn.example.test/asset?signature=synthetic-secret"
        self.open.side_effect = [
            HTTPError(URL, 302, "Found", {"Location": target}, io.BytesIO()),
            Response(DATA),
        ]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertEqual(self.open.call_args.args[0].full_url, target)
        self.assertNotIn("synthetic-secret", self.state.read_text())

    def test_unapproved_redirect(self):
        self.open.side_effect = HTTPError(URL, 302, "Found",
            {"Location": "https://evil.test/asset"}, io.BytesIO())
        with self.assertRaises(d.DownloadError):
            self.run_download()
        self.assertEqual(self.open.call_count, 1)
        self.assertFalse(self.part.exists())

    def test_effective_redirect_resource_changed(self):
        self.seed()
        self.open.side_effect = [
            HTTPError(URL, 302, "Found",
                      {"Location": "https://cdn.example.test/other"}, io.BytesIO()),
            resume_response(),
        ]
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertEqual(self.part.read_bytes(), DATA[:4])

    def test_range_not_satisfiable(self):
        self.seed()
        self.open.side_effect = HTTPError(URL, 416, "Range", {}, io.BytesIO())
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertEqual(self.part.read_bytes(), DATA[:4])

    def test_cache_lock_refuses_second_writer(self):
        with d._locked(self.cache):
            with self.assertRaises(d.CacheBusy):
                self.run_download()
        self.open.assert_not_called()

    def test_callback_failure_does_not_break_download(self):
        self.open.return_value = Response(DATA)
        def callback(_):
            raise RuntimeError("synthetic callback failure")
        self.assertEqual(self.run_download(progress=d.DownloadProgress(callback)).read_bytes(), DATA)

    def test_bad_specs(self):
        for url in ("http://example.test/file", "https://evil.test/file",
                    "https://user@example.test/file", "https://example.test:444/file"):
            with self.subTest(url=url), self.assertRaises(d.DownloadError):
                d.DownloadSpec("test", url, self.spec.sha256, 10, HOSTS)


if __name__ == "__main__":
    unittest.main()
