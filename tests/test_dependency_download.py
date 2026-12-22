"""Deterministic block-cache and HTTPS protocol tests, without real network."""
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
CDN = "https://cdn.example.test/asset"
HOSTS = {"example.test", "cdn.example.test"}
ETAG = '"version-1"'


class Response(io.BytesIO):
    def __init__(self, data, *, status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = {"Content-Type": "application/x-7z-compressed",
                        "Content-Length": str(len(data)), "ETag": ETAG}
        self.headers.update(headers or {})


class Interrupted(Response):
    def __init__(self, data, *, status=206, headers=None, after=4):
        super().__init__(data, status=status, headers=headers)
        self.after = after

    def read1(self, n):
        if self.tell() >= self.after:
            raise OSError("synthetic network interruption")
        return super().read1(min(n, self.after - self.tell()))


def ranged(first=0, last=9, **headers):
    return Response(DATA[first:last + 1], status=206, headers={
        "Content-Range": f"bytes {first}-{last}/10", **headers})


def redirect(url):
    return HTTPError(URL, 302, "Found", {"Location": url}, io.BytesIO())


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / "maintenance" / ".cache" / "gyan-test-7z"
        self.blocks = self.cache / "blocks"
        self.verified = self.cache / "archive.verified"
        self.state = self.cache / "download_state.json"
        self.spec = d.DownloadSpec("gyan-test-7z", URL,
                                   hashlib.sha256(DATA).hexdigest(), len(DATA), HOSTS)
        self.opener = patch.object(d, "build_opener").start()
        self.addCleanup(patch.stopall)
        self.open = self.opener.return_value.open
        patch.object(d, "RETRY_DELAY", 0).start()
        patch.object(d, "CHUNK", 2).start()
        patch.object(d, "BLOCK_SIZE", 4).start()

    def seed(self, indices=(0,), *, resource=URL):
        self.blocks.mkdir(parents=True, exist_ok=True)
        state = {**d._identity(self.spec), "mode": "persistent",
                 "etag": ETAG, "resource": d._resource_id(resource)}
        self.state.write_text(json.dumps(state), encoding="utf-8")
        for index in indices:
            d._commit_block(self.blocks, self.spec, state, index,
                            DATA[index * 4:(index + 1) * 4])
        return state

    def run_download(self, **kw):
        return d.download(self.spec, self.cache, **kw)

    def assert_range(self, value):
        self.assertEqual(self.open.call_args.args[0].get_header("Range"), value)

    def test_persistent_download_and_offline_cache_reuse(self):
        self.open.side_effect = [ranged(0, 0), ranged()]
        self.assertEqual(self.run_download(), self.verified)
        self.assertEqual(self.verified.read_bytes(), DATA)
        self.assertEqual(len(list(self.blocks.glob("*.block"))), 3)
        self.assert_range("bytes=0-9")
        self.open.reset_mock()
        self.assertEqual(self.run_download(), self.verified)
        self.open.assert_not_called()

    def test_sequential_reuses_full_probe_body(self):
        self.open.return_value = Response(DATA)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertEqual(self.open.call_count, 1)
        self.assertFalse(self.blocks.exists())
        self.assertEqual(json.loads(self.state.read_text())["mode"], "sequential")

    def test_range_without_strong_etag_uses_sequential(self):
        self.open.side_effect = [ranged(0, 0, ETag='W/"weak"'), Response(DATA)]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range(None)
        self.assertFalse(self.blocks.exists())

    def test_probe_invalid_range_not_silently_downgraded(self):
        self.open.return_value = ranged(0, 0, **{"Content-Range": "bytes 0-0/11"})
        with self.assertRaises(d.DownloadError):
            self.run_download()
        self.assertFalse(self.blocks.exists())

    def test_slow_active_transfer_no_overall_deadline(self):
        self.open.side_effect = [ranged(0, 0), ranged()]
        times = iter(range(0, 1000000, 4000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            self.assertEqual(self.run_download().read_bytes(), DATA)

    def test_retry_after_interrupted_block(self):
        self.open.side_effect = [ranged(0, 0),
            Interrupted(DATA, headers={"Content-Range": "bytes 0-9/10"}, after=6),
            ranged(4, 9)]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range("bytes=4-9")
        self.assertEqual(self.open.call_args.args[0].get_header("If-range"), ETAG)

    def test_pause_retains_only_committed_blocks(self):
        pause = threading.Event()
        snapshots = []
        def callback(s):
            snapshots.append(s)
            if s["phase"] == "downloading" and s["bytes_committed"] == 4:
                pause.set()
        self.open.side_effect = [ranged(0, 0), ranged()]
        with self.assertRaises(d.DownloadPaused):
            self.run_download(progress=d.DownloadProgress(callback, pause_event=pause))
        self.assertEqual(len(list(self.blocks.glob("*.block"))), 1)
        self.assertEqual(snapshots[-1]["bytes_committed"], 4)
        self.open.side_effect = None
        self.open.return_value = ranged(4, 9)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range("bytes=4-9")

    def test_sequential_pause_discards_unverified_bytes(self):
        pause = threading.Event()
        def callback(s):
            if s["phase"] == "downloading" and s["bytes_processed"] >= 2:
                pause.set()
        self.open.return_value = Response(DATA)
        times = iter(range(10000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            with self.assertRaises(d.DownloadPaused):
                self.run_download(progress=d.DownloadProgress(callback, pause_event=pause))
        self.assertFalse((self.cache / "archive.tmp").exists())
        self.assertFalse(self.verified.exists())
        self.assertFalse(self.blocks.exists())

    def test_missing_middle_block_only(self):
        self.seed((0, 2))
        self.open.return_value = ranged(4, 7)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range("bytes=4-7")
        self.assertEqual(self.open.call_count, 1)

    def test_corrupted_middle_block_only(self):
        self.seed((0, 1, 2))
        target = self.blocks / "000001.block"
        content = target.read_bytes()
        target.write_bytes(content[:-1] + b"X")
        self.open.return_value = ranged(4, 7)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range("bytes=4-7")

    def test_incomplete_temporary_block_ignored(self):
        self.seed()
        (self.blocks / "000001.tmp").write_bytes(b"partial")
        (self.cache / "archive.tmp").write_bytes(b"interrupted assembly")
        self.open.return_value = ranged(4, 9)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertFalse((self.blocks / "000001.tmp").exists())
        self.assertFalse((self.cache / "archive.tmp").exists())

    def test_recover_missing_metadata(self):
        self.seed((0, 2))
        self.state.unlink()
        self.open.return_value = ranged(4, 7)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range("bytes=4-7")
        self.assertTrue(self.state.exists())

    def test_recover_unreadable_metadata(self):
        self.seed((0, 1, 2))
        self.state.write_text("{broken")
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.open.assert_not_called()

    def test_all_blocks_assemble_without_network(self):
        self.seed((0, 1, 2))
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.open.assert_not_called()

    def test_corrupt_assembled_file_recovered_from_blocks(self):
        self.seed((0, 1, 2))
        self.verified.write_bytes(b"0" * 10)
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.open.assert_not_called()

    def test_range_ignored_preserves_blocks(self):
        self.seed()
        self.open.return_value = Response(DATA)
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertTrue((self.blocks / "000000.block").exists())
        self.assertEqual(self.open.call_count, 1)

    def test_changed_validator_range_preserves_blocks(self):
        for headers in ({"ETag": '"changed"'}, {"ETag": 'W/"version-1"'},
                        {"Content-Range": "bytes 3-8/10"},
                        {"Content-Range": "bytes 4-9/11"}):
            with self.subTest(headers=headers):
                self.seed()
                self.open.return_value = ranged(4, 9, **headers)
                with self.assertRaises(d.RestartRequired):
                    self.run_download()
                self.assertTrue((self.blocks / "000000.block").exists())

    def test_explicit_restart(self):
        self.seed()
        self.open.return_value = Response(DATA)
        self.assertEqual(self.run_download(restart=True).read_bytes(), DATA)
        self.assertFalse(self.blocks.exists())

    def test_wrong_asset_never_discards_cache(self):
        self.seed()
        spec = d.DownloadSpec("other", URL, self.spec.sha256, self.spec.size, HOSTS)
        with self.assertRaises(d.RestartRequired):
            d.download(spec, self.cache.rename(self.cache.parent / spec.source_id), restart=True)
        self.assertTrue((self.cache.parent / "other/blocks/000000.block").exists())
        self.open.assert_not_called()

    def test_wrong_asset_with_missing_metadata_not_discarded(self):
        self.seed()
        self.state.unlink()
        spec = d.DownloadSpec("other", URL, self.spec.sha256, self.spec.size, HOSTS)
        with self.assertRaises(d.RestartRequired):
            d.download(spec, self.cache.rename(self.cache.parent / spec.source_id), restart=True)
        self.assertTrue((self.cache.parent / "other/blocks/000000.block").exists())

    def test_conflicting_block_identities_rejected(self):
        state = self.seed()
        state["etag"] = '"other"'
        d._commit_block(self.blocks, self.spec, state, 1, DATA[4:8])
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertEqual(len(list(self.blocks.glob("*.block"))), 2)

    def test_cancel_discards_matching_cache(self):
        self.seed()
        cancel = threading.Event()
        cancel.set()
        with self.assertRaises(d.DownloadCancelled):
            self.run_download(progress=d.DownloadProgress(cancel_event=cancel))
        self.assertFalse(self.blocks.exists())
        self.assertFalse(self.state.exists())
        self.open.assert_not_called()

    def test_cancel_during_transfer(self):
        cancel = threading.Event()
        def callback(s):
            if s["phase"] == "downloading" and s["bytes_committed"] == 4:
                cancel.set()
        self.open.side_effect = [ranged(0, 0), ranged()]
        with self.assertRaises(d.DownloadCancelled):
            self.run_download(progress=d.DownloadProgress(callback, cancel_event=cancel))
        self.assertFalse(self.blocks.exists())
        self.assertFalse(self.state.exists())

    def test_digest_failure_never_retries(self):
        self.open.return_value = Response(b"0" * 10)
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertEqual(self.open.call_count, 1)
        self.assertFalse(self.verified.exists())

    def test_block_digest_not_publisher_authentication(self):
        state = self.seed((0, 1, 2))
        d._commit_block(self.blocks, self.spec, state, 1, b"0000")
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertFalse(self.blocks.exists())
        self.open.assert_not_called()

    def test_oversized_body_refused(self):
        self.open.return_value = Response(DATA + b"x", headers={"Content-Length": "10"})
        with self.assertRaises(d.IntegrityError):
            self.run_download()
        self.assertFalse(self.verified.exists())

    def test_wrong_length_encoding_type(self):
        for headers in ({"Content-Length": "999"}, {"Content-Type": "text/html"},
                        {"Content-Encoding": "gzip"}):
            with self.subTest(headers=headers):
                self.open.return_value = Response(DATA, headers=headers)
                with self.assertRaises(d.DownloadError):
                    self.run_download()
                self.assertFalse(self.verified.exists())

    def test_retries_bounded_and_blocks_retained(self):
        self.open.side_effect = [ranged(0, 0),
            Interrupted(DATA, headers={"Content-Range": "bytes 0-9/10"})] + [
            URLError("synthetic") for _ in range(d.MAX_ATTEMPTS - 1)]
        with self.assertRaisesRegex(d.DownloadError, "attempts exhausted"):
            self.run_download()
        self.assertEqual(self.open.call_count, d.MAX_ATTEMPTS + 1)
        self.assertTrue((self.blocks / "000000.block").exists())

    def test_sequential_retries_from_zero(self):
        self.open.side_effect = [Interrupted(DATA, status=200), Response(DATA)]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assert_range(None)
        self.assertFalse(self.blocks.exists())

    def test_expired_signed_redirect_refreshed(self):
        self.seed(resource=CDN)
        self.open.side_effect = [
            redirect(CDN + "?signature=old-secret"),
            HTTPError(CDN, 403, "Expired", {}, io.BytesIO()),
            redirect(CDN + "?signature=new-secret"),
            ranged(4, 9)]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        urls = [c.args[0].full_url for c in self.open.call_args_list]
        self.assertEqual(urls, [URL, CDN + "?signature=old-secret",
                                URL, CDN + "?signature=new-secret"])
        self.assertNotIn("secret", self.state.read_text())
        self.assertNotIn(b"secret", (self.blocks / "000000.block").read_bytes())

    def test_changed_effective_resource_preserves_blocks(self):
        self.seed()
        self.open.side_effect = [redirect(CDN), ranged(4, 9)]
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertTrue((self.blocks / "000000.block").exists())

    def test_unapproved_redirect(self):
        self.open.side_effect = redirect("https://evil.test/asset")
        with self.assertRaises(d.DownloadError):
            self.run_download()
        self.assertEqual(self.open.call_count, 1)

    def test_range_not_satisfiable(self):
        self.seed()
        self.open.side_effect = HTTPError(URL, 416, "Range", {}, io.BytesIO())
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertTrue((self.blocks / "000000.block").exists())

    def test_cache_lock_refuses_second_writer(self):
        with d._maintenance_lock(self.root, "download", source_id=self.spec.source_id):
            with self.assertRaises(d.CacheBusy):
                self.run_download()
        self.open.assert_not_called()

    def test_callback_failure_isolated(self):
        self.open.return_value = Response(DATA)
        def callback(_):
            raise RuntimeError("synthetic callback failure")
        self.assertEqual(self.run_download(progress=d.DownloadProgress(callback)).read_bytes(), DATA)

    def test_block_write_failure_retains_previous_blocks(self):
        self.seed()
        self.open.return_value = ranged(4, 9)
        with patch.object(d, "_commit_block", side_effect=OSError("disk full")):
            with self.assertRaises(d.DownloadError):
                self.run_download()
        self.assertTrue((self.blocks / "000000.block").exists())
        self.assertFalse(self.verified.exists())

    def test_bad_specs(self):
        for url in ("http://example.test/file", "https://evil.test/file",
                    "https://user@example.test/file", "https://example.test:444/file"):
            with self.subTest(url=url), self.assertRaises(d.DownloadError):
                d.DownloadSpec("test", url, self.spec.sha256, 10, HOSTS)

    def test_resume_speed_excludes_cached_blocks(self):
        self.seed((0, 2))
        self.open.return_value = ranged(4, 7)
        snapshots = []
        times = iter(range(10000))
        with patch.object(d.time, "monotonic", side_effect=lambda: next(times)):
            self.run_download(progress=d.DownloadProgress(snapshots.append))
        reports = [s for s in snapshots if s["phase"] == "downloading"]
        self.assertEqual(reports[0]["bytes_processed"], 6)
        for s in reports[1:]:
            elapsed = s["phase_elapsed_seconds"]
            if elapsed:
                self.assertAlmostEqual(s["bytes_per_second"],
                                       (s["bytes_processed"] - 6) / elapsed)


    def test_probe_success_full_range_ignored_before_first_block(self):
        self.open.side_effect = [ranged(0, 0), Response(DATA)]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertFalse(self.blocks.exists())
        self.assertEqual(json.loads(self.state.read_text())["mode"], "sequential")
        self.assertEqual(self.open.call_count, 2)

    def test_previous_sequential_cache_reprobes_after_restart(self):
        self.cache.mkdir(parents=True)
        state = {**d._identity(self.spec), "mode": "sequential",
                 "etag": None, "resource": d._resource_id(URL)}
        self.state.write_text(json.dumps(state), encoding="utf-8")
        (self.cache / "archive.tmp").write_bytes(b"interrupted")
        self.open.side_effect = [ranged(0, 0), ranged()]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertEqual(len(list(self.blocks.glob("*.block"))), 3)
        self.assertEqual(self.open.call_args_list[0].args[0].get_header("Range"),
                         "bytes=0-0")

    def test_expired_signed_redirect_with_changed_etag_refused(self):
        self.seed(resource=CDN)
        self.open.side_effect = [
            redirect(CDN + "?signature=old"),
            HTTPError(CDN, 403, "Expired", {}, io.BytesIO()),
            redirect(CDN + "?signature=new"),
            ranged(4, 9, ETag='"changed"')]
        with self.assertRaises(d.RestartRequired):
            self.run_download()
        self.assertTrue((self.blocks / "000000.block").exists())
        self.assertFalse(self.verified.exists())

    def test_probe_timeout_is_retried_not_sequential_downgrade(self):
        self.open.side_effect = [URLError("timeout"), ranged(0, 0), ranged()]
        self.assertEqual(self.run_download().read_bytes(), DATA)
        self.assertEqual(len(list(self.blocks.glob("*.block"))), 3)
        self.assertEqual(self.open.call_args_list[1].args[0].get_header("Range"),
                         "bytes=0-0")


if __name__ == "__main__":
    unittest.main()
