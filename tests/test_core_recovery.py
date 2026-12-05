"""Offline recovery policy and mocked HTTPS transport regressions."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, MagicMock

from Crypto.PublicKey import RSA
import core_integrity as core
import core_recovery as recovery
import official_signing as official
import signed_document as sd
from archive_extract import ArchiveError

IDENTITY = {"build_id": "1"*32, "version": "fixture",
            "git_revision": "a"*40, "target": "windows-x64"}


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = RSA.generate(3072)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "_internal").mkdir()
        (self.root / "_internal" / "test.dll").write_bytes(b"fixture")
        (self.root / core.EXECUTABLE).write_bytes(b"fixture executable")
        self.body = core.build_core_body(self.root, IDENTITY)
        self.document = self.sign(self.body)
        self.path = self.root / "config" / core.CORE_DOCUMENT
        pin = patch.object(official, "official_public_key", return_value=self.key.public_key())
        pin.start()
        self.addCleanup(pin.stop)

    def sign(self, body):
        return sd.sign_document(body, project=official.PROJECT, kind=official.KIND,
                                private_key=self.key)

    def fetch(self, identity, *, progress):
        self.assertEqual(identity, IDENTITY)
        return self.document

    def run_recovery(self, fetch=None):
        return recovery.ensure_core_reference(self.root, IDENTITY,
            fetch=self.fetch if fetch is None else fetch)

    def local(self, data):
        self.path.parent.mkdir(exist_ok=True)
        self.path.write_bytes(data)

    def test_missing_config_and_reference_recovered(self):
        result = self.run_recovery()
        self.assertTrue(result["recovered"])
        self.assertIsNone(result["preserved"])
        self.assertEqual(self.path.read_bytes(), self.document)
        self.assertEqual(result["body"], self.body)

    def test_valid_local_offline(self):
        self.local(self.document)
        result = self.run_recovery(lambda *a, **k: self.fail("network"))
        self.assertFalse(result["recovered"])

    def test_valid_local_core_mismatch_never_fetches(self):
        self.local(self.document)
        (self.root / "_internal" / "test.dll").write_bytes(b"changed")
        with self.assertRaisesRegex(core.CoreIntegrityError, "mismatch"):
            self.run_recovery(lambda *a, **k: self.fail("network"))
        self.assertEqual(self.path.read_bytes(), self.document)

    def test_invalid_local_preserved_exactly(self):
        self.local(b"damaged")
        result = self.run_recovery()
        self.assertEqual(result["preserved"].read_bytes(), b"damaged")
        self.assertEqual(self.path.read_bytes(), self.document)

    def test_wrong_local_build_recovered(self):
        wrong = dict(self.body, build=dict(IDENTITY, build_id="2"*32))
        original = self.sign(wrong)
        self.local(original)
        self.assertEqual(self.run_recovery()["preserved"].read_bytes(), original)

    def test_bad_download_preserves_original(self):
        self.local(b"damaged")
        with self.assertRaises(ArchiveError):
            self.run_recovery(lambda *a, **k: b"bad")
        self.assertEqual(self.path.read_bytes(), b"damaged")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_wrong_download_build_refused(self):
        wrong = self.sign(dict(self.body, build=dict(IDENTITY, build_id="2"*32)))
        with self.assertRaisesRegex(core.CoreIntegrityError, "different build"):
            self.run_recovery(lambda *a, **k: wrong)
        self.assertFalse(self.path.exists())

    def test_download_cannot_rebaseline_changed_core(self):
        self.local(b"damaged")
        (self.root / "_internal" / "test.dll").write_bytes(b"changed")
        with self.assertRaisesRegex(core.CoreIntegrityError, "mismatch"):
            self.run_recovery()
        self.assertEqual(self.path.read_bytes(), b"damaged")

    def test_oversized_local_preserved(self):
        self.local(b"x" * 2048)
        with patch.object(sd, "MAX_DOCUMENT", 2000):
            self.assertLess(len(self.document), 2000)
            result = self.run_recovery()
        self.assertEqual(result["preserved"].read_bytes(), b"x" * 2048)

    def test_unsafe_local_directory_refused(self):
        self.path.mkdir(parents=True)
        with self.assertRaises(ArchiveError):
            self.run_recovery(lambda *a, **k: self.fail("network"))

    def test_network_failure_preserves_local(self):
        self.local(b"damaged")
        def unavailable(*a, **k):
            raise core.CoreIntegrityError("offline")
        with self.assertRaisesRegex(core.CoreIntegrityError, "offline"):
            self.run_recovery(unavailable)
        self.assertEqual(self.path.read_bytes(), b"damaged")

    def test_publication_failure_retains_evidence(self):
        self.local(b"damaged")
        with patch.object(recovery, "_write_atomic", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                self.run_recovery()
        backups = list(self.path.parent.glob("DLR_CoreIntegrity.invalid-*/DLR_CoreIntegrity.dat"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), b"damaged")
        self.assertEqual(self.run_recovery()["body"], self.body)

    def test_local_change_during_fetch_refused(self):
        self.local(b"damaged")
        def changed(*a, **k):
            self.path.write_bytes(b"changed")
            return self.document
        with self.assertRaisesRegex(core.CoreIntegrityError, "changed during"):
            self.run_recovery(changed)
        self.assertEqual(self.path.read_bytes(), b"changed")


class TransportTests(unittest.TestCase):
    def response(self, status=200, headers=None, blocks=(b"fixture",)):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status_code = status
        response.headers = {} if headers is None else headers
        response.iter_content.return_value = iter(blocks)
        return response

    def download(self, *responses):
        session = MagicMock()
        session.__enter__.return_value = session
        session.get.side_effect = responses
        with patch.object(recovery.requests, "Session", return_value=session):
            return recovery.download_reference(IDENTITY), session

    def test_exact_build_url_and_direct_https(self):
        data, session = self.download(self.response(headers={"Content-Length":"7"}))
        self.assertEqual(data, b"fixture")
        self.assertFalse(session.trust_env)
        self.assertEqual(session.get.call_args.args[0],
            "https://github.com/asterazur/DouyinLiveRecorder/releases/download/"
            "dlr-core-" + "1"*32 + "/DLR_CoreIntegrity.dat")
        self.assertFalse(session.get.call_args.kwargs["allow_redirects"])

    def test_allowed_asset_redirect(self):
        data, session = self.download(
            self.response(302, {"Location":"https://release-assets.githubusercontent.com/example"}),
            self.response())
        self.assertEqual(data, b"fixture")
        self.assertEqual(session.get.call_count, 2)

    def test_untrusted_or_http_redirect_refused(self):
        for url in ("http://github.com/x", "https://evil.invalid/x",
                    "https://github.com@evil.invalid/x"):
            with self.subTest(url=url), self.assertRaisesRegex(core.CoreIntegrityError, "Unsafe"):
                self.download(self.response(302, {"Location":url}))

    def test_declared_oversize_refused(self):
        with self.assertRaisesRegex(core.CoreIntegrityError, "too large"):
            self.download(self.response(headers={"Content-Length":str(sd.MAX_DOCUMENT+1)}))

    def test_streamed_oversize_refused(self):
        with patch.object(sd, "MAX_DOCUMENT", 8):
            with self.assertRaisesRegex(core.CoreIntegrityError, "too large"):
                self.download(self.response(blocks=(b"12345", b"67890")))

    def test_truncated_response_refused(self):
        with self.assertRaisesRegex(core.CoreIntegrityError, "Incomplete"):
            self.download(self.response(headers={"Content-Length":"8"}))

    def test_http_failure_refused(self):
        with self.assertRaisesRegex(core.CoreIntegrityError, "404"):
            self.download(self.response(404))

    def test_redirect_limit(self):
        responses = [self.response(302, {"Location":"https://github.com/x"})
                     for _ in range(recovery.MAX_REDIRECTS+1)]
        with self.assertRaisesRegex(core.CoreIntegrityError, "redirect limit"):
            self.download(*responses)


if __name__ == "__main__":
    unittest.main()
