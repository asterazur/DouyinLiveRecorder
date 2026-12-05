"""Disposable-key release-side signing tests. No production key access."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Crypto.PublicKey import RSA
import core_integrity as core
import official_signing as official
import signed_document as sd
from tools import sign_core_release as release
from tools import generate_signing_key as gen

IDENTITY = {"build_id": "1"*32, "version": "fixture",
            "git_revision": "a"*40, "target": "windows-x64"}


class CoreReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.vault = Path(temp.name).resolve()
        cls.keydir = cls.vault / "fixture"
        # Deliberately test metadata marked production with a DISPOSABLE key;
        # production authority is replaced only in the unit-test process.
        gen.generate_key_pair(cls.keydir, project="dlr", purpose="production",
                              vault_root=cls.vault)
        cls.key = RSA.import_key((cls.keydir / "private.encrypted.pem").read_bytes(),
                                passphrase=(cls.keydir / "passphrase.txt").read_bytes()[:-1])
        cls.other = RSA.generate(3072)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.root = self.work / "distribution"
        self.root.mkdir()
        (self.root / "config").mkdir()
        (self.root / "_internal").mkdir()
        (self.root / core.EXECUTABLE).write_bytes(b"fixture executable")
        (self.root / "_internal" / "fixture.dll").write_bytes(b"fixture dll")
        self.candidate = self.work / "candidate.json"
        self.approved = release.create_candidate(self.root, IDENTITY, self.candidate)
        self.body = release.approved_body(self.candidate, self.approved)
        self.output = self.root / "config" / core.CORE_DOCUMENT
        pin = patch.object(official, "official_public_key", return_value=self.key.public_key())
        pin.start()
        self.addCleanup(pin.stop)

    def test_candidate_exact_fingerprint_and_body(self):
        self.assertEqual(self.approved, hashlib.sha256(self.candidate.read_bytes()).hexdigest())
        self.assertEqual(self.body, core.build_core_body(self.root, IDENTITY))
        self.assertFalse(self.output.exists())

    def test_candidate_never_overwritten(self):
        original = self.candidate.read_bytes()
        with self.assertRaises(FileExistsError):
            release.create_candidate(self.root, IDENTITY, self.candidate)
        self.assertEqual(self.candidate.read_bytes(), original)

    def test_candidate_inside_distribution_refused(self):
        with self.assertRaisesRegex(ValueError, "outside distribution"):
            release.create_candidate(self.root, IDENTITY, self.root / "approval.json")

    def test_changed_candidate_refused(self):
        self.candidate.write_bytes(self.candidate.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "fingerprint differs"):
            release.approved_body(self.candidate, self.approved)

    def test_invalid_approval_digest_refused(self):
        with self.assertRaises(ValueError):
            release.approved_body(self.candidate, "not-a-hash")

    def test_load_disposable_pinned_vault_key(self):
        self.assertEqual(release.load_vault_key(self.vault, self.keydir), self.key)

    def test_real_pin_rejects_disposable_vault_key(self):
        with patch.object(official, "official_public_key", return_value=self.other.public_key()):
            with self.assertRaisesRegex(ValueError, "metadata"):
                release.load_vault_key(self.vault, self.keydir)

    def test_wrong_vault_root_rejected(self):
        with self.assertRaisesRegex(ValueError, "directly inside"):
            release.load_vault_key(self.work, self.keydir)

    def test_wrong_private_key_rejected_before_signing(self):
        with patch.object(sd, "sign_document", side_effect=AssertionError("signed")):
            with self.assertRaisesRegex(ValueError, "non-official"):
                release.sign_candidate(self.root, self.body, self.other)
        self.assertFalse(self.output.exists())

    def test_changed_distribution_rejected_before_signing(self):
        (self.root / "_internal" / "fixture.dll").write_bytes(b"changed dll")
        with patch.object(sd, "sign_document", side_effect=AssertionError("signed")):
            with self.assertRaisesRegex(core.CoreIntegrityError, "differs"):
                release.sign_candidate(self.root, self.body, self.key)
        self.assertFalse(self.output.exists())

    def test_signed_document_roundtrip(self):
        output, fingerprint = release.sign_candidate(self.root, self.body, self.key)
        self.assertEqual(output, self.output)
        self.assertEqual(fingerprint, hashlib.sha256(output.read_bytes()).hexdigest())
        self.assertEqual(core.verify_core(self.root, output.read_bytes(), IDENTITY), self.body)

    def test_existing_core_document_preserved(self):
        self.output.write_bytes(b"existing")
        with patch.object(sd, "sign_document", side_effect=AssertionError("signed")):
            with self.assertRaises(FileExistsError):
                release.sign_candidate(self.root, self.body, self.key)
        self.assertEqual(self.output.read_bytes(), b"existing")

    def test_publication_race_never_replaces_existing_file(self):
        def race(source, destination):
            Path(destination).write_bytes(b"other writer")
            raise FileExistsError("race")
        operation = "rename" if release.os.name == "nt" else "link"
        with patch.object(release.os, operation, side_effect=race):
            with self.assertRaises(FileExistsError):
                release._publish_new(self.output, b"candidate")
        self.assertEqual(self.output.read_bytes(), b"other writer")
        self.assertFalse(list(self.output.parent.glob(".core-signing-*.tmp")))

    def test_missing_config_refused(self):
        self.output.parent.rmdir()
        with self.assertRaises(OSError):
            release.sign_candidate(self.root, self.body, self.key)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
