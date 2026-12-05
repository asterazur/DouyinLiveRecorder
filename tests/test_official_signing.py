"""Pinned DLR public authority tests; no production signing operations."""
import unittest
from unittest.mock import patch

from Crypto.PublicKey import RSA
import signed_document as sd
import official_signing as official


class OfficialSigningTests(unittest.TestCase):
    def test_pinned_public_key_identity(self):
        key = official.official_public_key()
        self.assertFalse(key.has_private())
        self.assertEqual(key.size_in_bits(), 3072)
        self.assertEqual(key.e, 65537)
        self.assertEqual(sd.key_id(key),
                         "24001343ea2648c4b9cc73efad1f47c5e8b1a12cd4e20e2d86379128f1cab132")

    def test_fingerprint_mismatch_fails_closed(self):
        with patch.object(official, "KEY_ID", "0" * 64):
            with self.assertRaisesRegex(sd.SignedDocumentError, "fingerprint"):
                official.official_public_key()

    def test_invalid_embedded_parameters_fail_closed(self):
        with patch.object(official, "MODULUS_B64", "!"):
            with self.assertRaises(sd.SignedDocumentError):
                official.official_public_key()

    def test_core_verifier_uses_pinned_project_type_and_key(self):
        with patch.object(sd, "verify_document", return_value={"fixture": True}) as verify:
            self.assertEqual(official.authenticate_core_document(b"fixture"), {"fixture": True})
        args, kwargs = verify.call_args
        self.assertEqual(args, (b"fixture",))
        self.assertEqual(kwargs["project"], "asterazur/DouyinLiveRecorder")
        self.assertEqual(kwargs["kind"], "dlr-core")
        self.assertEqual(sd.key_id(kwargs["public_key"]), official.KEY_ID)

    def test_unofficial_signature_rejected(self):
        disposable = RSA.generate(3072)
        document = sd.sign_document({"fixture": True}, project=official.PROJECT,
                                    kind=official.KIND, private_key=disposable)
        with self.assertRaisesRegex(sd.SignedDocumentError, "signature"):
            official.authenticate_core_document(document)


if __name__ == "__main__":
    unittest.main()
