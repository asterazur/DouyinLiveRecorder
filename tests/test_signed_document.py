"""Offline publisher signature tests; ephemeral keys, no production secrets."""
import json
import struct
import unittest
from unittest.mock import patch

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

import signed_document as sd

DLR = "asterazur/DouyinLiveRecorder"
UI = "asterazur/DLR_UI"


class SignedDocumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dlr = RSA.generate(3072)
        cls.ui = RSA.generate(3072)
        cls.body = {"build": "test", "text": "汉字 / ä / اردو", "revision": 42,
                    "flags": [True, False, None], "files": {}}
        cls.document = sd.sign_document(cls.body, project=DLR, kind="dlr-core",
                                        private_key=cls.dlr)

    def verify(self, document=None, **kwargs):
        options = {"project": DLR, "kind": "dlr-core",
                   "public_key": self.dlr.public_key()}
        options.update(kwargs)
        return sd.verify_document(self.document if document is None else document,
                                  **options)

    def raw(self, payload):
        signed = sd.MAGIC + struct.pack(">I", len(payload)) + payload
        return signed + pkcs1_15.new(self.dlr).sign(SHA256.new(signed))

    def metadata(self):
        return {"schema": 1, "project": DLR, "kind": "dlr-core",
                "key_id": sd.key_id(self.dlr.public_key()), "body": self.body}

    def test_roundtrip_unicode_and_public_key_only(self):
        self.assertEqual(self.verify(), self.body)
        self.assertEqual(self.verify(public_key=RSA.import_key(
            self.dlr.public_key().export_key("DER"))), self.body)

    def test_ui_catalogue_independent_key(self):
        doc = sd.sign_document(self.body, project=UI, kind="dlr-ui-catalogue",
                               private_key=self.ui)
        self.assertEqual(self.verify(doc, project=UI, kind="dlr-ui-catalogue",
                                     public_key=self.ui.public_key()), self.body)

    def test_wrong_project_key_rejected(self):
        with self.assertRaisesRegex(sd.SignedDocumentError, "signature"):
            self.verify(public_key=self.ui.public_key())

    def test_wrong_project_even_with_valid_signature(self):
        with self.assertRaisesRegex(sd.SignedDocumentError, "metadata"):
            self.verify(project=UI, kind="dlr-ui-catalogue")

    def test_wrong_document_type(self):
        with self.assertRaises(sd.SignedDocumentError):
            self.verify(kind="dlr-ui-catalogue")

    def test_payload_and_signature_tampering(self):
        for index in (sd.HEADER_SIZE, len(self.document) - 1):
            changed = bytearray(self.document)
            changed[index] ^= 1
            with self.subTest(index=index), self.assertRaisesRegex(
                    sd.SignedDocumentError, "signature"):
                self.verify(bytes(changed))

    def test_signature_verified_before_json_parsing(self):
        changed = bytearray(self.document)
        changed[-1] ^= 1
        with patch.object(sd.json, "loads", side_effect=AssertionError("parsed")):
            with self.assertRaisesRegex(sd.SignedDocumentError, "signature"):
                self.verify(bytes(changed))

    def test_bad_magic_length_truncation_and_trailing_data(self):
        for changed in (b"BAD" + self.document[3:],
                        self.document[:7] + b"\x00\x00\x00\x01" + self.document[11:],
                        self.document[:-1], self.document + b"x", b""):
            with self.subTest(length=len(changed)), self.assertRaises(sd.SignedDocumentError):
                self.verify(changed)

    def test_payload_size_limit(self):
        with patch.object(sd, "MAX_PAYLOAD", 1):
            with self.assertRaises(sd.SignedDocumentError):
                self.verify()
            with self.assertRaises(sd.SignedDocumentError):
                sd.sign_document(self.body, project=DLR, kind="dlr-core",
                                 private_key=self.dlr)

    def test_signed_duplicate_members_rejected(self):
        payload = json.dumps(self.metadata()).encode()
        duplicate = payload[:-1] + b', "schema": 1}'
        with self.assertRaisesRegex(sd.SignedDocumentError, "Duplicate"):
            self.verify(self.raw(duplicate))

    def test_signed_invalid_metadata_rejected(self):
        for field, value in (("schema", True), ("schema", 2),
                             ("key_id", "0" * 64), ("body", []),
                             ("kind", "dlr-ui-catalogue"), ("extra", 1)):
            data = self.metadata()
            data[field] = value
            with self.subTest(field=field), self.assertRaises(sd.SignedDocumentError):
                self.verify(self.raw(json.dumps(data).encode()))

    def test_signed_invalid_json_or_utf8(self):
        for payload in (b"\xff", b"{", b'{"a":NaN}', b'{"a":1.5}',
                        b'{"a":9223372036854775808}', b'{"a":"\\ud800"}'):
            with self.subTest(payload=payload), self.assertRaises(sd.SignedDocumentError):
                self.verify(self.raw(payload))

    def test_unsupported_json_values_on_signing(self):
        for value in (1.5, float("nan"), 2**63, "\ud800", {1: "x"}, (1,)):
            with self.subTest(value=repr(value)), self.assertRaises(sd.SignedDocumentError):
                sd.sign_document({"x": value}, project=DLR, kind="dlr-core",
                                 private_key=self.dlr)

    def test_depth_limit(self):
        payload = b"[" * 40 + b"null" + b"]" * 40
        with self.assertRaisesRegex(sd.SignedDocumentError, "nesting"):
            self.verify(self.raw(payload))

    def test_key_requirements(self):
        small = RSA.generate(2048)
        with self.assertRaises(sd.SignedDocumentError):
            self.verify(public_key=small.public_key())
        with self.assertRaises(sd.SignedDocumentError):
            self.verify(public_key=self.dlr)
        with self.assertRaises(sd.SignedDocumentError):
            sd.sign_document(self.body, project=DLR, kind="dlr-core",
                             private_key=self.dlr.public_key())

    def test_key_fingerprint(self):
        import hashlib
        public = self.dlr.public_key()
        self.assertEqual(sd.key_id(public), hashlib.sha256(
            public.export_key("DER")).hexdigest())
        self.assertNotEqual(sd.key_id(public), sd.key_id(self.ui.public_key()))

    def test_exact_bytes_not_reserialized(self):
        payload = json.dumps(self.metadata(), ensure_ascii=True, indent=2).encode()
        self.assertEqual(self.verify(self.raw(payload)), self.body)


if __name__ == "__main__":
    unittest.main()
