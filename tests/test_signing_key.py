"""Release key-management regression tests: disposable keys only."""
import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Crypto.PublicKey import RSA
import signed_document as sd
from tools import generate_signing_key as gen

PASSWORD = "disposable test only - not a real password"


class SigningKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.dlr = cls.root / "dlr-test"
        cls.ui = cls.root / "ui-test"
        cls.metadata = gen.generate_key_pair(cls.dlr, project="dlr",
                                            purpose="test", password=PASSWORD)
        cls.ui_metadata = gen.generate_key_pair(cls.ui, project="dlr-ui",
                                               purpose="test", password=PASSWORD)

    def test_encrypted_pkcs8_and_correct_password(self):
        data = (self.dlr / "private.encrypted.pem").read_bytes()
        self.assertTrue(data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        key = RSA.import_key(data, passphrase=PASSWORD.encode())
        self.assertTrue(key.has_private())
        self.assertEqual(key.size_in_bits(), 3072)
        self.assertEqual(key.e, 65537)

    def test_wrong_and_missing_password_rejected(self):
        data = (self.dlr / "private.encrypted.pem").read_bytes()
        for password in (None, b"wrong"):
            with self.subTest(password=password), self.assertRaises((ValueError, IndexError)):
                RSA.import_key(data, passphrase=password)

    def test_public_exports_match_and_contain_no_private_parameters(self):
        public = RSA.import_key((self.dlr / "public.pem").read_bytes())
        metadata = json.loads((self.dlr / "public.json").read_text(encoding="utf-8"))
        self.assertFalse(public.has_private())
        self.assertEqual(metadata, self.metadata)
        self.assertEqual(metadata["key_id"], sd.key_id(public))
        self.assertEqual(set(metadata), {"schema", "project", "purpose", "key_id",
                         "algorithm", "modulus_b64", "exponent_b64", "created_utc"})
        self.assertEqual(int.from_bytes(base64.b64decode(metadata["modulus_b64"]), "big"), public.n)
        self.assertEqual(int.from_bytes(base64.b64decode(metadata["exponent_b64"]), "big"), public.e)

    def test_project_keys_are_distinct(self):
        self.assertNotEqual(self.metadata["key_id"], self.ui_metadata["key_id"])
        self.assertEqual(self.metadata["project"], gen.PROJECTS["dlr"])
        self.assertEqual(self.ui_metadata["project"], gen.PROJECTS["dlr-ui"])
        self.assertEqual(self.metadata["purpose"], "test")
        self.assertEqual(self.ui_metadata["purpose"], "test")

    def test_recovered_key_signs_for_public_verifier(self):
        private = RSA.import_key((self.dlr / "private.encrypted.pem").read_bytes(),
                                 passphrase=PASSWORD.encode())
        public = RSA.import_key((self.dlr / "public.pem").read_bytes())
        body = {"fixture": True}
        doc = sd.sign_document(body, project=gen.PROJECTS["dlr"],
                               kind="dlr-core", private_key=private)
        self.assertEqual(sd.verify_document(doc, project=gen.PROJECTS["dlr"],
                                           kind="dlr-core", public_key=public), body)

    def test_existing_destination_never_overwritten(self):
        old = {p.name: p.read_bytes() for p in self.dlr.iterdir()}
        with self.assertRaises(FileExistsError):
            gen.generate_key_pair(self.dlr, project="dlr", purpose="test",
                                  password=PASSWORD)
        self.assertEqual(old, {p.name: p.read_bytes() for p in self.dlr.iterdir()})

    def test_git_working_tree_and_checkout_rejected(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            repo = Path(scratch)
            (repo / ".git").mkdir()
            (repo / "sub").mkdir()
            with self.assertRaisesRegex(ValueError, "Git"):
                gen.validate_destination(repo / "sub" / "new")
        with self.assertRaises(ValueError):
            gen.validate_destination(gen.ROOT / "never-created-key-dir")

    def test_missing_parent_rejected(self):
        with self.assertRaises(FileNotFoundError):
            gen.validate_destination(self.root / "missing-parent" / "new")

    def test_invalid_password_and_project_fail_before_generation(self):
        target = self.root / "never-created"
        with patch.object(gen.RSA, "generate", side_effect=AssertionError("generated")):
            for project, purpose, password in (
                    ("dlr", "test", "short"), ("dlr", "test", " " * 30),
                    ("other", "test", PASSWORD), ("dlr", "unknown", PASSWORD)):
                with self.subTest(project=project, purpose=purpose), self.assertRaises(ValueError):
                    gen.generate_key_pair(target, project=project, purpose=purpose, password=password)
        self.assertFalse(target.exists())

    def test_exclusive_file_creation_preserves_existing_bytes(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            path = Path(scratch) / "existing"
            gen._write_new(path, b"original")
            with self.assertRaises(FileExistsError):
                gen._write_new(path, b"replacement")
            self.assertEqual(path.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
