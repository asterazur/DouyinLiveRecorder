"""Vault-mode regressions using disposable credentials in temporary storage.

These tests do not assert that a directory is encrypted or mount VeraCrypt.
"""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Crypto.PublicKey import RSA
import signed_document as sd
from tools import generate_signing_key as gen


class SigningVaultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve()
        cls.vault = cls.root / "vault"
        cls.vault.mkdir()
        cls.dlr = cls.vault / "dlr-test"
        cls.ui = cls.vault / "ui-test"
        for project, target in (("dlr", cls.dlr), ("dlr-ui", cls.ui)):
            gen.generate_key_pair(target, project=project, purpose="test",
                                  vault_root=cls.vault)

    def test_independent_generated_passphrases(self):
        passwords = [(p / gen.VAULT_PASSWORD_FILE).read_bytes()
                     for p in (self.dlr, self.ui)]
        for raw in passwords:
            self.assertRegex(raw, rb"\A[A-Za-z0-9_-]{64}\n\Z")
        self.assertNotEqual(*passwords)

    def test_stored_passphrase_recovers_key_and_signs(self):
        for project, directory in (("dlr", self.dlr), ("dlr-ui", self.ui)):
            password = (directory / gen.VAULT_PASSWORD_FILE).read_bytes()[:-1]
            private = RSA.import_key((directory / "private.encrypted.pem").read_bytes(),
                                     passphrase=password)
            public = RSA.import_key((directory / "public.pem").read_bytes())
            identity = gen.PROJECTS[project]
            kind = sd.PROJECT_KINDS[identity]
            body = {"fixture": True}
            signed = sd.sign_document(body, project=identity, kind=kind,
                                      private_key=private)
            self.assertEqual(sd.verify_document(signed, project=identity, kind=kind,
                                               public_key=public), body)

    def test_no_passphrase_in_public_exports(self):
        for directory in (self.dlr, self.ui):
            password = (directory / gen.VAULT_PASSWORD_FILE).read_bytes().strip()
            for filename in ("public.pem", "public.json"):
                self.assertNotIn(password, (directory / filename).read_bytes())
            self.assertEqual(json.loads((directory / "public.json").read_bytes())["purpose"],
                             "test")

    def test_missing_vault_never_falls_back(self):
        with patch.object(gen.RSA, "generate", side_effect=AssertionError("generated")):
            with self.assertRaises(FileNotFoundError):
                gen.generate_key_pair(self.root / "unexpected", project="dlr",
                                      purpose="test", vault_root=self.root / "missing")
        self.assertFalse((self.root / "unexpected").exists())

    def test_outside_and_nested_destinations_refused(self):
        nested = self.vault / "nested"
        nested.mkdir()
        for target in (self.root / "outside", nested / "key"):
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "directly inside"):
                gen.validate_vault_destination(target, self.vault)

    def test_manual_password_and_vault_mode_mutually_exclusive(self):
        with self.assertRaisesRegex(ValueError, "own passphrase"):
            gen.generate_key_pair(self.vault / "invalid", project="dlr",
                                  purpose="test", password="not a real password",
                                  vault_root=self.vault)

    def test_existing_vault_key_preserved(self):
        before = {p.name: p.read_bytes() for p in self.dlr.iterdir()}
        with self.assertRaises(FileExistsError):
            gen.generate_key_pair(self.dlr, project="dlr", purpose="test",
                                  vault_root=self.vault)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.dlr.iterdir()})

    def test_changed_vault_identity_refused_before_writing(self):
        target = self.vault / "changed"
        with patch.object(gen, "validate_vault_destination",
                          side_effect=[(target, (1, 2)), (target, (3, 4))]):
            with self.assertRaisesRegex(ValueError, "vault changed"):
                gen.generate_key_pair(target, project="dlr", purpose="test",
                                      vault_root=self.vault)
        self.assertFalse(target.exists())

    def test_passphrase_write_failure_prevents_private_key_write(self):
        target = self.vault / "incomplete"
        with patch.object(gen, "_write_new", side_effect=OSError("test write failure")) as write:
            with self.assertRaises(OSError):
                gen.generate_key_pair(target, project="dlr", purpose="test",
                                      vault_root=self.vault)
        self.assertEqual(write.call_count, 1)
        self.assertEqual(write.call_args.args[0].name, gen.VAULT_PASSWORD_FILE)
        self.assertFalse((target / "private.encrypted.pem").exists())
        self.assertFalse((target / "public.json").exists())


if __name__ == "__main__":
    unittest.main()
