"""Synthetic frozen-layout and publisher-reference regressions."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Crypto.PublicKey import RSA
import core_integrity as core
import official_signing as official
import signed_document as sd
from archive_extract import ArchiveError

IDENTITY = {"build_id": "1" * 32, "version": "Alpha-test",
            "git_revision": "a" * 40, "target": "windows-x64"}


class CoreIntegrityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = RSA.generate(3072)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / core.EXECUTABLE).write_bytes(b"fixture executable")
        internal = self.root / "_internal"
        internal.mkdir()
        (internal / "python.dll").write_bytes(b"fixture library")
        (internal / "empty").mkdir()
        (self.root / "Tools").mkdir()
        (self.root / "Tools" / "7zr.exe").write_bytes(b"fixture extractor")
        (self.root / "LICENSE.DouyinLiveRecorder").write_bytes(b"fixture license")
        self.body = core.build_core_body(self.root, IDENTITY)
        self.document = self.sign(self.body)
        pin = patch.object(official, "official_public_key", return_value=self.key.public_key())
        pin.start()
        self.addCleanup(pin.stop)

    def sign(self, body):
        return sd.sign_document(body, project=official.PROJECT, kind=official.KIND,
                                private_key=self.key)

    def verify(self, document=None, identity=IDENTITY):
        return core.verify_core(self.root, self.document if document is None else document,
                                identity)

    def test_signed_core_roundtrip(self):
        self.assertEqual(self.verify(), self.body)
        self.assertIn("_internal/empty", self.body["inventory"]["directories"])

    def test_mutable_and_independent_components_excluded(self):
        for name in ("config", "DLR_UI", "node", "ffmpeg", "logs", "downloads",
                     "backup_config", ".dependency-cache"):
            folder = self.root / name
            folder.mkdir()
            (folder / "changed.dll").write_bytes(b"not DLR core")
        (self.root / "config" / "DLR_Integrity.dat").write_bytes(b"local")
        self.assertEqual(self.verify(), self.body)

    def test_same_size_core_change_refused(self):
        (self.root / "_internal" / "python.dll").write_bytes(b"fixture librarY")
        with self.assertRaises(core.CoreIntegrityError) as err:
            self.verify()
        self.assertEqual(err.exception.differences["changed_files"], ["_internal/python.dll"])

    def test_missing_executable_refused(self):
        (self.root / core.EXECUTABLE).unlink()
        with self.assertRaises(core.CoreIntegrityError) as err:
            self.verify()
        self.assertEqual(err.exception.differences["missing_files"], [core.EXECUTABLE])

    def test_extra_internal_file_refused(self):
        (self.root / "_internal" / "extra.dll").write_bytes(b"extra")
        with self.assertRaises(core.CoreIntegrityError) as err:
            self.verify()
        self.assertEqual(err.exception.differences["extra_files"], ["_internal/extra.dll"])

    def test_extra_internal_directory_refused(self):
        (self.root / "_internal" / "extra").mkdir()
        with self.assertRaises(core.CoreIntegrityError) as err:
            self.verify()
        self.assertEqual(err.exception.differences["extra_directories"], ["_internal/extra"])

    def test_tools_change_refused(self):
        (self.root / "Tools" / "7zr.exe").unlink()
        with self.assertRaises(core.CoreIntegrityError) as err:
            self.verify()
        self.assertEqual(err.exception.differences["missing_files"], ["Tools/7zr.exe"])

    def test_optional_tools_absent_allowed_but_later_addition_refused(self):
        (self.root / "Tools" / "7zr.exe").unlink()
        (self.root / "Tools").rmdir()
        document = self.sign(core.build_core_body(self.root, IDENTITY))
        self.verify(document)
        (self.root / "Tools").mkdir()
        with self.assertRaises(core.CoreIntegrityError):
            self.verify(document)

    def test_root_dll_injection_refused(self):
        (self.root / "injected.DLL").write_bytes(b"unexpected")
        with self.assertRaisesRegex(core.CoreIntegrityError, "Unexpected root code"):
            self.verify()

    def test_distributed_license_change_refused(self):
        (self.root / "LICENSE.DouyinLiveRecorder").write_bytes(b"changed")
        with self.assertRaises(core.CoreIntegrityError):
            self.verify()

    def test_wrong_build_refused_before_inventory(self):
        other = dict(IDENTITY, build_id="2" * 32)
        with patch.object(core, "snapshot_core", side_effect=AssertionError("read files")):
            with self.assertRaisesRegex(core.CoreIntegrityError, "different build"):
                self.verify(identity=other)

    def test_tampered_signature_refused_before_inventory(self):
        changed = bytearray(self.document)
        changed[-1] ^= 1
        with patch.object(core, "snapshot_core", side_effect=AssertionError("read files")):
            with self.assertRaisesRegex(core.CoreIntegrityError, "authentication"):
                self.verify(bytes(changed))

    def test_signed_out_of_scope_paths_refused(self):
        body = copy.deepcopy(self.body)
        body["inventory"]["directories"].append("config")
        body["inventory"]["files"]["config/config.ini"] = {"size": 0, "sha256": "0"*64}
        with patch.object(core, "snapshot_core", side_effect=AssertionError("read files")):
            with self.assertRaisesRegex(core.CoreIntegrityError, "outside"):
                self.verify(self.sign(body))

    def test_signed_missing_required_scope_refused(self):
        body = copy.deepcopy(self.body)
        del body["inventory"]["files"][core.EXECUTABLE]
        with self.assertRaisesRegex(core.CoreIntegrityError, "Required"):
            self.verify(self.sign(body))

    def test_invalid_build_identity_refused(self):
        for field, value in (("build_id", "0"*32), ("git_revision", "not-a-commit"),
                             ("version", "\n"), ("target", "linux-x64")):
            with self.subTest(field=field), self.assertRaises(core.CoreIntegrityError):
                core.build_core_body(self.root, dict(IDENTITY, **{field: value}))

    def test_relocated_core_verifies(self):
        other = self.root / "relocated"
        other.mkdir()
        for path in list(self.root.iterdir()):
            if path != other:
                path.rename(other / path.name)
        self.assertEqual(core.verify_core(other, self.document, IDENTITY), self.body)

    def test_empty_internal_tree_not_a_release_inventory(self):
        (self.root / "_internal" / "python.dll").unlink()
        with self.assertRaisesRegex(core.CoreIntegrityError, "contains no files"):
            core.build_core_body(self.root, IDENTITY)


if __name__ == "__main__":
    unittest.main()
