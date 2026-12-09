"""Build-identity and isolated committed-source staging regressions."""
import ast
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_identity as bi
from tools import prepare_frozen_source as prep

IDENTITY = {"build_id": "1"*32, "version": "v4.0.7_e002-test",
            "git_revision": "a"*40, "target": "windows-x64"}


class BuildIdentityTests(unittest.TestCase):
    def test_source_has_no_release_identity(self):
        with patch.object(bi.sys, "frozen", False, create=True):
            self.assertIsNone(bi.current_build_identity())

    def test_frozen_missing_identity_rejected(self):
        with patch.object(bi.sys, "frozen", True, create=True), \
                patch.object(bi._frozen_build_identity, "IDENTITY", None):
            with self.assertRaises(bi.BuildIdentityError):
                bi.current_build_identity()

    def test_frozen_identity_copied(self):
        with patch.object(bi.sys, "frozen", True, create=True), \
                patch.object(bi._frozen_build_identity, "IDENTITY", IDENTITY):
            value = bi.current_build_identity()
            self.assertEqual(value, IDENTITY)
            self.assertIsNot(value, IDENTITY)

    def test_frozen_invalid_identity_rejected(self):
        with patch.object(bi.sys, "frozen", True, create=True), \
                patch.object(bi._frozen_build_identity, "IDENTITY",
                             dict(IDENTITY, target="linux-x64")):
            with self.assertRaises(bi.BuildIdentityError):
                bi.current_build_identity()


class StagingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.repo = self.root / "source"
        self.repo.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.git("config", "core.eol", "lf")
        for name in ("main.py", "build_identity.py", "core_integrity.py"):
            (self.repo / name).write_bytes(b"# fixture\n")
        (self.repo / prep.IDENTITY_MODULE).write_bytes(prep.PLACEHOLDER)
        (self.repo / ".gitignore").write_bytes(b"ignored.txt\n")
        self.git("add", ".")
        self.git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "Fixture")

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args],
                                       stderr=subprocess.PIPE)

    def prepare(self):
        return prep.prepare_source(self.repo, self.work, IDENTITY["version"])

    def test_committed_revision_and_embedded_identity_match(self):
        (self.repo / "ignored.txt").write_bytes(b"never copied")
        stage, value = self.prepare()
        self.assertEqual(value["git_revision"], self.git("rev-parse", "HEAD").decode().strip())
        self.assertEqual(json.loads((stage / "build-identity.json").read_bytes()), value)
        module = ast.parse((stage / "source" / prep.IDENTITY_MODULE).read_text(encoding="utf-8"))
        self.assertEqual(ast.literal_eval(module.body[0].value), value)
        self.assertFalse((stage / "source" / "ignored.txt").exists())
        self.assertFalse((stage / "source" / ".git").exists())
        self.assertEqual((self.repo / prep.IDENTITY_MODULE).read_bytes(), prep.PLACEHOLDER)
        self.assertFalse(self.git("status", "--porcelain").strip())

    def test_git_archive_crlf_placeholder_accepted(self):
        self.git("config", "core.autocrlf", "true")
        archive = self.git("archive", "--format=zip", "HEAD")
        with zipfile.ZipFile(io.BytesIO(archive)) as reader:
            self.assertEqual(reader.read(prep.IDENTITY_MODULE),
                             prep.PLACEHOLDER.replace(b"\n", b"\r\n"))
        stage, value = self.prepare()
        module = ast.parse((stage / "source" / prep.IDENTITY_MODULE).read_text(encoding="utf-8"))
        self.assertEqual(ast.literal_eval(module.body[0].value), value)
        self.assertFalse(self.git("status", "--porcelain").strip())

    def test_changed_archive_placeholder_rejected(self):
        archive = self.git("archive", "--format=zip", "HEAD")
        changed = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(archive)) as reader, \
                zipfile.ZipFile(changed, "w") as writer:
            for item in reader.infolist():
                data = reader.read(item)
                if item.filename == prep.IDENTITY_MODULE:
                    data = data.replace(b"IDENTITY = None", b"IDENTITY = True")
                writer.writestr(item, data)
        original_git = prep._git

        def fake_git(root, *args):
            if args[0] == "archive":
                return changed.getvalue()
            return original_git(root, *args)

        with patch.object(prep, "_git", side_effect=fake_git):
            with self.assertRaisesRegex(ValueError, "Staged source identity placeholder differs"):
                self.prepare()

    def test_same_revision_gets_distinct_build_ids(self):
        first, a = self.prepare()
        second, b = self.prepare()
        self.assertNotEqual(first, second)
        self.assertNotEqual(a["build_id"], b["build_id"])
        self.assertEqual(a["git_revision"], b["git_revision"])

    def test_dirty_source_rejected(self):
        (self.repo / "main.py").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "not clean"):
            self.prepare()
        self.assertFalse(list(self.work.iterdir()))

    def test_untracked_source_rejected(self):
        (self.repo / "unexpected.py").write_bytes(b"untracked")
        with self.assertRaisesRegex(ValueError, "not clean"):
            self.prepare()

    def test_staging_inside_checkout_rejected(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            prep.prepare_source(self.repo, self.repo, IDENTITY["version"])

    def test_unrelated_git_preferences_directory_accepted(self):
        marker = self.root / ".git"
        marker.mkdir()
        preferences = marker / "ms-persist.xml"
        data = b"<PendingCommit><CommitComment /></PendingCommit>"
        preferences.write_bytes(data)
        stage, value = self.prepare()
        self.assertTrue((stage / "source" / prep.IDENTITY_MODULE).is_file())
        self.assertEqual(preferences.read_bytes(), data)

    def test_genuine_enclosing_repository_rejected(self):
        subprocess.check_call(["git", "init", "-q", str(self.root)])
        with self.assertRaisesRegex(ValueError, "outside Git working trees"):
            self.prepare()
        self.assertFalse(list(self.work.iterdir()))

    def test_preferences_do_not_hide_enclosing_repository(self):
        subprocess.check_call(["git", "init", "-q", str(self.root)])
        marker = self.work / ".git"
        marker.mkdir()
        (marker / "ms-persist.xml").write_bytes(b"<PendingCommit />")
        with self.assertRaisesRegex(ValueError, "outside Git working trees"):
            self.prepare()
        self.assertEqual(list(self.work.iterdir()), [marker])

    def test_broken_repository_metadata_refused(self):
        marker = self.work / ".git"
        marker.mkdir()
        (marker / "HEAD").write_bytes(b"ref: refs/heads/main\n")
        with self.assertRaisesRegex(ValueError, "Git repository metadata"):
            self.prepare()
        self.assertEqual(list(self.work.iterdir()), [marker])

    def test_invalid_gitfile_refused(self):
        marker = self.work / ".git"
        marker.write_bytes(b"not a gitfile\n")
        with self.assertRaisesRegex(ValueError, "Cannot establish|invalid Git marker"):
            self.prepare()
        self.assertEqual(list(self.work.iterdir()), [marker])

    def test_unexpected_discovery_failure_refused(self):
        result = subprocess.CompletedProcess([], 128, b"", b"fatal: dubious ownership")
        with patch.object(prep.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(ValueError, "Cannot establish"):
                self.prepare()
        self.assertFalse(list(self.work.iterdir()))

    def test_linked_worktree_rejected(self):
        linked = self.root / "linked"
        self.git("worktree", "add", "--detach", str(linked), "HEAD")
        try:
            with self.assertRaisesRegex(ValueError, "outside Git working trees"):
                prep.prepare_source(self.repo, linked, IDENTITY["version"])
            self.assertFalse(list(linked.glob("DLR_Build_*")))
        finally:
            self.git("worktree", "remove", str(linked))

    def test_discovery_ceiling_cannot_hide_repository(self):
        subprocess.check_call(["git", "init", "-q", str(self.root)])
        with patch.dict("os.environ", {"GIT_CEILING_DIRECTORIES": str(self.root)}):
            with self.assertRaisesRegex(ValueError, "outside Git working trees"):
                self.prepare()
        self.assertFalse(list(self.work.iterdir()))

    def test_explicit_repository_override_refused(self):
        with patch.dict("os.environ", {"GIT_DIR": str(self.repo / ".git")}):
            with self.assertRaisesRegex(ValueError, "Unset explicit Git repository override"):
                self.prepare()
        self.assertFalse(list(self.work.iterdir()))

    def test_existing_stage_never_reused(self):
        stage, value = self.prepare()
        with patch.object(prep.uuid, "uuid4", return_value=type("ID", (), {"hex": value["build_id"]})()):
            with self.assertRaises(FileExistsError):
                self.prepare()
        self.assertTrue((stage / "source" / prep.IDENTITY_MODULE).is_file())


if __name__ == "__main__":
    unittest.main()
