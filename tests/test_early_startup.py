"""Lifetime ownership and early control without starting recorder workers."""
import ast
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from early_startup import EarlyStartup, InstallationOwner, StartupError, LOCK_NAME
from shutdown_control import descriptor_path, request_shutdown
from archive_extract import ArchiveCancelled, ArchiveError

PROJECT = Path(__file__).resolve().parents[1]


class StartupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.stop = threading.Event()

    def session(self):
        session = EarlyStartup(self.root, lambda reason: self.stop.set())
        self.addCleanup(session.close)
        return session

    def test_same_root_refused_and_separate_root_allowed(self):
        first = InstallationOwner(self.root).acquire()
        self.addCleanup(first.close)
        with self.assertRaises(StartupError):
            InstallationOwner(self.root / ".").acquire()
        other = self.root / "other"
        other.mkdir()
        second = InstallationOwner(other).acquire()
        self.addCleanup(second.close)
        first.close()
        again = InstallationOwner(self.root).acquire()
        self.addCleanup(again.close)
        self.assertTrue((self.root / LOCK_NAME).is_file())

    def test_standalone_creates_only_the_runtime_lock(self):
        expected = self.root / "maintenance" / ".locks" / "runtime.lock"
        owner = InstallationOwner(self.root).acquire()
        self.addCleanup(owner.close)
        self.assertEqual(set(self.root.rglob("*")), {expected, expected.parent, expected.parent.parent})
        owner.close()
        self.assertEqual(expected.read_bytes(), b"")

    def test_unsafe_parent_rejected_before_control(self):
        for parent in (self.root / "maintenance", self.root / "maintenance" / ".locks"):
            parent.parent.mkdir(exist_ok=True)
            parent.write_bytes(b"keep")
            session = self.session()
            with patch.object(session.control, "start") as start:
                with self.assertRaises(StartupError):
                    session.start()
                start.assert_not_called()
            self.assertEqual(parent.read_bytes(), b"keep")
            self.assertFalse((self.root / "logs").exists())
            parent.unlink()

    def test_preexisting_runtime_reservation_prevents_start(self):
        external = InstallationOwner(self.root).acquire()
        self.addCleanup(external.close)
        session = self.session()
        with patch.object(session.control, "start") as start:
            with self.assertRaises(StartupError):
                session.start()
            start.assert_not_called()
        self.assertFalse((self.root / "logs").exists())
        external.close()
        self.assertIs(session.start(), session)

    def test_process_death_releases_lock(self):
        marker = self.root / "acquired"
        child = subprocess.Popen(
            [sys._base_executable, "-c",
             "import sys,time; from pathlib import Path; "
             "from early_startup import InstallationOwner; "
             "owner=InstallationOwner(sys.argv[1]).acquire(); "
             "Path(sys.argv[2]).touch(); time.sleep(60)",
             str(self.root), str(marker)], cwd=PROJECT)
        try:
            deadline = time.monotonic() + 10
            while not marker.exists() and child.poll() is None and time.monotonic() < deadline:
                time.sleep(.025)
            self.assertTrue(marker.exists(), "Child did not acquire ownership")
            with self.assertRaises(StartupError):
                InstallationOwner(self.root).acquire()
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=10)
        owner = InstallationOwner(self.root).acquire()
        self.addCleanup(owner.close)

    def test_conflict_does_not_replace_owner_descriptor(self):
        first = self.session().start()
        path = Path(descriptor_path(self.root, os.getpid()))
        before = path.read_bytes()
        with self.assertRaises(StartupError):
            self.session().start()
        self.assertEqual(path.read_bytes(), before)
        request_shutdown(self.root, os.getpid())
        self.assertTrue(self.stop.wait(2))
        first.close()
        self.assertFalse(path.exists())

    def test_control_available_during_core_verification(self):
        session = self.session().start()
        def verify(root, identity, *, progress):
            self.assertEqual(root, self.root)
            request_shutdown(root, os.getpid())
            self.assertTrue(self.stop.wait(2))
            progress.check()
        with patch("core_recovery.ensure_core_reference", side_effect=verify):
            with self.assertRaises(ArchiveCancelled):
                session.verify_core({"fixture": True}, stop_event=self.stop)

    def test_core_failure_propagates_and_ownership_retained(self):
        session = self.session().start()
        with patch("core_recovery.ensure_core_reference", side_effect=ArchiveError("mismatch")):
            with self.assertRaisesRegex(ArchiveError, "mismatch"):
                session.verify_core({"fixture": True})
        with self.assertRaises(StartupError):
            InstallationOwner(self.root).acquire()

    def test_core_requires_owner_and_source_does_not_recover(self):
        session = self.session()
        with self.assertRaises(StartupError):
            session.verify_core(None)
        session.start()
        with patch("core_recovery.ensure_core_reference") as verify:
            self.assertIsNone(session.verify_core(None))
            verify.assert_not_called()

    def test_control_start_failure_releases_ownership(self):
        session = self.session()
        with patch.object(session.control, "start", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                session.start()
        owner = InstallationOwner(self.root).acquire()
        self.addCleanup(owner.close)

    def test_descriptor_removed_if_thread_start_fails(self):
        session = self.session()
        with patch("shutdown_control.threading.Thread.start", side_effect=RuntimeError("fixture")):
            with self.assertRaises(RuntimeError):
                session.start()
        self.assertFalse(Path(descriptor_path(self.root, os.getpid())).exists())
        owner = InstallationOwner(self.root).acquire()
        self.addCleanup(owner.close)

    def test_unsafe_lock_directory_refused(self):
        (self.root / LOCK_NAME).mkdir(parents=True)
        with self.assertRaises(StartupError):
            InstallationOwner(self.root).acquire()

    def test_dependency_gate_requires_successful_core(self):
        session = self.session().start()
        with patch("dependency_startup.prepare_dependencies") as prepare:
            with self.assertRaises(StartupError):
                session.prepare_dependencies()
            prepare.assert_not_called()

    def test_dependencies_pass_stop_and_preserve_download_policy(self):
        session = self.session().start()
        session.verify_core(None)
        with patch("dependency_startup.prepare_dependencies", return_value={"ready": True}) as prepare:
            self.assertEqual(session.prepare_dependencies(stop_event=self.stop), {"ready": True})
            self.assertIs(prepare.call_args.kwargs["stop_event"], self.stop)
            self.assertTrue(prepare.call_args.kwargs["preserve_download_on_stop"])
            self.assertIsNone(prepare.call_args.kwargs["extractor"])

    def test_dependency_notifications_forwarded_separately(self):
        session = self.session().start()
        session.verify_core(None)
        removed = lambda component, path: None
        preserved = lambda path: None
        with patch("dependency_startup.prepare_dependencies") as prepare:
            session.prepare_dependencies(on_removed=removed, on_manifest_preserved=preserved)
            self.assertIs(prepare.call_args.kwargs["on_removed"], removed)
            self.assertIs(prepare.call_args.kwargs["on_manifest_preserved"], preserved)

    def test_existing_extractor_selected_not_silently_ignored(self):
        session = self.session().start()
        session.verify_core(None)
        path = self.root / "Tools" / "7zr" / "7zr.exe"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"fixture")
        with patch("dependency_startup.prepare_dependencies") as prepare:
            session.prepare_dependencies()
            self.assertEqual(prepare.call_args.kwargs["extractor"], path)
        path.unlink()
        path.mkdir()
        with patch("dependency_startup.prepare_dependencies") as prepare:
            with self.assertRaises(StartupError):
                session.prepare_dependencies()
            prepare.assert_not_called()

    def test_main_admission_and_core_before_ordinary_imports(self):
        source = (PROJECT / "main.py").read_text(encoding="utf-8-sig")
        tree = ast.parse(source)
        src_import = next(n.lineno for n in tree.body
                          if isinstance(n, ast.ImportFrom) and n.module == "src")
        self.assertLess(source.index('if "--stop"'), source.index("EarlyStartup(application_root()"))
        self.assertLess(source.index('if "--build-identity"'), source.index("EarlyStartup(application_root()"))
        self.assertLess(source.index("EarlyStartup(application_root()"), source.index("_startup.verify_core("))
        self.assertLess(source[:source.index("_startup.verify_core(")].count("\n") + 1, src_import)
        self.assertLess(source.index("_startup.verify_core("), source.index("_startup.prepare_dependencies("))
        self.assertLess(source[:source.index("_startup.prepare_dependencies(")].count("\n") + 1, src_import)
        self.assertEqual(source.count("EarlyStartup(application_root()"), 1)
        self.assertNotIn("_shutdown_control.start()", source)
        self.assertIn('"runtime_dependency_removed"', source)
        self.assertIn('"runtime_dependency_manifest_preserved"', source)
        self.assertNotIn('"runtime_dependency_backup"', source)


if __name__ == "__main__":
    unittest.main()
