"""Manual enrollment and manifest recovery policies (no network/native probe)."""
import copy
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from archive_extract import ArchiveError, ArchiveCancelled
from dependency_install import InstallProgress
import dependency_integrity as di
import dependency_startup as ds
import dependency_recovery as dr
from node_runtime import NodeRuntime, NodeSelection
from ffmpeg_runtime import FFmpegRuntime, FFmpegSelection


@unittest.skipUnless(os.name == "nt", "Windows startup recovery")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        (self.root / "config").mkdir()
        (self.root / ".dependency-locks").mkdir()
        self.manifest_path = self.root / "config" / di.MANIFEST_NAME
        self.node = self.root / "node"
        self.ffmpeg = self.root / "ffmpeg"
        self.runtime = {
            "node": NodeRuntime(self.node / "node.exe", "v24.22.0"),
            "ffmpeg": FFmpegRuntime(self.ffmpeg / "ffmpeg.exe",
                                    self.ffmpeg / "ffprobe.exe", "9.1"),
        }
        for name, result in (
                ("select_node", NodeSelection(self.runtime["node"], "valid")),
                ("select_ffmpeg", FFmpegSelection(self.runtime["ffmpeg"], "valid"))):
            p = patch.object(ds, name, return_value=result)
            setattr(self, name, p.start())
            self.addCleanup(p.stop)
        for mod in (ds.node_archive, ds.ffmpeg_archive):
            p = patch.object(mod, "install_pinned_dependency",
                             side_effect=AssertionError("unexpected installer"))
            p.start()
            self.addCleanup(p.stop)

    def make_manual(self, name):
        dest = self.root / name
        dest.mkdir()
        (dest / (name + ".exe")).write_bytes(b"fixture")
        (dest / "LICENSE").write_bytes(b"notice")
        if name == "ffmpeg":
            (dest / "ffprobe.exe").write_bytes(b"fixture")
        return dest

    def record(self, name, reference="pinned_archive"):
        return {"version": "test", "source": "fixture",
                "reference": reference, "verified_at": "2026-12-06T00:00:00Z",
                "inventory": di.inventory_tree(self.root / name)}

    def test_explicit_manual_enrollment_and_reuse(self):
        for name in ("node", "ffmpeg"):
            self.make_manual(name)
        order = []
        def approve(assessment):
            order.append(assessment.component)
            if assessment.component == "ffmpeg":
                self.select_ffmpeg.assert_not_called()
            else:
                self.select_node.assert_not_called()
            return True
        self.assertEqual(ds.prepare_dependencies(self.root, authorize_manual=approve),
                         self.runtime)
        self.assertEqual(order, ["ffmpeg", "node"])
        value = di.load_manifest(self.root)
        for name, record in value["components"].items():
            self.assertEqual(record["reference"], "authorized_manual")
            self.assertEqual(record["inventory"], di.inventory_tree(self.root / name))
        self.assertEqual(ds.prepare_dependencies(self.root), self.runtime)

    def test_single_choice_manual_enrolls_both_components(self):
        for name in ("ffmpeg", "node"):
            self.make_manual(name)
        calls = []
        def choose(assessment):
            calls.append(assessment.component)
            return "manual"
        self.assertEqual(ds.prepare_dependencies(self.root, authorize_action=choose), self.runtime)
        self.assertEqual(calls, ["ffmpeg", "node"])

    def test_single_choice_abort_preserves_original(self):
        self.make_manual("ffmpeg")
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_action=lambda _: "abort")
        self.assertTrue(self.ffmpeg.is_dir())
        self.assertIsNone(di.load_manifest(self.root))
        self.select_ffmpeg.assert_not_called()

    def test_single_choice_cannot_manually_rebaseline_marked(self):
        di.begin_publication(self.ffmpeg)
        self.make_manual("ffmpeg")
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_action=lambda _: "manual")
        self.select_ffmpeg.assert_not_called()
        self.assertIsNone(di.load_manifest(self.root))

    def test_conflicting_authorization_modes_refused(self):
        with self.assertRaisesRegex(ArchiveError, "Conflicting"):
            ds.prepare_dependencies(self.root, authorize_action=lambda _: "abort",
                                    authorize_repair=lambda _: True)

    def test_manual_denied_never_executes(self):
        self.make_manual("ffmpeg")
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_manual=lambda _: False)
        self.select_ffmpeg.assert_not_called()
        self.assertIsNone(di.load_manifest(self.root))

    def test_marked_installation_cannot_be_manually_enrolled(self):
        di.begin_publication(self.ffmpeg)
        self.make_manual("ffmpeg")
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_manual=lambda _: self.fail("manual"))
        self.select_ffmpeg.assert_not_called()

    def test_damaged_enrolled_installation_cannot_be_rebaselined(self):
        self.make_manual("ffmpeg")
        value = {"schema": 1, "components": {"ffmpeg": self.record("ffmpeg")}}
        di.save_manifest(self.root, value)
        (self.ffmpeg / "LICENSE").write_bytes(b"changed")
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_manual=lambda _: self.fail("manual"))
        self.assertEqual(di.load_manifest(self.root), value)
        self.select_ffmpeg.assert_not_called()

    def test_manual_probe_failure_does_not_enroll_or_repair(self):
        self.make_manual("ffmpeg")
        self.select_ffmpeg.return_value = FFmpegSelection(None, "invalid", "fixture")
        with self.assertRaisesRegex(ArchiveError, "compatibility"):
            ds.prepare_dependencies(self.root, authorize_manual=lambda _: True,
                                    authorize_repair=lambda _: self.fail("repair"))
        self.assertIsNone(di.load_manifest(self.root))

    def test_change_during_manual_probe_prevents_enrollment(self):
        self.make_manual("ffmpeg")
        def select(*args, **kwargs):
            (self.ffmpeg / "LICENSE").write_bytes(b"change")
            return FFmpegSelection(self.runtime["ffmpeg"], "valid")
        self.select_ffmpeg.side_effect = select
        with self.assertRaisesRegex(ArchiveError, "mismatch"):
            ds.prepare_dependencies(self.root, authorize_manual=lambda _: True)
        self.assertIsNone(di.load_manifest(self.root))

    def test_manual_authorization_state_change_refused(self):
        self.make_manual("ffmpeg")
        def approve(_):
            di.save_manifest(self.root, {"schema": 1, "components": {
                "ffmpeg": self.record("ffmpeg")}})
            return True
        with self.assertRaisesRegex(ArchiveError, "state changed"):
            ds.prepare_dependencies(self.root, authorize_manual=approve)
        # Reassessment may probe the newly enrolled reference, but it does
        # not execute the manual enrollment path or overwrite its baseline.
        self.assertEqual(di.load_manifest(self.root)["components"]["ffmpeg"]["reference"],
                         "pinned_archive")

    def test_cancel_after_manual_authorization_never_executes(self):
        self.make_manual("ffmpeg")
        stop = threading.Event()
        def approve(_):
            stop.set()
            return True
        with self.assertRaises(ArchiveCancelled):
            ds.prepare_dependencies(self.root, stop_event=stop, authorize_manual=approve)
        self.select_ffmpeg.assert_not_called()
        self.assertIsNone(di.load_manifest(self.root))

    def test_invalid_manifest_denial_preserves_exact_bytes(self):
        self.manifest_path.write_bytes(b"bad")
        with self.assertRaises(ArchiveError):
            ds.prepare_dependencies(self.root, authorize_manifest_recovery=lambda _: False)
        self.assertEqual(self.manifest_path.read_bytes(), b"bad")
        self.assertFalse(list(self.manifest_path.parent.glob("DLR_Integrity.invalid-*")))

    def test_invalid_manifest_preserved_no_automatic_rebaseline(self):
        self.make_manual("ffmpeg")
        self.manifest_path.write_bytes(b"bad")
        preserved = []
        removed = []
        with self.assertRaises(ds.DependencyActionRequired):
            ds.prepare_dependencies(self.root, authorize_manifest_recovery=lambda _: True,
                                    on_manifest_preserved=preserved.append,
                                    on_removed=lambda name, path: removed.append((name, path)))
        self.assertEqual(len(preserved), 1)
        self.assertEqual(preserved[0].read_bytes(), b"bad")
        self.assertFalse(removed)
        self.assertIsNone(di.load_manifest(self.root))
        self.select_ffmpeg.assert_not_called()

    def test_changed_invalid_reference_refused(self):
        self.manifest_path.write_bytes(b"bad")
        def approve(_):
            self.manifest_path.write_bytes(b"new")
            return True
        with self.assertRaisesRegex(ArchiveError, "changed"):
            dr.prepare_manifest(self.root, authorize_recovery=approve)
        self.assertEqual(self.manifest_path.read_bytes(), b"new")

    def test_unsafe_manifest_path_never_authorized(self):
        self.manifest_path.mkdir()
        with self.assertRaises(ArchiveError):
            dr.prepare_manifest(self.root, authorize_recovery=lambda _: self.fail("unsafe"))
        self.assertTrue(self.manifest_path.is_dir())

    def test_oversized_reference_preserved_entirely(self):
        data = b"x" * 100
        self.manifest_path.write_bytes(data)
        with patch.object(dr, "MAX_MANIFEST", 32):
            backup = dr.prepare_manifest(self.root, authorize_recovery=lambda _: True)
        self.assertEqual(backup.read_bytes(), data)
        self.assertFalse(self.manifest_path.exists())

    def test_valid_legacy_core_removed_preserving_dependency_records(self):
        self.make_manual("node")
        record = self.record("node")
        old = {"schema": 1, "components": {
            "node": record, "core": self.record("node", "build")}}
        di.save_manifest(self.root, old)
        original = self.manifest_path.read_bytes()
        backup = dr.prepare_manifest(self.root)
        self.assertEqual(backup.read_bytes(), original)
        self.assertEqual(di.load_manifest(self.root), {"schema": 1, "components": {"node": record}})
        self.assertIsNone(dr.prepare_manifest(self.root))

    def test_legacy_core_only_reference_preserved_and_removed(self):
        self.make_manual("node")
        old = {"schema": 1, "components": {"core": self.record("node", "build")}}
        di.save_manifest(self.root, old)
        backup = dr.prepare_manifest(self.root)
        self.assertEqual(di.open_manifest(backup.read_bytes()), old)
        self.assertIsNone(di.load_manifest(self.root))

    def test_build_reference_for_dependency_not_trusted(self):
        self.make_manual("ffmpeg")
        di.save_manifest(self.root, {"schema": 1, "components": {
            "ffmpeg": self.record("ffmpeg", "build")}})
        with self.assertRaisesRegex(ArchiveError, "Unsupported dependency reference"):
            dr.prepare_manifest(self.root)
        with self.assertRaisesRegex(ArchiveError, "Unsupported dependency reference"):
            di.verify_dependency_inventory(self.root, "ffmpeg")
        self.select_ffmpeg.assert_not_called()

    def test_legacy_migration_write_failure_preserves_working_reference(self):
        self.make_manual("node")
        di.save_manifest(self.root, {"schema": 1, "components": {
            "node": self.record("node"), "core": self.record("node", "build")}})
        original = self.manifest_path.read_bytes()
        with patch.object(dr, "save_manifest", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                dr.prepare_manifest(self.root)
        self.assertEqual(self.manifest_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
