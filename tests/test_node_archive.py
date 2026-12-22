"""Offline Node installer and runtime probe regression tests."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

import dependency_download as dl
import dependency_install as inst
import node_archive as node
from archive_extract import ArchiveError, ArchiveCancelled
from dependency_sources import DependencySource
from dependency_process import run_owned_native
from dependency_integrity import load_manifest, verify_dependency_inventory
from test_ffmpeg_archive import pe


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dest = self.root / "node"
        self.archive = self.root / "source.zip"
        self.files = {"node.exe": pe(), "LICENSE": b"license",
                      "README.md": b"readme",
                      "node_modules/npm/LICENSE": b"npm license"}
        with zipfile.ZipFile(self.archive, "w") as z:
            for name, data in self.files.items():
                z.writestr(node.WRAPPER + "/" + name, data)
        data = self.archive.read_bytes()
        spec = dl.DownloadSpec("node-test", "https://example.test/node.zip",
                               hashlib.sha256(data).hexdigest(), len(data),
                               frozenset({"example.test"}))
        self.source = DependencySource("node", "24.22.0", "zip", spec)

    def fixture(self):
        return patch.multiple(
            node, NODE_SOURCE=self.source, NODE_SIZE=len(pe()),
            NODE_SHA256=hashlib.sha256(pe()).hexdigest(),
            LICENSE_SIZE=len(self.files["LICENSE"]),
            ENTRY_COUNT=len(self.files), FILE_COUNT=len(self.files),
            DIR_COUNT=0, EXPANDED_SIZE=sum(map(len, self.files.values())))

    def make_layout(self):
        unpacked = self.root / "unpacked"
        base = unpacked / node.WRAPPER
        for name, data in self.files.items():
            path = base / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        return unpacked, base

    def test_inventory_mismatch(self):
        with self.assertRaisesRegex(ArchiveError, "inventory"):
            node._extract(self.archive, self.root / "new", None)

    def test_layout_and_notices(self):
        unpacked, base = self.make_layout()
        with self.fixture():
            self.assertEqual(node._layout(unpacked), base)
            (base / "node_modules/npm/LICENSE").unlink()
            with self.assertRaisesRegex(ArchiveError, "notice"):
                node._layout(unpacked)

    def test_distribution_readback_complete(self):
        _, base = self.make_layout()
        node._verify_distribution(self.archive, base)

    def test_distribution_readback_missing(self):
        _, base = self.make_layout()
        (base / "README.md").unlink()
        with self.assertRaisesRegex(ArchiveError, "inventory"):
            node._verify_distribution(self.archive, base)

    def test_distribution_readback_truncated(self):
        _, base = self.make_layout()
        (base / "README.md").write_bytes(b"")
        with self.assertRaisesRegex(ArchiveError, "size"):
            node._verify_distribution(self.archive, base)

    def test_distribution_readback_corrupt_same_size(self):
        _, base = self.make_layout()
        (base / "README.md").write_bytes(b"wrong!")
        with self.assertRaisesRegex(ArchiveError, "CRC"):
            node._verify_distribution(self.archive, base)

    def test_distribution_readback_extra(self):
        _, base = self.make_layout()
        (base / "unexpected").write_bytes(b"extra")
        with self.assertRaisesRegex(ArchiveError, "Unexpected"):
            node._verify_distribution(self.archive, base)

    def test_distribution_readback_late_cancel(self):
        _, base = self.make_layout()
        cancel = threading.Event()
        cancel.set()
        progress = inst.InstallProgress(cancel_event=cancel)
        with self.assertRaises(ArchiveCancelled):
            node._verify_distribution(self.archive, base, progress)
        node._verify_distribution(self.archive, base, progress, published=True)

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_missing_staged_file_refuses_publication(self):
        original = node._extract
        def damaged(archive, root, progress):
            original(archive, root, progress)
            (root / node.WRAPPER / "node_modules/npm/extra.js").unlink()
        # README and the required notices must remain intact so the
        # independent distribution verification, not _layout, fails.
        with zipfile.ZipFile(self.archive, "a") as z:
            z.writestr(node.WRAPPER + "/node_modules/npm/extra.js", b"extra")
        self.files["node_modules/npm/extra.js"] = b"extra"
        data = self.archive.read_bytes()
        self.source = DependencySource("node", "24.22.0", "zip",
            dl.DownloadSpec("node-test", "https://example.test/node.zip",
                            hashlib.sha256(data).hexdigest(), len(data),
                            frozenset({"example.test"})))
        with self.fixture(), patch.object(node, "_extract", side_effect=damaged), \
                patch.object(node, "_run_checks") as run:
            with self.assertRaisesRegex(ArchiveError, "inventory"):
                node.install_pinned_archive(self.archive, self.dest)
            run.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".node-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_postpublication_failure_retains_cache_and_destination(self):
        cache_root = self.root / "maintenance" / ".cache"
        cache = cache_root / self.source.download.source_id
        cache.mkdir(parents=True)
        spec = self.source.download
        state = dict(dl._identity(spec), mode="persistent", etag='"test"',
                     resource="a" * 64)
        (cache / "download_state.json").write_text(json.dumps(state), encoding="utf-8")
        (cache / "archive.verified").write_bytes(self.archive.read_bytes())
        events = []
        def report(event):
            events.append(event["phase"])
            if event["phase"] == "verifying_publication":
                (self.dest / "README.md").unlink(missing_ok=True)
        with self.fixture(), patch.object(node, "_run_checks", return_value="v24.22.0"), \
                patch.object(dl, "_open_response", side_effect=AssertionError("network")):
            with self.assertRaisesRegex(ArchiveError, "destination requires"):
                node.install_pinned_dependency(cache_root, self.dest,
                    install_progress=inst.InstallProgress(report))
        self.assertTrue(self.dest.is_dir())
        self.assertTrue((cache / "archive.verified").is_file())
        self.assertNotIn("completed", events)
        self.assertTrue(inst.publication_pending(self.dest))
        self.assertFalse(list(self.root.glob(".node-stage-*")))
        with inst._destination_lock(self.dest), dl._maintenance_lock(self.root, "download", source_id=spec.source_id):
            pass

    def test_probe_environment_not_inherited(self):
        with patch.dict(os.environ, {"NODE_OPTIONS": "--require bad",
                                    "NODE_PATH": "bad", "PATH": "bad",
                                    "TEST_SECRET": "bad"}, clear=True):
            env = node._probe_env()
            self.assertFalse(set(env) & {"NODE_OPTIONS", "NODE_PATH", "TEST_SECRET"})
            self.assertNotEqual(env.get("PATH"), "bad")
            self.assertEqual(os.environ["NODE_OPTIONS"], "--require bad")

    def test_runtime_checks_exact_args(self):
        _, base = self.make_layout()
        with patch.object(node, "run_owned_native", side_effect=[
                b"v24.22.0\r\n",
                b'{"version":"v24.22.0","platform":"win32","arch":"x64","value":42}'
        ]) as run:
            self.assertEqual(node._run_checks(base, None), "v24.22.0")
        self.assertEqual(run.call_args_list[0].args[0], [str(base / "node.exe"), "--version"])
        self.assertEqual(run.call_args_list[1].args[0], [str(base / "node.exe"), "-e", node.JS_PROBE])

    def test_wrong_version_refused(self):
        with patch.object(node, "run_owned_native", return_value=b"v24.22.1") as run:
            with self.assertRaisesRegex(ArchiveError, "version"):
                node._run_checks(self.root, None)
            run.assert_called_once()

    def test_bad_javascript_result_refused(self):
        for data in (b"not json", b'{"value":41}',
                     b'{"version":"v24.22.0","platform":"linux","arch":"x64","value":42}'):
            with self.subTest(data=data), patch.object(
                    node, "run_owned_native", side_effect=[b"v24.22.0", data]):
                with self.assertRaises(ArchiveError):
                    node._run_checks(self.root, None)

    def test_native_runner_environment_and_stderr(self):
        args = [sys._base_executable, "-u", "-c",
                "import os; print(os.environ['TEST_VALUE'])"]
        env = dict(os.environ, TEST_VALUE="controlled")
        self.assertEqual(run_owned_native(args, self.root, None, timeout=5,
                         env=env).strip(), b"controlled")
        args[-1] = "import sys; print('bad',file=sys.stderr)"
        with self.assertRaises(ArchiveError):
            run_owned_native(args, self.root, None, timeout=5)

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_local_install_preserves_distribution_and_source(self):
        before = self.archive.read_bytes()
        with self.fixture(), patch.object(node, "_run_checks", return_value="v24.22.0"):
            self.assertEqual(node.install_pinned_archive(self.archive, self.dest),
                             "v24.22.0")
        self.assertEqual(self.archive.read_bytes(), before)
        for name, data in self.files.items():
            self.assertEqual((self.dest / name).read_bytes(), data)
        self.assertFalse(list(self.root.glob(".node-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_pinned_install_enrolls_complete_inventory(self):
        (self.root / "config").mkdir()
        with self.fixture(), patch.object(node, "_run_checks", return_value="v24.22.0"):
            node.install_pinned_archive(self.archive, self.dest, enroll_manifest=True)
        record = verify_dependency_inventory(self.root, "node")
        self.assertEqual(set(record["inventory"]["files"]), set(self.files))
        self.assertEqual(record["source"], self.source.download.source_id)
        self.assertFalse(inst.publication_pending(self.dest))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_enrollment_failure_leaves_node_marked(self):
        (self.root / "config").mkdir()
        with self.fixture(), patch.object(node, "_run_checks", return_value="v24.22.0"), \
                patch.object(node, "enroll_pinned_component",
                             side_effect=ArchiveError("manifest test failure")):
            with self.assertRaisesRegex(ArchiveError, "manifest test failure"):
                node.install_pinned_archive(self.archive, self.dest, enroll_manifest=True)
        self.assertTrue(inst.publication_pending(self.dest))
        self.assertTrue(self.dest.is_dir())
        self.assertIsNone(load_manifest(self.root))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_bad_hash_before_extraction(self):
        with self.fixture(), patch.object(node, "_extract") as extract:
            data = self.archive.read_bytes()
            self.archive.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            with self.assertRaisesRegex(ArchiveError, "SHA-256"):
                node.install_pinned_archive(self.archive, self.dest)
            extract.assert_not_called()
        self.assertFalse(self.dest.exists())

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_fingerprint_mismatch_before_runtime(self):
        with self.fixture(), patch.object(node, "NODE_SHA256", "0" * 64), \
                patch.object(node, "_run_checks") as run:
            with self.assertRaisesRegex(ArchiveError, "SHA-256"):
                node.install_pinned_archive(self.archive, self.dest)
            run.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".node-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_runtime_failure_never_publishes(self):
        with self.fixture(), patch.object(node, "_run_checks",
                                          side_effect=ArchiveError("probe failed")):
            with self.assertRaisesRegex(ArchiveError, "probe failed"):
                node.install_pinned_archive(self.archive, self.dest)
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".node-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_cancel_before_publication(self):
        cancel = threading.Event()
        def report(event):
            if event["phase"] == "publishing":
                cancel.set()
        with self.fixture(), patch.object(node, "_run_checks", return_value="v24.22.0"):
            with self.assertRaises(ArchiveCancelled):
                node.install_pinned_archive(self.archive, self.dest,
                    progress=inst.InstallProgress(report, cancel))
        self.assertFalse(self.dest.exists())
        self.assertFalse(list(self.root.glob(".node-stage-*")))

    @unittest.skipUnless(os.name == "nt", "Windows publication")
    def test_existing_destination_untouched(self):
        self.dest.mkdir()
        marker = self.dest / "keep"
        marker.write_bytes(b"keep")
        with self.fixture(), patch.object(node, "_run_checks") as run:
            with self.assertRaisesRegex(ArchiveError, "already exists"):
                node.install_pinned_archive(self.archive, self.dest)
            run.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"keep")

    def test_coordinated_dispatch(self):
        with patch.object(node, "install_cached", return_value="coordinated") as run:
            self.assertEqual(node.install_pinned_dependency(self.root, self.dest),
                             "coordinated")
        self.assertEqual(run.call_args.args[:3],
                         (node.NODE_SOURCE.download, self.root, self.dest))


if __name__ == "__main__":
    unittest.main()
