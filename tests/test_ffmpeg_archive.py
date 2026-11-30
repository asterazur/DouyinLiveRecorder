"""Offline tests for the independent FFmpeg archive installer.

No real network, downloaded executables, or DLR startup. Windows
publication tests use synthetic PE headers and mocked runtime checks.
"""
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
import zipfile

import ffmpeg_archive as installer

HOST = "example.test"
URL = "https://example.test/ffmpeg.zip"
HOSTS = {HOST}


def pe(*, machine=0x8664, dll=False):
    data = bytearray(90)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    struct.pack_into("<H", data, 68, machine)
    struct.pack_into("<H", data, 86, 2 | (0x2000 if dll else 0))
    struct.pack_into("<H", data, 88, 0x20b)
    return bytes(data)


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Response(io.BytesIO):
    def __init__(self, data, headers=None, status=200):
        super().__init__(data)
        self.status = status
        self.headers = headers or {"Content-Type": "application/zip",
                                   "Content-Length": str(len(data))}


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.archive = self.root / "source.zip"
        self.dest = self.root / "ffmpeg"

    def make_zip(self, entries):
        with zipfile.ZipFile(self.archive, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in entries:
                if isinstance(name, str) and "\\" in name:
                    # ZipInfo normalizes backslashes on Windows at construction.
                    # Force the malicious spelling into the actual archive header.
                    entry = zipfile.ZipInfo(name.replace("\\", "/"))
                    entry.filename = name
                    z.writestr(entry, data)
                else:
                    z.writestr(name, data)
        return digest(self.archive.read_bytes())

    def extract(self, entries):
        self.make_zip(entries)
        root = self.root / "unpacked"
        installer._extract_verified(self.archive, root)
        return root

    def test_flat_layout(self):
        root = self.extract([("ffmpeg.exe", pe()), ("LICENSE", b"test licence")])
        self.assertEqual(installer._layout(root), root)
        installer._check_binaries(root)

    def test_gyan_style_wrapper_bin_preserves_docs_and_tools(self):
        root = self.extract([
            ("build/bin/ffmpeg.exe", pe()), ("build/bin/ffprobe.exe", pe()),
            ("build/LICENSE", b"licence"), ("build/README.txt", b"readme"),
            ("build/doc/manual.html", b"manual"), ("build/presets/test.ffpreset", b"preset"),
        ])
        base = installer._layout(root)
        self.assertEqual(base, root / "build")
        self.assertTrue((base / "ffmpeg.exe").exists())
        self.assertTrue((base / "ffprobe.exe").exists())
        self.assertFalse((base / "bin").exists())
        self.assertEqual((base / "LICENSE").read_bytes(), b"licence")
        self.assertEqual((base / "doc/manual.html").read_bytes(), b"manual")
        self.assertTrue((base / "presets/test.ffpreset").exists())
        installer._check_binaries(base)

    def test_shared_layout_keeps_dlls(self):
        root = self.extract([
            ("build/bin/ffmpeg.exe", pe()), ("build/bin/avcodec-61.dll", pe(dll=True)),
            ("build/bin/avutil-59.dll", pe(dll=True)), ("build/COPYING.GPLv3", b"licence"),
        ])
        base = installer._layout(root)
        self.assertTrue((base / "avcodec-61.dll").exists())
        self.assertTrue((base / "avutil-59.dll").exists())
        installer._check_binaries(base)

    def test_missing_or_empty_licence(self):
        root = self.extract([("ffmpeg/ffmpeg.exe", pe()), ("ffmpeg/LICENSE", b"")])
        with self.assertRaisesRegex(installer.ArchiveError, "licence"):
            installer._layout(root)

    def test_multiple_ffmpeg_executables(self):
        root = self.extract([("ffmpeg.exe", pe()), ("bin/ffmpeg.exe", pe()),
                             ("LICENSE", b"test")])
        with self.assertRaisesRegex(installer.ArchiveError, "exactly one"):
            installer._layout(root)

    def test_bin_collision(self):
        root = self.extract([("build/bin/ffmpeg.exe", pe()),
                             ("build/bin/ffprobe.exe", pe()),
                             ("build/FFPROBE.EXE", pe()), ("build/LICENSE", b"test")])
        with self.assertRaisesRegex(installer.ArchiveError, "collision"):
            installer._layout(root)

    def test_unsafe_entry_names(self):
        for name in ("../escape", "/absolute", "C:/escape", "dir/../escape",
                     "dir//file", "dir/CON.txt", "dir/NUL", "dir/LPT1.txt",
                     "dir/CON .txt", "dir/CONOUT$", "dir/file. ", "dir/file:stream", "dir/PROGRA~1",
                     "dir/a?b", "dir/a\\b"):
            with self.subTest(name=name):
                self.make_zip([(name, b"bad")])
                target = self.root / "unpacked"
                with self.assertRaises(installer.ArchiveError):
                    installer._extract_verified(self.archive, target)
                self.assertFalse(target.exists())

    def test_case_and_directory_conflicts(self):
        for entries in ([("Dir/a", b"a"), ("dir/b", b"b")],
                        [("dir", b"a"), ("dir/b", b"b")],
                        [("A", b"a"), ("a", b"b")]):
            with self.subTest(entries=entries):
                self.make_zip(entries)
                with self.assertRaises(installer.ArchiveError):
                    installer._extract_verified(self.archive, self.root / "unpacked")

    def test_symlink_refused(self):
        entry = zipfile.ZipInfo("link")
        entry.create_system = 3
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.make_zip([(entry, b"target")])
        with self.assertRaisesRegex(installer.ArchiveError, "links"):
            installer._extract_verified(self.archive, self.root / "unpacked")

    def test_expanded_size_and_entry_limits(self):
        self.make_zip([("a", b"12345"), ("b", b"67890")])
        with patch.object(installer, "MAX_EXPANDED", 9):
            with self.assertRaisesRegex(installer.ArchiveError, "Expanded"):
                installer._extract_verified(self.archive, self.root / "unpacked")
        with patch.object(installer, "MAX_ENTRIES", 1):
            with self.assertRaisesRegex(installer.ArchiveError, "entry count"):
                installer._extract_verified(self.archive, self.root / "unpacked")

    def test_non_amd64_and_invalid_pe(self):
        binary = self.root / "bad.exe"
        for data in (b"not PE", pe(machine=0x14c), pe(machine=0xaa64), pe(dll=True)):
            with self.subTest(data=data[:4]):
                binary.write_bytes(data)
                with self.assertRaises(installer.ArchiveError):
                    installer._check_amd64_pe(binary)

    def test_runtime_checks(self):
        outputs = [
            "ffmpeg version test\nconfiguration: --enable-gpl --enable-libx264\n",
            " V....D libx264 test encoder\n",
        ]
        with patch.object(installer.subprocess, "run", side_effect=[
                subprocess.CompletedProcess([], 0, stdout=output) for output in outputs
        ]) as run:
            self.assertEqual(installer._run_checks(self.root), "ffmpeg version test")
            self.assertEqual(run.call_count, 2)
            self.assertEqual(run.call_args_list[0].args[0][0],
                             str(self.root / "ffmpeg.exe"))

    def test_runtime_nonfree_or_missing_encoder_refused(self):
        for version, encoders in (
            ("ffmpeg version test\nconfiguration: --enable-gpl --enable-nonfree\n",
             " V....D libx264 test\n"),
            ("ffmpeg version test\nconfiguration: --enable-gpl\n",
             " V....D libx264rgb test\n"),
            ("ffmpeg version test\nconfiguration: --disable-gpl\n",
             " V....D libx264 test\n"),
        ):
            with self.subTest(version=version, encoders=encoders):
                with patch.object(installer.subprocess, "run", side_effect=[
                    subprocess.CompletedProcess([], 0, stdout=version),
                    subprocess.CompletedProcess([], 0, stdout=encoders),
                ]):
                    with self.assertRaises(installer.ArchiveError):
                        installer._run_checks(self.root)

    def test_copy_sha256_and_byte_limit(self):
        output = self.root / "copy"
        self.assertEqual(installer._copy_and_verify(io.BytesIO(b"abc"),
                                                    output, digest(b"abc")), 3)
        self.assertEqual(output.read_bytes(), b"abc")
        with self.assertRaisesRegex(installer.ArchiveError, "SHA-256 mismatch"):
            installer._copy_and_verify(io.BytesIO(b"abc"), self.root / "bad",
                                       digest(b"def"))
        with patch.object(installer, "MAX_ARCHIVE", 2):
            with self.assertRaisesRegex(installer.ArchiveError, "size"):
                installer._copy_and_verify(io.BytesIO(b"abc"), self.root / "large",
                                           digest(b"abc"))

    def test_https_download_and_truncation(self):
        with patch.object(installer, "build_opener") as factory:
            opener = factory.return_value
            opener.open.return_value = Response(b"abc")
            self.assertEqual(installer._download_verified(
                URL, self.root / "copy", digest(b"abc"), HOSTS), 3)
            opener.open.return_value = Response(b"abc", {"Content-Length": "4"})
            with self.assertRaisesRegex(installer.ArchiveError, "Incomplete"):
                installer._download_verified(URL, self.root / "short", digest(b"abc"), HOSTS)

    def test_https_active_transfer_can_exceed_old_15_minute_limit(self):
        with patch.object(installer, "build_opener") as factory, \
                patch.object(installer.time, "monotonic",
                             side_effect=[0, 0, 901, 902, 903, 904]):
            factory.return_value.open.return_value = Response(b"abc")
            self.assertEqual(installer._download_verified(
                URL, self.root / "slow", digest(b"abc"), HOSTS), 3)

    def test_https_elapsed_limit_still_enforced(self):
        with patch.object(installer, "build_opener") as factory, \
                patch.object(installer.time, "monotonic",
                             side_effect=[0, 0, 3599, 3600]):
            factory.return_value.open.return_value = Response(b"abc")
            with self.assertRaisesRegex(installer.ArchiveError, "time limit"):
                installer._download_verified(
                    URL, self.root / "expired", digest(b"abc"), HOSTS)
            self.assertEqual((self.root / "expired").read_bytes(), b"")

    def test_https_rejects_html_and_untrusted_hosts(self):
        with patch.object(installer, "build_opener") as factory:
            opener = factory.return_value
            opener.open.return_value = Response(b"html", {"Content-Type": "text/html"})
            with self.assertRaisesRegex(installer.ArchiveError, "content type"):
                installer._download_verified(URL, self.root / "html", digest(b"html"), HOSTS)
            opener.reset_mock()
            for url in ("http://example.test/file", "https://example.test.evil/file",
                        "https://user@example.test/file", "https://example.test:444/file"):
                with self.subTest(url=url):
                    with self.assertRaisesRegex(installer.ArchiveError, "Unapproved"):
                        installer._download_verified(url, self.root / "bad", digest(b"abc"), HOSTS)
            opener.open.assert_not_called()

    def test_redirect_allowed_and_preserves_signed_query(self):
        redirect = HTTPError(URL, 302, "Found",
                             {"Location": "https://cdn.example.test/file?synthetic"}, io.BytesIO())
        with patch.object(installer, "build_opener") as factory:
            opener = factory.return_value
            opener.open.side_effect = [redirect, Response(b"abc")]
            installer._download_verified(URL, self.root / "copy", digest(b"abc"),
                                         HOSTS | {"cdn.example.test"})
            self.assertEqual(opener.open.call_count, 2)
            self.assertEqual(opener.open.call_args.args[0].full_url,
                             "https://cdn.example.test/file?synthetic")

    def test_redirect_to_untrusted_host_refused(self):
        redirect = HTTPError(URL, 302, "Found",
                             {"Location": "https://evil.example/file"}, io.BytesIO())
        with patch.object(installer, "build_opener") as factory:
            opener = factory.return_value
            opener.open.side_effect = redirect
            with self.assertRaisesRegex(installer.ArchiveError, "Unapproved"):
                installer._download_verified(URL, self.root / "copy", digest(b"abc"), HOSTS)
            opener.open.assert_called_once()

    def test_existing_destination_never_replaced(self):
        self.dest.mkdir()
        sentinel = self.dest / "existing.txt"
        sentinel.write_text("keep", encoding="utf-8")
        with patch.object(installer, "_run_checks") as run:
            with self.assertRaisesRegex(installer.ArchiveError, "already exists"):
                installer.install_from_archive(self.archive, "a" * 64, self.dest)
            run.assert_not_called()
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")

    def test_invalid_digest_refused_before_io(self):
        with self.assertRaisesRegex(installer.ArchiveError, "SHA-256"):
            installer.install_from_archive(self.archive, "bad", self.dest)
        self.assertFalse(self.dest.exists())

    @unittest.skipUnless(os.name == "nt", "Windows-only publication")
    def test_install_valid_archive_and_preserve_original(self):
        expected = self.make_zip([("build/bin/ffmpeg.exe", pe()),
                                  ("build/LICENSE", b"licence")])
        with patch.object(installer, "_run_checks", return_value="ffmpeg version test"):
            self.assertEqual(installer.install_from_archive(self.archive, expected, self.dest),
                             "ffmpeg version test")
        self.assertTrue((self.dest / "ffmpeg.exe").exists())
        self.assertTrue((self.dest / "LICENSE").exists())
        self.assertEqual(digest(self.archive.read_bytes()), expected)
        self.assertEqual(list(self.root.glob(".ffmpeg-stage-*")), [])

    @unittest.skipUnless(os.name == "nt", "Windows-only publication")
    def test_bad_hash_never_extracted_or_executed(self):
        self.make_zip([("ffmpeg.exe", pe()), ("LICENSE", b"test")])
        with patch.object(installer, "_extract_verified") as extract, \
                patch.object(installer, "_run_checks") as run:
            with self.assertRaisesRegex(installer.ArchiveError, "SHA-256 mismatch"):
                installer.install_from_archive(self.archive, "0" * 64, self.dest)
            extract.assert_not_called()
            run.assert_not_called()
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".ffmpeg-stage-*")), [])

    @unittest.skipUnless(os.name == "nt", "Windows-only publication")
    def test_failed_runtime_check_cleans_stage(self):
        expected = self.make_zip([("ffmpeg.exe", pe()), ("LICENSE", b"test")])
        with patch.object(installer, "_run_checks", side_effect=installer.ArchiveError("test failure")):
            with self.assertRaisesRegex(installer.ArchiveError, "test failure"):
                installer.install_from_archive(self.archive, expected, self.dest)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".ffmpeg-stage-*")), [])

    @unittest.skipUnless(os.name == "nt", "Windows-only publication")
    def test_destination_appears_during_validation(self):
        expected = self.make_zip([("ffmpeg.exe", pe()), ("LICENSE", b"test")])
        def appeared(_base):
            self.dest.mkdir()
            return "ffmpeg version test"
        with patch.object(installer, "_run_checks", side_effect=appeared):
            with self.assertRaisesRegex(installer.ArchiveError, "already exists"):
                installer.install_from_archive(self.archive, expected, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [])
        self.assertEqual(list(self.root.glob(".ffmpeg-stage-*")), [])


if __name__ == "__main__":
    unittest.main()
