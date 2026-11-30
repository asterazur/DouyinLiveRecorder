"""Common archive-path and ZIP extraction interface regression checks."""
from pathlib import Path
import tempfile
import unittest
import zipfile

import archive_extract as common
import ffmpeg_archive as ffmpeg


class CommonArchiveTests(unittest.TestCase):
    def test_ffmpeg_exception_compatibility(self):
        self.assertIs(ffmpeg.ArchiveError, common.ArchiveError)
        self.assertIs(ffmpeg.ArchiveCancelled, common.ArchiveCancelled)
        self.assertTrue(issubclass(common.ArchiveCancelled, common.ArchiveError))

    def test_directory_spelling(self):
        self.assertEqual(common.entry_parts("wrapper/dir", directory=True),
                         ["wrapper", "dir"])
        self.assertEqual(common.entry_parts("wrapper/dir/", directory=True),
                         ["wrapper", "dir"])
        self.assertEqual(common.entry_parts("wrapper/file.txt"),
                         ["wrapper", "file.txt"])

    def test_unsafe_common_paths(self):
        for name in ("", "/", "../file", "dir/../file", "C:/file",
                     "dir//file", "dir/CON .txt", "dir/NUL", "dir/a~1",
                     "dir/a:stream", "dir/file.", "dir/file ",
                     "dir/\\file", "dir/\x00file", "dir/\u00e4"):
            with self.subTest(name=name):
                with self.assertRaises(common.ArchiveError):
                    common.entry_parts(name)
        for name in ("dir//", "dir/../", "/"):
            with self.subTest(name=name):
                with self.assertRaises(common.ArchiveError):
                    common.entry_parts(name, directory=True)

    def test_generic_zip_without_dependency_specific_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "source.zip"
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("wrapper/empty/", b"")
                z.writestr("wrapper/docs/notice.txt", b"notice")
                z.writestr("wrapper/runtime.bin", b"runtime")
            output = root / "unpacked"
            common.extract_zip(archive, output, max_entries=3, max_expanded=13, chunk=2)
            self.assertTrue((output / "wrapper/empty").is_dir())
            self.assertEqual((output / "wrapper/docs/notice.txt").read_bytes(), b"notice")
            self.assertEqual((output / "wrapper/runtime.bin").read_bytes(), b"runtime")

    def test_generic_preflight_rejects_limit_before_creation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "source.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("a", b"123")
                z.writestr("b", b"456")
            for limits in ({"max_entries": 1}, {"max_expanded": 5}):
                with self.subTest(limits=limits):
                    output = root / "unpacked"
                    with self.assertRaises(common.ArchiveError):
                        common.extract_zip(archive, output, **limits)
                    self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
