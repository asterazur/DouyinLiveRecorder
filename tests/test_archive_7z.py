"""Offline listing tests using sanitized records from the actual SDK output.

Only the archive path and entry timestamps are synthetic. Entry names,
sizes, packed sizes, CRCs and block numbers match the reviewed listing.
"""
import unittest

from archive_extract import ArchiveError
from archive_7z import parse_listing, BANNER, WRAPPER, METHODS

ARCHIVE = r"C:\test\archive.verified"
ROWS = r"""
|0|0||
bin|0|0||
doc|0|0||
presets|0|0||
doc\bootstrap.min.css|109483|628119|16E72EE5|0
doc\community.html|13505||E50AA0BF|0
doc\default.css|2494||0C410C3C|0
doc\developer.html|65770||20319DA7|0
doc\drawvg-reference.html|147341||140E58BB|0
doc\faq.html|63714||1480AA92|0
doc\fate.html|18768||E70B997B|0
doc\ffmpeg-all.html|3224525||07AEB7FD|0
doc\ffmpeg-bitstream-filters.html|76435||B5F21A81|0
doc\ffmpeg-codecs.html|403895||138C813C|0
doc\ffmpeg-devices.html|114015||EF6538D6|0
doc\ffmpeg-filters.html|1730368||CEFE196F|0
doc\ffmpeg-formats.html|348374||59537714|0
doc\ffmpeg-protocols.html|135480||627F72E0|0
doc\ffmpeg-resampler.html|13818||8509E37A|0
doc\ffmpeg-scaler.html|12981||DDB79513|0
doc\ffmpeg-utils.html|55775||DD2A0075|0
doc\ffmpeg.html|222726||6BE4870A|0
doc\ffplay-all.html|2459520||24770F52|0
doc\ffplay.html|43483||2853EAFD|0
doc\ffprobe-all.html|2475191||13915E1F|0
doc\ffprobe.html|59074||D3646744|0
doc\general.html|133869||BB7D0992|0
doc\git-howto.html|27737||7537C6E0|0
doc\libavcodec.html|3147||B1AF4A4B|0
doc\libavdevice.html|3026||D8113BB8|0
doc\libavfilter.html|3092||0D8BB8EB|0
doc\libavformat.html|3122||ED91F96D|0
doc\libavutil.html|3621||FD209F1F|0
doc\libswresample.html|4005||AE1E9067|0
doc\libswscale.html|3621||5A1974A7|0
doc\mailing-list-faq.html|31209||A57D3E59|0
doc\nut.html|11279||EE133CE2|0
doc\platform.html|18861||5A2721FD|0
doc\style.min.css|6523||F3EF32AC|0
LICENSE|35147||6677F57C|0
presets\libvpx-1080p.ffpreset|227||8FC7CD96|0
presets\libvpx-1080p50_60.ffpreset|227||DFD2E7D0|0
presets\libvpx-360p.ffpreset|219||9DCE392C|0
presets\libvpx-720p.ffpreset|227||6519ED86|0
presets\libvpx-720p50_60.ffpreset|227||350CC7C0|0
README.txt|43002||D1FB0ADB|0
bin\ffmpeg.exe|110590976|36041851|7DD8F91B|1
bin\ffplay.exe|112080896||2B3952B1|1
bin\ffprobe.exe|110374912||C89B2EEB|1
""".strip()


def fixture():
    header = (
        f"\n{BANNER}\n\nScanning the drive for archives:\n"
        f"1 file, 36671021 bytes (35 MiB)\n\nListing archive: {ARCHIVE}\n\n--\n"
        f"Path = {ARCHIVE}\nType = 7z\nPhysical Size = 36671021\n"
        "Headers Size = 1051\nMethod = LZMA:224m BCJ2\nSolid = +\nBlocks = 2\n\n----------\n"
    )
    records = []
    for row in ROWS.splitlines():
        relative, size, packed, crc, block = row.split("|")
        path = WRAPPER + ("\\" + relative if relative else "")
        method = METHODS[int(block)] if block else ""
        records.append(
            f"Path = {path}\nSize = {size}\nPacked Size = {packed}\n"
            f"Modified = 2026-11-20 06:01:31.6715035\n"
            f"Attributes = {'A' if block else 'D'}\nCRC = {crc}\n"
            f"Encrypted = -\nMethod = {method}\nBlock = {block}"
        )
    return header + "\n\n".join(records) + "\n\n"


class SevenZipListingTests(unittest.TestCase):
    def parse(self, text):
        return parse_listing(text.encode("utf-8"), ARCHIVE)

    def test_reference_inventory(self):
        entries = self.parse(fixture())
        self.assertEqual(len(entries), 49)
        self.assertEqual(sum(e.directory for e in entries), 4)
        self.assertEqual(sum(e.size for e in entries), 345175907)
        self.assertEqual(entries[-1].parts, (WRAPPER, "bin", "ffprobe.exe"))
        self.assertEqual(entries[-1].crc32, "C89B2EEB")
        self.assertEqual(entries[-1].block, 1)

    def test_windows_line_endings_and_trimmed_empty_fields(self):
        text = "\r\n".join(line.rstrip(" ") for line in fixture().split("\n"))
        self.assertEqual(self.parse(text), self.parse(fixture()))

    def test_bad_header(self):
        for old, new in (("26.06 (x64)", "26.06 (x86)"),
                         ("Physical Size = 36671021", "Physical Size = 1"),
                         ("Blocks = 2", "Blocks = 3"),
                         ("Solid = +", "Solid = -"),
                         ("Type = 7z", "Type = zip")):
            with self.subTest(old=old), self.assertRaises(ArchiveError):
                self.parse(fixture().replace(old, new, 1))

    def test_wrong_archive_path(self):
        with self.assertRaises(ArchiveError):
            parse_listing(fixture().encode(), r"C:\other\archive.verified")

    def test_unsafe_paths(self):
        old = WRAPPER + r"\doc\community.html"
        for new in (r"..\escape", r"C:\escape", WRAPPER + r"\doc\..\escape",
                    WRAPPER + r"\doc\NUL.txt", WRAPPER + r"\doc\file:stream",
                    WRAPPER + r"\doc\file.", WRAPPER + r"\doc\a~1",
                    WRAPPER + r"\doc\\file", WRAPPER + "/doc/file"):
            with self.subTest(new=new), self.assertRaises(ArchiveError):
                self.parse(fixture().replace(old, new, 1))

    def test_case_collision_and_parent_conflict(self):
        old = WRAPPER + r"\doc\community.html"
        for new in (WRAPPER + r"\doc\BOOTSTRAP.MIN.CSS",
                    WRAPPER + r"\DOC\community.html",
                    WRAPPER + r"\absent\community.html",
                    WRAPPER + r"\doc\bootstrap.min.css\child"):
            with self.subTest(new=new), self.assertRaises(ArchiveError):
                self.parse(fixture().replace(old, new, 1))

    def test_encryption_links_and_unknown_fields(self):
        for old, new in (("Encrypted = -", "Encrypted = +"),
                         ("Attributes = A", "Attributes = L"),
                         ("Attributes = A", "Attributes = A\nSymbolic Link = target"),
                         ("CRC = E50AA0BF", "CRC = E50AA0BF\nCRC = E50AA0BF"),
                         ("CRC = E50AA0BF", "CRC = invalid")):
            with self.subTest(new=new), self.assertRaises(ArchiveError):
                self.parse(fixture().replace(old, new, 1))

    def test_bad_sizes_and_methods(self):
        for old, new in (("Size = 13505", "Size = 13506"),
                         ("Size = 13505", "Size = -1"),
                         ("Packed Size = 628119", "Packed Size = 628120"),
                         ("Packed Size = \n", "Packed Size = 1\n"),
                         ("Method = LZMA:224m\nBlock = 0", "Method = LZMA:1g\nBlock = 0"),
                         ("Block = 1", "Block = 2")):
            with self.subTest(new=new), self.assertRaises(ArchiveError):
                self.parse(fixture().replace(old, new, 1))

    def test_truncated_extra_and_invalid_output(self):
        data = fixture().encode()
        for bad in (data[:-100], data + b"unexpected", b"\xff" + data,
                    data.replace(b"community.html", b"community\x00.html"),
                    b"x" * (1024 * 1024 + 1)):
            with self.subTest(length=len(bad)), self.assertRaises(ArchiveError):
                parse_listing(bad, ARCHIVE)


if __name__ == "__main__":
    unittest.main()
