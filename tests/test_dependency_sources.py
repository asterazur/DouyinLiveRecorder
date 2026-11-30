"""Offline regression checks for the reviewed source catalogue."""
from dataclasses import FrozenInstanceError
import unittest

from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE


class DependencySourcesTests(unittest.TestCase):
    def test_ffmpeg_preference_order_and_metadata(self):
        expected = (
            ("7z", "github", "https://github.com/GyanD/codexffmpeg/releases/download/9.1/", 36671021,
             "835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c",
             {"github.com", "release-assets.githubusercontent.com"}),
            ("7z", "website", "https://www.gyan.dev/ffmpeg/builds/packages/", 36671021,
             "835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c",
             {"www.gyan.dev", "gyan.dev"}),
            ("zip", "github", "https://github.com/GyanD/codexffmpeg/releases/download/9.1/", 119467219,
             "b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd",
             {"github.com", "release-assets.githubusercontent.com"}),
            ("zip", "website", "https://www.gyan.dev/ffmpeg/builds/packages/", 119467219,
             "b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd",
             {"www.gyan.dev", "gyan.dev"}),
        )
        self.assertEqual(len(FFMPEG_SOURCES), len(expected))
        for source, (fmt, provider, base, size, digest, hosts) in zip(FFMPEG_SOURCES, expected):
            with self.subTest(provider=provider, fmt=fmt):
                self.assertEqual(source.dependency, "ffmpeg")
                self.assertEqual(source.version, "9.1")
                self.assertEqual(source.archive_format, fmt)
                self.assertEqual(source.download.source_id, f"gyan-9.1-essentials-{fmt}-{provider}")
                self.assertEqual(source.download.url, base + f"ffmpeg-9.1-essentials_build.{fmt}")
                self.assertEqual(source.download.size, size)
                self.assertEqual(source.download.sha256, digest)
                self.assertEqual(source.download.allowed_hosts, hosts)

    def test_node_metadata(self):
        source = NODE_SOURCE
        self.assertEqual((source.dependency, source.version, source.archive_format),
                         ("node", "24.22.0", "zip"))
        self.assertEqual(source.download.source_id, "node-v24.22.0-win-x64-zip-official")
        self.assertEqual(source.download.url,
                         "https://nodejs.org/dist/v24.22.0/node-v24.22.0-win-x64.zip")
        self.assertEqual(source.download.size, 37733703)
        self.assertEqual(source.download.sha256,
                         "f9683a19877e12a9b167305c8db71040d812876359de21f0d2e97c3f321f80c3")
        self.assertEqual(source.download.allowed_hosts, {"nodejs.org"})

    def test_distinct_source_identity(self):
        sources = FFMPEG_SOURCES + (NODE_SOURCE,)
        self.assertEqual(len({s.download.source_id for s in sources}), len(sources))
        self.assertEqual(len({s.download.url for s in sources}), len(sources))
        self.assertEqual(FFMPEG_SOURCES[0].download.sha256, FFMPEG_SOURCES[1].download.sha256)
        self.assertEqual(FFMPEG_SOURCES[2].download.sha256, FFMPEG_SOURCES[3].download.sha256)
        self.assertNotEqual(FFMPEG_SOURCES[0].download.sha256, FFMPEG_SOURCES[2].download.sha256)

    def test_immutable_catalogue_entries(self):
        self.assertIsInstance(FFMPEG_SOURCES, tuple)
        with self.assertRaises(FrozenInstanceError):
            NODE_SOURCE.version = "changed"
        with self.assertRaises(FrozenInstanceError):
            NODE_SOURCE.download.size = 1
        self.assertIsInstance(NODE_SOURCE.download.allowed_hosts, frozenset)


if __name__ == "__main__":
    unittest.main()
