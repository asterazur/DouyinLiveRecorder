"""Pinned Windows AMD64 dependency sources for Alpha1.

Only reviewed original-publisher assets are listed. No network activity,
source selection, installation, or automatic fallback occurs on import.
Update version, URL, exact size and independently verified digest together.
Different mirrors retain different source identities and cache directories.
"""
from dataclasses import dataclass

from dependency_download import DownloadSpec


@dataclass(frozen=True)
class DependencySource:
    dependency: str
    version: str
    archive_format: str
    download: DownloadSpec


_GYAN_VERSION = "9.1"
_GYAN_GITHUB = "https://github.com/GyanD/codexffmpeg/releases/download/9.1/"
_GYAN_WEBSITE = "https://www.gyan.dev/ffmpeg/builds/packages/"
_GITHUB_HOSTS = frozenset({"github.com", "release-assets.githubusercontent.com"})
_GYAN_HOSTS = frozenset({"www.gyan.dev", "gyan.dev"})
_GYAN_7Z_HASH = "835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c"
_GYAN_ZIP_HASH = "b9bbbb3acece000cbeec994f856649354e52c773807841e78908374b24d658fd"


def _gyan(fmt, provider, base, hosts, sha256, size):
    return DependencySource(
        "ffmpeg", _GYAN_VERSION, fmt,
        DownloadSpec(
            f"gyan-9.1-essentials-{fmt}-{provider}",
            base + f"ffmpeg-9.1-essentials_build.{fmt}",
            sha256, size, hosts,
        ),
    )


# Preference order, NOT a fallback policy. The future installer decides
# whether a specific failure permits trying a different source. Never
# silently switch a paused or integrity-failed download to another mirror.
FFMPEG_SOURCES = (
    _gyan("7z", "github", _GYAN_GITHUB, _GITHUB_HOSTS, _GYAN_7Z_HASH, 36671021),
    _gyan("7z", "website", _GYAN_WEBSITE, _GYAN_HOSTS, _GYAN_7Z_HASH, 36671021),
    _gyan("zip", "github", _GYAN_GITHUB, _GITHUB_HOSTS, _GYAN_ZIP_HASH, 119467219),
    _gyan("zip", "website", _GYAN_WEBSITE, _GYAN_HOSTS, _GYAN_ZIP_HASH, 119467219),
)

NODE_SOURCE = DependencySource(
    "node", "24.22.0", "zip",
    DownloadSpec(
        "node-v24.22.0-win-x64-zip-official",
        "https://nodejs.org/dist/v24.22.0/node-v24.22.0-win-x64.zip",
        "f9683a19877e12a9b167305c8db71040d812876359de21f0d2e97c3f321f80c3",
        37733703, frozenset({"nodejs.org"}),
    ),
)
