"""Read optional local archive paths and match them to the compiled pins.

No download, installation or config mutation here. A configured archive is
an explicit acquisition choice, not authorization to repair a dependency.
"""
import configparser
from pathlib import Path

from archive_extract import ArchiveError, _check
from dependency_integrity import _regular
from dependency_install import verify_file
from dependency_sources import FFMPEG_SOURCES, NODE_SOURCE


SECTION = "Dependencies"


def read_archive_paths(root):
    """Read literal path strings from config.ini, without interpolation.

    Relative paths are relative to the recorder root, not the working
    directory. Empty/missing settings retain the existing download policy.
    Check file paths only when installation or repair is actually needed.
    """
    root = Path(root)
    config = root / "config"
    path = config / "config.ini"
    parser = configparser.RawConfigParser()
    try:
        _regular(config, directory=True)
        _regular(path)
        with path.open("r", encoding="utf-8-sig") as stream:
            parser.read_file(stream)
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeError, configparser.Error):
        # Do not include raw INI lines: they may contain credentials.
        raise ArchiveError("Cannot read dependency archive settings from config.ini") from None
    return {name: parser.get(SECTION, name + "_archive", fallback="").strip()
            for name in ("ffmpeg", "node")}


def identify_local_archive(root, name, value, *, progress=None):
    """Return a plain file and a matching approved archive specification.

    Match bytes, not filename/extension. Identical mirror pins share the
    first catalogue identity; this does not assert where the user obtained
    the file. Do not follow a final symlink or accept archives inside a
    managed dependency/cache/lock/core tree.
    """
    _check(progress)
    root = Path(root).resolve(strict=True)
    if name not in ("ffmpeg", "node"):
        raise ArchiveError("Unknown local dependency archive")
    try:
        candidate = Path(value)
        if not candidate.is_absolute():
            if candidate.anchor:
                raise ArchiveError("Archive path must be absolute or recorder-relative")
            candidate = root / candidate
        info = _regular(candidate)
        path = candidate.resolve(strict=True)
        maintenance = root / "maintenance"
        if maintenance in path.parents and path.parent != maintenance / "archives":
            raise ArchiveError("Place dependency archives outside managed maintenance trees")
        if any(path == root / item or root / item in path.parents
               for item in ("node", "ffmpeg", "_internal", "Tools", "config")):
            raise ArchiveError("Place dependency archives outside managed installation trees")
        sources = FFMPEG_SOURCES if name == "ffmpeg" else (NODE_SOURCE,)
        source = next((s for s in sources if s.download.size == info.st_size), None)
        if source is None:
            raise ArchiveError("Local " + name + " archive does not match an approved size")
        # Existing installer copies and hashes again before extraction.
        verify_file(path, source.download.size, source.download.sha256,
                    progress=progress)
    except (OSError, ValueError, RuntimeError) as error:
        if isinstance(error, ArchiveError):
            raise
        raise ArchiveError("Configured local " + name + " archive unavailable or invalid") from None
    _check(progress)
    return path, source
