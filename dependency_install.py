"""Shared private staging and no-replace Windows publication.

Only trusted callers choose the callbacks, destination and archive names.
Acquisition must verify a pinned digest before extraction. Validation must
finish before publication. This does not manage cache locks or repair yet.
"""
import hashlib
import os
from pathlib import Path
import stat
import struct
import tempfile

from archive_extract import ArchiveError, _check, _report


def verify_file(path, size, expected, *, progress=None):
    """Check a regular, single-link file in trusted private staging."""
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & 0x400
            or info.st_size != size):
        raise ArchiveError("Pinned dependency file size or type mismatch")
    digest = hashlib.sha256()
    done = 0
    with path.open("rb") as reader:
        while True:
            _check(progress)
            data = reader.read(1024 * 1024)
            if not data:
                break
            done += len(data)
            if done > size:
                raise ArchiveError("Pinned dependency file size mismatch")
            digest.update(data)
    _check(progress)
    if done != size or digest.hexdigest() != expected:
        raise ArchiveError("Pinned dependency file SHA-256 mismatch")


def check_amd64_pe(path, *, dll=False):
    with path.open("rb") as stream:
        header = stream.read(64)
        if len(header) != 64 or header[:2] != b"MZ":
            raise ArchiveError("Dependency binary is not a Windows PE file")
        offset = struct.unpack_from("<I", header, 60)[0]
        if not 64 <= offset <= 1024 * 1024:
            raise ArchiveError("Invalid PE header offset")
        stream.seek(offset)
        pe = stream.read(26)
    if (len(pe) != 26 or pe[:4] != b"PE\0\0"
            or struct.unpack_from("<H", pe, 4)[0] != 0x8664
            or struct.unpack_from("<H", pe, 24)[0] != 0x20b):
        raise ArchiveError("Dependency binary is not Windows AMD64/PE32+")
    characteristics = struct.unpack_from("<H", pe, 22)[0]
    if not characteristics & 2 or bool(characteristics & 0x2000) != dll:
        raise ArchiveError("Unexpected PE executable/DLL characteristics")


def publish_new(base, destination):
    # Windows rename does not replace an existing destination.
    if os.name != "nt":
        raise ArchiveError("Final installation is supported only on Windows")
    if os.path.lexists(destination):
        raise ArchiveError("Dependency destination already exists; not replaced")
    try:
        os.rename(base, destination)
    except OSError:
        raise ArchiveError("Could not publish dependency without replacing destination") from None


def install_staged(destination, *, archive_name, stage_prefix, acquire,
                   extract, validate, publish=publish_new, progress=None):
    """Private same-parent stage; callbacks acquire, extract and validate.

    validate returns (prepared directory, result). No final path is
    published until validation succeeds and the last cancellation check
    passes. A successful rename wins over subsequent cancellation.
    """
    _check(progress)
    destination = Path(destination)
    parent = destination.parent.resolve(strict=True)
    if not parent.is_dir():
        raise ArchiveError("Destination parent must be an existing directory")
    destination = parent / destination.name
    if os.path.lexists(destination):
        raise ArchiveError("Dependency destination already exists; not replaced")
    if os.name != "nt":
        raise ArchiveError("Installation is supported only on Windows")
    with tempfile.TemporaryDirectory(prefix=stage_prefix, dir=parent) as tmp:
        stage = Path(tmp)
        archive = stage / archive_name
        acquire(archive)
        _check(progress)
        unpacked = stage / "unpacked"
        extract(archive, unpacked)
        _check(progress)
        base, result = validate(unpacked)
        if base != unpacked and unpacked not in base.parents:
            raise ArchiveError("Invalid staged publication directory")
        _report(progress, "publishing")
        _check(progress)
        publish(base, destination)
    return result
