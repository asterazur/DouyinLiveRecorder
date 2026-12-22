"""Retain verified publisher archives for offline reuse and repair.

Only compiled DownloadSpec pins identify trusted bytes. The archives
directory is mutable user data, never an authenticated core inventory.
Callers own the installation; retention additionally serializes writers.
"""
import os
import stat
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import _maintenance_lock
from dependency_install import FileDigestMismatch, copy_and_verify, verify_file
from dependency_integrity import _regular


# Offline, recall-on-open and recall-on-data-access Windows attributes.
_RECALL = 0x1000 | 0x40000 | 0x400000


def _local_root(root):
    root = Path(root).absolute()
    if os.name == "nt":
        import ctypes
        # Reject UNC/device paths before touching the filesystem.
        if len(root.drive) != 2 or root.drive[1] != ":":
            raise ArchiveError("Local recorder drive required")
        drive_type = ctypes.windll.kernel32.GetDriveTypeW
        drive_type.argtypes = [ctypes.c_wchar_p]
        drive_type.restype = ctypes.c_uint
        if drive_type(root.anchor) not in (2, 3, 6):
            raise ArchiveError("Local recorder drive required")
    return root


def _directory(root, *, create=False):
    # The installation root is trusted and must remain stable.
    directory = root
    for part in ("maintenance", "archives"):
        directory = directory / part
        try:
            info = _regular(directory, directory=True)
        except FileNotFoundError:
            if not create:
                return None
            directory.mkdir(exist_ok=True)
            info = _regular(directory, directory=True)
        if getattr(info, "st_file_attributes", 0) & _RECALL:
            raise ArchiveError("Retained archive directory unavailable offline")
    return directory


def _search(directory, choices, progress):
    """Return a verified (path, owner) or a clean miss. Never mask cancellation."""
    sizes = {spec.size for spec, _ in choices}
    entries = []
    failed = False
    for path in directory.iterdir():
        _check(progress)
        try:
            info = path.lstat()
        except OSError:
            failed = True
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_size not in sizes:
            continue
        attributes = getattr(info, "st_file_attributes", 0)
        if attributes & _RECALL:
            failed = True
            continue
        if attributes & 0x400 or info.st_nlink != 1:
            continue
        entries.append((path, info.st_size))
    entries.sort(key=lambda item: (item[0].name.casefold(), item[0].name))
    checked = set()
    for spec, owner in choices:
        pin = (spec.size, spec.sha256)
        if pin in checked:
            continue
        checked.add(pin)
        for path, size in entries:
            _check(progress)
            if size != spec.size:
                continue
            _report(progress, "checking_retained_archive", 0, size, force=True)
            _check(progress)
            try:
                verify_file(path, size, spec.sha256, progress=progress)
            except ArchiveCancelled:
                raise
            except FileDigestMismatch:
                continue
            except (ArchiveError, OSError):
                failed = True
                continue
            _report(progress, "retained_archive_verified", size, size, force=True)
            _check(progress)
            return path, owner
    _check(progress)
    if failed:
        raise ArchiveError("Could not verify retained dependency archives")
    return None


def find_archive(root, sources, *, progress=None):
    """Search direct children in source preference order without creating paths."""
    _check(progress)
    directory = _directory(_local_root(root))
    if directory is None:
        _check(progress)
        return None
    return _search(directory, [(s.download, s) for s in sources], progress)


def retain_download(root, spec, archive, *, progress=None):
    """Copy verified cache bytes into archives, never overwrite a user file.

    This runs under destination/cache ownership before installation.
    A failure or cancellation leaves the verified download cache available.
    Private same-volume staging and non-replacing Windows rename ensure
    incomplete copies are not published as usable archives. Existing
    valid bytes can be reused; corrupted originals are preserved.
    """
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("Archive retention is supported only on Windows")
    root = _local_root(root)
    # Check the maintenance parent before lock creation as well as under lock.
    _directory(root)
    with _maintenance_lock(root, "archives"):
        _check(progress)
        directory = _directory(root, create=True)
        match = _search(directory, [(spec, spec)], progress)
        if match is not None:
            return match[0]
        filename = Path(urlsplit(spec.url).path).name
        if (not filename or filename in (".", "..")
                or not filename.isascii()
                or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._"
                       for c in filename)):
            raise ArchiveError("Invalid pinned archive filename")
        canonical = directory / filename
        for index in range(1000):
            if index == 0:
                target = canonical
            else:
                target = canonical.with_name(
                    f"{canonical.stem}-{spec.sha256[:12]}-{index:03d}{canonical.suffix}")
            _check(progress)
            try:
                target.lstat()
            except FileNotFoundError:
                break
        else:
            raise ArchiveError("No unused retained archive filename")
        _regular(Path(archive))
        with tempfile.TemporaryDirectory(prefix=".retain-", dir=directory) as temp:
            staged = Path(temp) / "archive.partial"
            with Path(archive).open("rb") as reader:
                copy_and_verify(reader, staged, spec.sha256, length=spec.size,
                                progress=progress, phase="retaining_archive")
            with staged.open("r+b") as output:
                os.fsync(output.fileno())
            verify_file(staged, spec.size, spec.sha256, progress=progress)
            _check(progress)
            # Windows rename is no-replace. Never remove a colliding file.
            staged.rename(target)
        _regular(target)
        verify_file(target, spec.size, spec.sha256, progress=progress)
        _report(progress, "archive_retained", spec.size, spec.size, force=True)
        _check(progress)
        return target
