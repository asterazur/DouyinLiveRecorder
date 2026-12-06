"""Retain verified publisher archives for offline reuse and repair.

Only compiled DownloadSpec pins identify trusted bytes. The archives
directory is mutable user data, never an authenticated core inventory.
Callers own the installation; retention additionally serializes writers.
"""
import os
from pathlib import Path
import tempfile
from urllib.parse import urlsplit

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import _locked, _check_path
from dependency_install import copy_and_verify, verify_file
from dependency_integrity import _regular


def find_archive(root, sources, *, progress=None):
    """Search flat local archives by approved size and SHA-256, not name.

    Sources are in preference order. Corrupt or unrelated regular files
    are left untouched. Unsafe entries are never opened; an unsafe archive
    directory is a global error. No recursive search or network activity.
    """
    _check(progress)
    directory = Path(root) / "archives"
    try:
        _regular(directory, directory=True)
    except FileNotFoundError:
        return None
    entries = []
    sizes = {source.download.size for source in sources}
    for path in directory.iterdir():
        _check(progress)
        try:
            info = _regular(path)
        except (ArchiveError, FileNotFoundError):
            continue
        if info.st_size in sizes:
            entries.append((path, info.st_size))
    entries.sort(key=lambda item: (item[0].name.casefold(), item[0].name))
    for source in sources:
        spec = source.download
        for path, size in entries:
            _check(progress)
            if size != spec.size:
                continue
            try:
                _report(progress, "checking_retained_archive", 0, size, force=True)
                verify_file(path, size, spec.sha256, progress=progress)
            except ArchiveCancelled:
                raise
            except (ArchiveError, FileNotFoundError):
                continue
            _report(progress, "retained_archive_verified", size, size, force=True)
            return path, source
    return None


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
    root = Path(root)
    directory = root / "archives"
    lock_root = root / ".dependency-locks"
    _check_path(lock_root, directory=True)
    with _locked(lock_root / "archives"):
        if not _check_path(directory, directory=True):
            directory.mkdir()
            _check_path(directory, directory=True)
        filename = Path(urlsplit(spec.url).path).name
        if (not filename or filename in (".", "..")
                or not filename.isascii()
                or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._"
                       for c in filename)):
            raise ArchiveError("Invalid pinned archive filename")
        canonical = directory / filename
        # Prefer an existing matching archive (including a previous
        # collision-safe retained copy) rather than create duplicates.
        for index in range(1000):
            if index == 0:
                target = canonical
            else:
                target = canonical.with_name(
                    f"{canonical.stem}-{spec.sha256[:12]}-{index:03d}{canonical.suffix}")
            _check(progress)
            try:
                _regular(target)
            except FileNotFoundError:
                break
            except ArchiveError:
                continue
            try:
                verify_file(target, spec.size, spec.sha256, progress=progress)
            except ArchiveCancelled:
                raise
            except ArchiveError:
                continue
            return target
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
        verify_file(target, spec.size, spec.sha256, progress=progress)
        _report(progress, "archive_retained", spec.size, spec.size, force=True)
        return target
