"""Common safe archive extraction for trusted, privately staged assets.

This layer does not verify publisher hashes, execute binaries or publish an
installation. Callers must verify the archive first and own the staging root.
"""
import re
import stat
import zipfile

_RESERVED = re.compile(r"(?i)(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|CLOCK\$|COM[1-9¹²³]|LPT[1-9¹²³]) *(?:\.|$)")


class ArchiveError(RuntimeError):
    """Safe diagnostic; never include signed URLs or server response bodies."""


class ArchiveCancelled(ArchiveError):
    """Intentional cancellation, not a failed download or fallback trigger."""


def _check(progress):
    if progress is not None:
        progress.check()


def _report(progress, phase, done=None, total=None, *, force=False):
    if progress is not None:
        progress.report(phase, done, total, force=force)


def entry_parts(name, *, directory=False):
    """Strict portable relative archive path, before any extraction."""
    if ("\x00" in name or "\\" in name or name.startswith("/")
            or len(name) > 240):
        raise ArchiveError("Unsafe archive entry name")
    if directory and name.endswith("/"):
        name = name[:-1]
    parts = name.split("/")
    if any(not part or part in (".", "..") or len(part) > 120
           or part.endswith((" ", ".")) or _RESERVED.match(part)
           or any(ord(c) < 32 or ord(c) == 127 or c in '<>:"|?*' for c in part)
           for part in parts):
        raise ArchiveError("Unsafe archive path component")
    # Keep accepted archive names portable; reject NTFS alias/case hazards.
    if any(not part.isascii() or "~" in part for part in parts):
        raise ArchiveError("Unsupported archive path spelling")
    return parts


def _entry_parts(info):
    # ZipInfo truncates names at NUL; orig_filename retains the input.
    name = info.orig_filename
    parts = entry_parts(name, directory=info.is_dir())
    mode = (info.external_attr >> 16) & 0xffff
    kind = stat.S_IFMT(mode)
    if (kind not in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG)
            or info.external_attr & 0x400):
        raise ArchiveError("ZIP links, reparse points and special entries are refused")
    if info.flag_bits & 1:
        raise ArchiveError("Encrypted ZIP entries are refused")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ArchiveError("Unsupported ZIP compression")
    if info.is_dir() and info.file_size:
        raise ArchiveError("ZIP directory contains data")
    return parts


def extract_zip(archive, root, *, progress=None, max_entries=4096,
                max_expanded=2048 * 1024 * 1024, chunk=1024 * 1024):
    """Validate all entry names and declared sizes before creating any file."""
    _check(progress)
    _report(progress, "inspecting_archive")
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if not entries or len(entries) > max_entries:
            raise ArchiveError("ZIP entry count outside permitted bounds")
        paths = {}
        explicit = set()
        plan = []
        total = 0
        for info in entries:
            _check(progress)
            parts = _entry_parts(info)
            for index in range(1, len(parts) + 1):
                spelling = "/".join(parts[:index])
                key = spelling.lower()
                directory = index < len(parts) or info.is_dir()
                previous = paths.get(key)
                if previous is not None and previous != (spelling, directory):
                    raise ArchiveError("ZIP case collision or file/directory conflict")
                paths[key] = (spelling, directory)
            if key in explicit:
                raise ArchiveError("Duplicate ZIP entry")
            explicit.add(key)
            total += info.file_size
            if total > max_expanded:
                raise ArchiveError("Expanded ZIP exceeds permitted size")
            plan.append((info, parts))

        _check(progress)
        _report(progress, "extracting", 0, total)
        _check(progress)
        root.mkdir()
        actual_total = 0
        for info, parts in plan:
            _check(progress)
            target = root.joinpath(*parts)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with z.open(info) as reader, target.open("xb") as writer:
                while True:
                    _check(progress)
                    block = reader.read(chunk)
                    _check(progress)
                    if not block:
                        break
                    written += len(block)
                    actual_total += len(block)
                    if written > info.file_size or actual_total > max_expanded:
                        raise ArchiveError("Expanded ZIP exceeded declared size")
                    writer.write(block)
                    _report(progress, "extracting", actual_total, total)
            if written != info.file_size:
                raise ArchiveError("ZIP entry size mismatch")
        _check(progress)
        _report(progress, "extracting", actual_total, total, force=True)
