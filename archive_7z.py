"""Strict technical-listing parser for the approved Gyan 9.1 7z asset.

This is NOT a general-purpose 7z security boundary. The extraction entry point verifies the pinned archive and SDK binary
before invoking 7zr, and checks the extracted tree before returning.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import zlib

from archive_extract import ArchiveError, entry_parts, _check, _report

ARCHIVE_SIZE = 36671021
EXPANDED_SIZE = 345175907
MAX_LISTING_BYTES = 1024 * 1024
WRAPPER = "ffmpeg-9.1-essentials_build"
BANNER = "7-Zip (r) 26.06 (x64) : Igor Pavlov : Public domain : 2026-11-06"
METHODS = (
    "LZMA:224m",
    "BCJ2 LZMA:224m LZMA:20:lc0:lp2 LZMA:20:lc0:lp2",
)
_HEADER_KEYS = {"Path", "Type", "Physical Size", "Headers Size",
                "Method", "Solid", "Blocks"}
_ENTRY_KEYS = {"Path", "Size", "Packed Size", "Modified", "Attributes",
               "CRC", "Encrypted", "Method", "Block"}


@dataclass(frozen=True)
class SevenZipEntry:
    parts: tuple
    directory: bool
    size: int
    crc32: str
    block: int | None


def _fields(lines, keys):
    result = {}
    for line in lines:
        name, sep, value = line.partition(" =")
        if (not sep or name not in keys or name in result
                or (value and not value.startswith(" "))):
            raise ArchiveError("Unexpected 7z listing field")
        result[name] = value[1:] if value else ""
    if result.keys() != keys:
        raise ArchiveError("Incomplete 7z listing record")
    return result


def _number(value):
    if not re.fullmatch(r"[0-9]{1,12}", value):
        raise ArchiveError("Invalid 7z numeric field")
    return int(value)


def parse_listing(data, archive_path):
    """Parse only the observed SDK/asset profile; return immutable inventory."""
    if not isinstance(data, bytes) or len(data) > MAX_LISTING_BYTES:
        raise ArchiveError("7z listing outside permitted size")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        raise ArchiveError("Invalid 7z listing encoding") from None
    text = text.replace("\r\n", "\n")
    if any(ord(c) < 32 and c != "\n" or ord(c) == 127 for c in text):
        raise ArchiveError("Unexpected 7z listing control character")
    lines = text.strip("\n").split("\n")
    expected_prefix = [
        BANNER, "", "Scanning the drive for archives:",
        "1 file, 36671021 bytes (35 MiB)", "",
        "Listing archive: " + str(archive_path), "", "--",
    ]
    if lines[:len(expected_prefix)] != expected_prefix:
        raise ArchiveError("Unexpected 7z listing banner or archive identity")
    rest = lines[len(expected_prefix):]
    try:
        boundary = rest.index("----------")
    except ValueError:
        raise ArchiveError("Missing 7z inventory separator") from None
    header = _fields(rest[:boundary-1], _HEADER_KEYS)
    if boundary < 1 or rest[boundary-1] != "":
        raise ArchiveError("Malformed 7z archive header")
    if header != {
        "Path": str(archive_path), "Type": "7z",
        "Physical Size": str(ARCHIVE_SIZE), "Headers Size": "1051",
        "Method": "LZMA:224m BCJ2", "Solid": "+", "Blocks": "2",
    }:
        raise ArchiveError("Unexpected 7z archive profile")

    body = "\n".join(rest[boundary+1:])
    records = body.split("\n\n")
    if len(records) != 49:
        raise ArchiveError("Unexpected 7z entry count")
    entries = []
    paths = {}
    packed = {}
    block_counts = [0, 0]
    expanded = 0
    for record in records:
        fields = _fields(record.split("\n"), _ENTRY_KEYS)
        raw = fields["Path"]
        if "/" in raw or raw.endswith("\\"):
            raise ArchiveError("Unexpected 7z path spelling")
        directory = fields["Attributes"] == "D"
        if fields["Attributes"] not in {"D", "A"} or fields["Encrypted"] != "-":
            raise ArchiveError("Unsupported 7z attributes or encryption")
        parts = tuple(entry_parts(raw.replace("\\", "/"), directory=directory))
        if parts[0] != WRAPPER:
            raise ArchiveError("Unexpected 7z distribution wrapper")
        key = "/".join(parts).lower()
        if key in paths:
            raise ArchiveError("Duplicate or case-colliding 7z entry")
        paths[key] = (parts, directory)
        size = _number(fields["Size"])
        crc = fields["CRC"]
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{7}",
                            fields["Modified"]):
            raise ArchiveError("Unexpected 7z timestamp field")
        if directory:
            if size or fields["Packed Size"] != "0" or crc or fields["Method"] or fields["Block"]:
                raise ArchiveError("Unexpected 7z directory metadata")
            block = None
        else:
            if not size or not re.fullmatch(r"[0-9A-F]{8}", crc):
                raise ArchiveError("Unexpected 7z file size or CRC")
            block = _number(fields["Block"])
            if block not in (0, 1) or fields["Method"] != METHODS[block]:
                raise ArchiveError("Unexpected 7z compression method")
            if block not in packed:
                packed[block] = _number(fields["Packed Size"])
            elif fields["Packed Size"] != "":
                raise ArchiveError("Unexpected repeated solid packed size")
            block_counts[block] += 1
        expanded += size
        if expanded > EXPANDED_SIZE:
            raise ArchiveError("Expanded 7z exceeds approved size")
        entries.append(SevenZipEntry(parts, directory, size, crc, block))
    for entry in entries:
        for index in range(1, len(entry.parts)):
            parent = entry.parts[:index]
            if paths.get("/".join(parent).lower()) != (parent, True):
                raise ArchiveError("Missing or conflicting 7z parent directory")
    if (sum(entry.directory for entry in entries) != 4
            or block_counts != [42, 3] or expanded != EXPANDED_SIZE
            or packed != {0: 628119, 1: 36041851}
            or sum(packed.values()) + 1051 != ARCHIVE_SIZE):
        raise ArchiveError("Unexpected 7z inventory totals")
    return tuple(entries)


# Only the reviewed archive and SDK binary may reach the external tool.
ARCHIVE_SHA256 = "835b9a733445ba7a56a37a26cf7bde84e2f3ce7da2a8ec984276bb2abb1b922c"
EXTRACTOR_SHA256 = "fe66e92b57b88a80585d50e194572b33edde4a4af8a0d33e83801f9fa37e8a4e"
EXTRACTOR_SIZE = 931328
CHUNK = 1024 * 1024


def _regular(path, *, directory=False):
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) if directory
                    else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise ArchiveError("Unsafe 7z staging entry")
    return info


def _verify_pinned(path, size, expected, progress):
    if _regular(path).st_size != size:
        raise ArchiveError("Pinned 7z input size mismatch")
    digest = hashlib.sha256()
    done = 0
    with path.open("rb") as reader:
        while True:
            _check(progress)
            data = reader.read(CHUNK)
            if not data:
                break
            done += len(data)
            if done > size:
                raise ArchiveError("Pinned 7z input size mismatch")
            digest.update(data)
    _check(progress)
    if done != size or digest.hexdigest() != expected:
        raise ArchiveError("Pinned 7z input SHA-256 mismatch")


class _NativePercent:
    """Parse only the observed SDK line-start, space-padded percent token.

    CR and LF reset the prefix, including the CR-space-CR erasure.
    Pipe read boundaries are immaterial. Ignore names, scan lines,
    duplicate/regressing values and unknown formats. Reserve 100 for
    confirmed process success, never for a live native report.
    """
    def __init__(self):
        self.prefix = bytearray()
        self.last = -1

    def feed(self, data):
        values = []
        for byte in data:
            if byte in (10, 13):
                self.prefix.clear()
            elif len(self.prefix) < 4:
                self.prefix.append(byte)
                if len(self.prefix) == 4:
                    token = bytes(self.prefix)
                    if re.fullmatch(rb" {0,2}[0-9]{1,3}%", token):
                        value = int(token[:-1])
                        if self.last < value < 100:
                            self.last = value
                            values.append(value)
        return values


def _run_owned(args, cwd, progress, *, timeout, limit=MAX_LISTING_BYTES,
               numeric_progress=False):
    """Bound each output stream, check cancellation, own only this child.

    The reviewed SDK executable is a direct native child, not a shell
    or launcher. No generic descendant-process ownership is claimed.
    """
    _check(progress)
    buffers = [bytearray(), bytearray()]
    buffer_lock = threading.Lock()
    reporter = getattr(progress, "report_percent", None)
    parser = _NativePercent() if numeric_progress and callable(reporter) else None
    consumed = 0

    def report_stdout():
        nonlocal consumed
        if parser is None:
            return
        with buffer_lock:
            data = bytes(buffers[0][consumed:])
            consumed += len(data)
        # Deliver callbacks on this owner thread, not the pipe readers.
        for value in parser.feed(data):
            _check(progress)
            reporter("extracting", value, source="native")

    overflow = threading.Event()
    read_error = threading.Event()

    def drain(stream, buffer):
        try:
            while not overflow.is_set():
                data = stream.read1(65536)
                if not data:
                    return
                if len(buffer) + len(data) > limit:
                    overflow.set()
                    return
                with buffer_lock:
                    buffer.extend(data)
        except (OSError, ValueError):
            read_error.set()

    try:
        child = subprocess.Popen(
            args, cwd=str(cwd), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        readers = [
            threading.Thread(target=drain, args=(stream, buffer), daemon=True)
            for stream, buffer in zip((child.stdout, child.stderr), buffers)
        ]
        deadline = time.monotonic() + timeout
        try:
            for reader in readers:
                reader.start()
            while child.poll() is None:
                _check(progress)
                if overflow.is_set() or read_error.is_set():
                    raise ArchiveError("7z subprocess output limit or read failure")
                if time.monotonic() >= deadline:
                    raise ArchiveError("7z subprocess timed out")
                report_stdout()
                _check(progress)
                time.sleep(0.05)
            for reader in readers:
                reader.join(max(0, deadline - time.monotonic()))
            _check(progress)
            if (any(reader.is_alive() for reader in readers)
                    or overflow.is_set() or read_error.is_set()):
                raise ArchiveError("7z subprocess output limit or read failure")
            if child.returncode != 0 or buffers[1]:
                raise ArchiveError("7z subprocess failed or reported diagnostics")
            report_stdout()
            _check(progress)
            if parser is not None:
                reporter("extracting", 100, source="process_exit")
            return bytes(buffers[0])
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            for reader in readers:
                if reader.ident is not None:
                    reader.join(timeout=2)
            # Pinned native tool has no descendant pipe writers.
            # Do not block on a buffered stream held by a live reader.
            for reader, stream in zip(readers, (child.stdout, child.stderr)):
                if not reader.is_alive():
                    stream.close()
    except (OSError, subprocess.SubprocessError) as exc:
        _check(progress)
        raise ArchiveError("7z subprocess operation failed") from None


def verify_tree(root, entries, *, progress=None):
    """Require exact paths, types, lengths and CRCs of the parsed tree."""
    _check(progress)
    _regular(root, directory=True)
    expected = {entry.parts: entry for entry in entries}
    seen = set()
    total = sum(entry.size for entry in entries)
    done = 0
    _report(progress, "verifying_extraction", 0, total, force=True)

    def visit(directory, prefix):
        nonlocal done
        for path in directory.iterdir():
            _check(progress)
            parts = prefix + (path.name,)
            entry = expected.get(parts)
            if entry is None or parts in seen:
                raise ArchiveError("Unexpected extracted 7z entry")
            info = _regular(path, directory=entry.directory)
            seen.add(parts)
            if entry.directory:
                visit(path, parts)
                continue
            if info.st_size != entry.size:
                raise ArchiveError("Extracted 7z file size mismatch")
            crc = 0
            size = 0
            with path.open("rb") as reader:
                while True:
                    _check(progress)
                    data = reader.read(CHUNK)
                    if not data:
                        break
                    size += len(data)
                    if size > entry.size:
                        raise ArchiveError("Extracted 7z file exceeds listed size")
                    crc = zlib.crc32(data, crc)
                    done += len(data)
                    _report(progress, "verifying_extraction", done, total)
            if size != entry.size or f"{crc:08X}" != entry.crc32:
                raise ArchiveError("Extracted 7z file CRC or size mismatch")

    visit(root, ())
    if seen != set(expected) or done != total:
        raise ArchiveError("Extracted 7z inventory incomplete")
    _check(progress)
    _report(progress, "verifying_extraction", done, total, force=True)


def extract_7z(archive, root, *, extractor, progress=None):
    """Extract the approved 7z into a new root within caller-owned staging.

    archive must already be a private staging copy. The caller owns root
    cleanup on success, failure and cancellation. Nothing is published or
    executed from the extracted archive by this function.
    """
    archive, root, extractor = map(Path, (archive, root, extractor))
    try:
        _check(progress)
        if os.name != "nt":
            raise ArchiveError("Pinned SDK extraction requires Windows")
        if not all(p.is_absolute() for p in (archive, root, extractor)):
            raise ArchiveError("Absolute 7z staging paths required")
        if os.path.lexists(root):
            raise ArchiveError("7z extraction root already exists")
        _regular(root.parent, directory=True)
        _report(progress, "inspecting_archive")
        _verify_pinned(archive, ARCHIVE_SIZE, ARCHIVE_SHA256, progress)
        _verify_pinned(extractor, EXTRACTOR_SIZE, EXTRACTOR_SHA256, progress)
        with tempfile.TemporaryDirectory(prefix=".7zr-", dir=root.parent) as tmp:
            tool = Path(tmp) / "7zr.exe"
            # Verify the private copy before executing it, never search PATH.
            with extractor.open("rb") as reader, tool.open("xb") as writer:
                shutil.copyfileobj(reader, writer, CHUNK)
            _verify_pinned(tool, EXTRACTOR_SIZE, EXTRACTOR_SHA256, progress)
            listing = _run_owned(
                [str(tool), "l", "-slt", "-t7z", "-sccUTF-8", "-bsp0",
                 "--", str(archive)], tool.parent, progress, timeout=30)
            entries = parse_listing(listing, archive)
            _verify_pinned(archive, ARCHIVE_SIZE, ARCHIVE_SHA256, progress)
            _verify_pinned(tool, EXTRACTOR_SIZE, EXTRACTOR_SHA256, progress)
            _check(progress)
            root.mkdir()
            # No overwrite; output starts empty. Native percentages are
            # separate from the independently measured verification bytes.
            _report(progress, "extracting", force=True)
            _run_owned(
                [str(tool), "x", "-t7z", "-sccUTF-8", "-bsp1", "-y",
                 "-aos", "-o" + str(root), "--", str(archive)],
                tool.parent, progress, timeout=600, numeric_progress=True)
            _check(progress)
            verify_tree(root, entries, progress=progress)
            _verify_pinned(archive, ARCHIVE_SIZE, ARCHIVE_SHA256, progress)
        return entries
    except ArchiveError:
        raise
    except (OSError, ValueError) as exc:
        raise ArchiveError("7z staging or extraction operation failed") from None
