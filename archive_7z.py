"""Strict technical-listing parser for the approved Gyan 9.1 7z asset.

This is NOT a general-purpose 7z security boundary. The caller must pin
and verify the complete archive and the SDK executable before invoking
7zr, and verify the extracted tree before publication.
"""
from dataclasses import dataclass
import re

from archive_extract import ArchiveError, entry_parts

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
