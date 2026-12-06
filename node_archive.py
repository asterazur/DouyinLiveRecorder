"""Install the pinned official Windows AMD64 Node distribution.

No PATH changes, system runtime selection, npm execution or recorder imports.
The complete official ZIP is preserved; only the pinned node.exe is executed
for two bounded, non-network runtime probes before atomic publication.
"""
import json
import os
from pathlib import Path
import zipfile
import stat
import zlib

from archive_extract import ArchiveError, ArchiveCancelled, extract_zip, _entry_parts, _check, _report
from dependency_install import (InstallProgress, copy_and_verify, verify_file,
                                check_amd64_pe, install_staged, install_cached)
from dependency_process import run_owned_native
from dependency_integrity import (inventory_tree, require_inventory, PublicationReadback,
                                  enroll_pinned_component)
from dependency_sources import NODE_SOURCE

WRAPPER = "node-v24.22.0-win-x64"
NODE_SIZE = 93882184
NODE_SHA256 = "ba93f9a70bd86fce3ebbb39ec758501458453467aa92a34a0a3602d1e3fc2b9c"
LICENSE_SIZE = 160555
ENTRY_COUNT = 2459
FILE_COUNT = 1994
DIR_COUNT = 465
EXPANDED_SIZE = 107312622
JS_PROBE = ('process.stdout.write(JSON.stringify({version:process.version,'
            'platform:process.platform,arch:process.arch,value:6*7}))')


def _extract(archive, unpacked, progress):
    # The archive has already been checked against the exact upstream pin.
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        if (len(entries) != ENTRY_COUNT
                or sum(not entry.is_dir() for entry in entries) != FILE_COUNT
                or sum(entry.is_dir() for entry in entries) != DIR_COUNT
                or sum(entry.file_size for entry in entries) != EXPANDED_SIZE):
            raise ArchiveError("Unexpected pinned Node archive inventory")
    extract_zip(archive, unpacked, progress=progress,
                max_entries=ENTRY_COUNT, max_expanded=EXPANDED_SIZE)


def _verify_distribution(archive, base, progress=None, *, published=False):
    """Read back every installed file against the pinned ZIP's inventory/CRC.

    The ZIP was independently SHA-256 verified before extraction. CRC here
    detects readback errors, not malicious modifications to trusted staging.
    After rename, finish verification even if a late cancel is requested.
    This is not a guarantee of persistence through power or media failure.
    """
    phase = "verifying_publication" if published else "verifying_extraction"

    def check():
        if not published:
            _check(progress)

    def regular(path, directory):
        info = path.lstat()
        if (getattr(info, "st_file_attributes", 0) & 0x400
                or not (stat.S_ISDIR(info.st_mode) if directory
                        else stat.S_ISREG(info.st_mode))
                or (not directory and info.st_nlink != 1)):
            raise ArchiveError("Unexpected Node distribution entry type")
        return info

    files = {}
    directories = {()}
    with zipfile.ZipFile(archive) as z:
        for entry in z.infolist():
            check()
            parts = tuple(_entry_parts(entry))
            if parts[0] != WRAPPER or (len(parts) == 1 and not entry.is_dir()):
                raise ArchiveError("Unexpected Node distribution wrapper")
            relative = parts[1:]
            for length in range(len(relative)):
                directories.add(relative[:length])
            if entry.is_dir():
                directories.add(relative)
            else:
                files[relative] = (entry.file_size, entry.CRC)

    total = sum(size for size, _ in files.values())
    done = 0
    seen_files = set()
    seen_dirs = set()
    pending = [(base, ())]
    _report(progress, phase, 0, total, force=True)
    while pending:
        check()
        directory, prefix = pending.pop()
        regular(directory, True)
        seen_dirs.add(prefix)
        for path in directory.iterdir():
            check()
            relative = prefix + (path.name,)
            if relative in directories:
                regular(path, True)
                pending.append((path, relative))
                continue
            if relative not in files:
                raise ArchiveError("Unexpected Node distribution entry")
            size, expected_crc = files[relative]
            if regular(path, False).st_size != size:
                raise ArchiveError("Node distribution file size mismatch")
            crc = count = 0
            with path.open("rb") as reader:
                while True:
                    check()
                    block = reader.read(1024 * 1024)
                    if not block:
                        break
                    count += len(block)
                    if count > size:
                        raise ArchiveError("Node distribution file size mismatch")
                    crc = zlib.crc32(block, crc)
                    done += len(block)
                    _report(progress, phase, done, total)
            if count != size or crc & 0xffffffff != expected_crc:
                raise ArchiveError("Node distribution readback CRC/size mismatch")
            seen_files.add(relative)
    check()
    if seen_files != files.keys() or seen_dirs != directories or done != total:
        raise ArchiveError("Incomplete Node distribution inventory")
    _report(progress, phase, done, total, force=True)


def _layout(unpacked):
    base = unpacked / WRAPPER
    if list(unpacked.iterdir()) != [base] or not base.is_dir():
        raise ArchiveError("Unexpected Node distribution wrapper")
    for name in ("node.exe", "LICENSE", "README.md",
                 "node_modules/npm/LICENSE"):
        path = base / name
        if not path.is_file() or path.stat().st_size == 0:
            raise ArchiveError("Missing Node distribution file or notice")
    if (base / "LICENSE").stat().st_size != LICENSE_SIZE:
        raise ArchiveError("Unexpected Node licence size")
    return base


def _probe_env():
    # Do not inherit NODE_OPTIONS, NODE_PATH, coverage options, preload
    # scripts, TLS configuration, user PATH or unrelated environment secrets.
    # Preserve Windows essentials only; never modify os.environ.
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"SYSTEMROOT", "WINDIR", "TEMP", "TMP"}}
    system_root = next((v for k, v in env.items()
                        if k.upper() == "SYSTEMROOT"), None)
    if system_root:
        env["PATH"] = str(Path(system_root) / "System32")
    return env


def _run_checks(base, progress):
    exe = str(base / "node.exe")
    env = _probe_env()
    version = "v" + NODE_SOURCE.version
    _report(progress, "validating_version")
    output = run_owned_native([exe, "--version"], base, progress,
                              timeout=15, limit=65536, env=env, label="Node")
    if output.strip() != version.encode("ascii"):
        raise ArchiveError("Pinned Node runtime version mismatch")
    _report(progress, "validating_javascript")
    output = run_owned_native([exe, "-e", JS_PROBE], base, progress,
                              timeout=15, limit=65536, env=env, label="Node")
    try:
        result = json.loads(output.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeError):
        raise ArchiveError("Invalid Node JavaScript probe output") from None
    if result != {"version": version, "platform": "win32",
                  "arch": "x64", "value": 42}:
        raise ArchiveError("Node JavaScript runtime validation failed")
    return version


def install_pinned_archive(archive, destination, *, progress=None,
                           cleanup_warnings=None, enroll_manifest=False):
    """Install from a local verified reference; never delete that reference."""
    source = NODE_SOURCE.download
    archive = Path(archive)
    destination = Path(destination)

    def acquire(output):
        with archive.open("rb") as reader:
            if os.fstat(reader.fileno()).st_size != source.size:
                raise ArchiveError("Pinned Node archive size mismatch")
            copy_and_verify(reader, output, source.sha256,
                            length=source.size, progress=progress)

    staged_inventory = None

    def validate(unpacked):
        nonlocal staged_inventory
        _report(progress, "validating_layout")
        base = _layout(unpacked)
        _check(progress)
        _verify_distribution(unpacked.parent / "verified.zip", base, progress)
        _report(progress, "validating_architecture")
        check_amd64_pe(base / "node.exe")
        _report(progress, "validating_fingerprint")
        verify_file(base / "node.exe", NODE_SIZE, NODE_SHA256,
                    progress=progress)
        _check(progress)
        version = _run_checks(base, progress)
        staged_inventory = inventory_tree(base, progress=progress, phase="hashing_staged_distribution")
        return base, version

    def verify_published(staged_archive, target):
        try:
            _verify_distribution(staged_archive, target, progress, published=True)
            observed = inventory_tree(target, progress=PublicationReadback(progress),
                                      phase="hashing_published_distribution")
            require_inventory(staged_inventory, observed)
        except (ArchiveError, OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError):
            # Preserve the published directory as evidence and retain the
            # verified source cache. Do not silently remove or reuse it.
            raise ArchiveError(
                "Published Node distribution verification failed; "
                "destination requires inspection or repair") from None
        if enroll_manifest:
            _report(progress, "enrolling_integrity", force=True)
            enroll_pinned_component(target, version=NODE_SOURCE.version,
                                    source=source.source_id, inventory=observed)

    try:
        _check(progress)
        _report(progress, "preparing")
        if destination.name.lower() != "node":
            raise ArchiveError("Destination directory must be named node")
        version = install_staged(
            destination, archive_name="verified.zip",
            stage_prefix=".node-stage-", acquire=acquire,
            extract=lambda path, root: _extract(path, root, progress),
            validate=validate, progress=progress,
            verify_published=verify_published,
            cleanup_warnings=cleanup_warnings)
    except (ArchiveCancelled, KeyboardInterrupt):
        _report(progress, "cancelled", force=True)
        raise ArchiveCancelled("Node installation cancelled") from None
    except ArchiveError:
        _report(progress, "failed", force=True)
        raise
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError):
        _report(progress, "failed", force=True)
        raise ArchiveError("Node archive staging or extraction failed") from None
    _report(progress, "completed", force=True)
    return version


def install_pinned_dependency(cache_root, destination, *,
                              download_progress=None, install_progress=None,
                              restart=False, enroll_manifest=False,
                              retain_archive=False):
    """Consume only the official pinned source under both ownership locks."""
    if Path(destination).name.lower() != "node":
        raise ArchiveError("Destination directory must be named node")
    if install_progress is None and download_progress is not None:
        install_progress = InstallProgress(
            cancel_event=download_progress.cancel_event)
    return install_cached(
        NODE_SOURCE.download, cache_root, destination,
        lambda archive, target, warnings: install_pinned_archive(
            archive, target, progress=install_progress,
            cleanup_warnings=warnings, enroll_manifest=enroll_manifest),
        download_progress=download_progress, install_progress=install_progress,
        restart=restart, retain_archive=retain_archive)
