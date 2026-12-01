"""Install the pinned official Windows AMD64 Node distribution.

No PATH changes, system runtime selection, npm execution or recorder imports.
The complete official ZIP is preserved; only the pinned node.exe is executed
for two bounded, non-network runtime probes before atomic publication.
"""
import json
import os
from pathlib import Path
import zipfile

from archive_extract import ArchiveError, ArchiveCancelled, extract_zip, _check, _report
from dependency_install import (InstallProgress, copy_and_verify, verify_file,
                                check_amd64_pe, install_staged, install_cached)
from dependency_process import run_owned_native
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
                           cleanup_warnings=None):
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

    def validate(unpacked):
        _report(progress, "validating_layout")
        base = _layout(unpacked)
        _check(progress)
        _report(progress, "validating_architecture")
        check_amd64_pe(base / "node.exe")
        _report(progress, "validating_fingerprint")
        verify_file(base / "node.exe", NODE_SIZE, NODE_SHA256,
                    progress=progress)
        _check(progress)
        return base, _run_checks(base, progress)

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
                              restart=False):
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
            cleanup_warnings=warnings),
        download_progress=download_progress, install_progress=install_progress,
        restart=restart)
