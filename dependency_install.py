"""Shared private staging and no-replace Windows publication.

Only trusted callers choose the callbacks, destination and archive names.
Acquisition must verify a pinned digest before extraction. Validation must
finish before publication. Coordinated installs hold destination and cache
locks until publication and cleanup. Assisted repair is not implemented.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import hashlib
import hmac
import logging
import os
from pathlib import Path
import stat
import struct
import tempfile
import time

from archive_extract import ArchiveError, ArchiveCancelled, _check, _report
from dependency_download import CacheBusy, _check_path, _locked, consume_verified
from dependency_integrity import begin_publication, finish_publication, publication_pending


class InstallProgress:
    """One operation's optional callback and threading.Event-like cancel flag.

    Callback receives a fresh dict, on the installer thread. Byte counts
    refer to the current phase, not cumulative installation bytes.
    Unknown totals are None. The caller owns operation/instance IDs.
    Callback failures are isolated from the installation.
    """
    def __init__(self, callback=None, cancel_event=None):
        self.callback = callback
        self.cancel_event = cancel_event
        self.started = time.monotonic()
        self.last_report = None
        self.phase_started = self.started
        self.phase = None

    def check(self):
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ArchiveCancelled("Dependency installation cancelled")

    def report_percent(self, phase, percent, *, source):
        """Native phase percentage, not a byte count or throughput."""
        self.report(phase, force=True, percent=percent, percent_source=source)

    def report(self, phase, done=None, total=None, *, force=False,
               percent=None, percent_source=None):
        now = time.monotonic()
        if phase != self.phase:
            self.phase = phase
            self.phase_started = now
            force = True
        if not force and self.last_report is not None and now - self.last_report < 1:
            return
        self.last_report = now
        elapsed = max(0, now - self.phase_started)
        speed = done / elapsed if done is not None and elapsed > 0 else None
        snapshot = {
            "phase": phase, "bytes_processed": done, "bytes_total": total,
            "elapsed_seconds": round(now - self.started, 3),
            "phase_elapsed_seconds": round(elapsed, 3),
            "bytes_per_second": speed,
        }
        if percent is not None:
            snapshot["percent"] = percent
            snapshot["percent_source"] = percent_source
        if self.callback is not None:
            try:
                self.callback(snapshot)
            except Exception:
                pass


def copy_and_verify(reader, output, expected, *, length=None, deadline=None,
                    progress=None, phase="copying",
                    max_archive=512 * 1024 * 1024, chunk=1024 * 1024):
    """Write exclusively into private staging; hash the exact staged bytes."""
    if length is not None and not 0 < length <= max_archive:
        raise ArchiveError("Archive size outside permitted bounds")
    digest = hashlib.sha256()
    total = 0
    _check(progress)
    _report(progress, phase, 0, length)
    _check(progress)
    with output.open("xb") as handle:
        while True:
            _check(progress)
            if deadline is not None and time.monotonic() >= deadline:
                raise ArchiveError("Archive download time limit exceeded")
            read = getattr(reader, "read1", reader.read)
            block = read(chunk)
            _check(progress)
            if deadline is not None and time.monotonic() >= deadline:
                raise ArchiveError("Archive download time limit exceeded")
            if not block:
                break
            total += len(block)
            if total > max_archive or (length is not None and total > length):
                raise ArchiveError("Archive size exceeds permitted bounds")
            digest.update(block)
            handle.write(block)
            _report(progress, phase, total, length)
    _check(progress)
    _report(progress, phase, total, length, force=True)
    _report(progress, "verifying")
    if not total or (length is not None and total != length):
        raise ArchiveError("Incomplete or empty archive")
    if not hmac.compare_digest(digest.hexdigest(), expected):
        raise ArchiveError("Archive SHA-256 mismatch; installation refused")
    _check(progress)
    return total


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
                   extract, validate, publish=publish_new, progress=None,
                   cleanup_warnings=None, verify_published=None):
    """Private same-parent stage; callbacks acquire, extract and validate.

    validate returns (prepared directory, result). No final path is
    published until validation succeeds and the last cancellation check
    passes. A successful rename wins over subsequent cancellation.
    Optional verify_published(archive, destination) must succeed before
    returning success. On failure retain the destination for inspection;
    coordinated callers retain the verified cache. No automatic deletion.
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
    temporary = tempfile.TemporaryDirectory(prefix=stage_prefix, dir=parent)
    stage = Path(temporary.name)
    published = False
    try:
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
        # Both standalone and coordinated installers share this short-lived
        # publication lock; the coordinator additionally owns destination/cache.
        with _publication_lock(destination):
            _check(progress)
            if os.path.lexists(destination):
                raise ArchiveError("Dependency destination already exists; not replaced")
            protected = verify_published is not None
            if protected:
                begin_publication(destination)
            elif (destination.name.lower() in ("node", "ffmpeg")
                  and publication_pending(destination)):
                raise ArchiveError("Incomplete publication requires protected reinstall")
            _check(progress)
            publish(base, destination)
            published = True
            if protected:
                verify_published(archive, destination)
                finish_publication(destination)
    finally:
        try:
            temporary.cleanup()
        except OSError:
            if cleanup_warnings is not None:
                cleanup_warnings.append("staging")
            logging.getLogger(__name__).warning(
                "Dependency %s; private staging cleanup pending",
                "published" if published else "not published")
            _report(progress, "staging_cleanup_warning", force=True)
    return result


class DestinationBusy(ArchiveError):
    """Another cooperating installer owns this installation destination."""


@contextmanager
def _destination_lock(destination):
    lock_root = destination.parent / ".dependency-locks"
    _check_path(lock_root, directory=True)
    with ExitStack() as stack:
        try:
            stack.enter_context(_locked(lock_root / destination.name.lower()))
        except CacheBusy:
            raise DestinationBusy("Dependency installation destination busy") from None
        yield


@contextmanager
def _publication_lock(destination):
    # Separate from the outer destination lock so standalone pinned installs
    # cannot race the publication/readback of a coordinated install.
    lock_root = destination.parent / ".dependency-locks"
    _check_path(lock_root, directory=True)
    with ExitStack() as stack:
        try:
            stack.enter_context(_locked(lock_root / ("publish-" + destination.name.lower())))
        except CacheBusy:
            raise DestinationBusy("Dependency publication busy") from None
        yield


@dataclass(frozen=True)
class CoordinatedInstall:
    result: object
    cache_cleanup_pending: bool
    staging_cleanup_pending: bool


def install_cached(spec, cache_root, destination, install, *,
                   download_progress=None, install_progress=None, restart=False,
                   retain_archive=False):
    """Trusted local roots; one lock per destination and per asset/source.

    Always acquire the destination lock first, then the source cache lock.
    The install callback receives the verified archive, resolved destination
    and a warning list. It must return only after successful publication.
    Download and installation progress are separate operation scopes.
    A caller supplying cancellation events should share the same event.
    """
    _check(install_progress)
    if os.name != "nt":
        raise ArchiveError("Installation is supported only on Windows")
    destination = Path(destination)
    if not destination.name or destination.name in (".", ".."):
        raise ArchiveError("Invalid dependency destination")
    if spec.source_id in (".", ".."):
        raise ArchiveError("Invalid dependency cache identity")
    try:
        parent = destination.parent.resolve(strict=True)
        if not parent.is_dir():
            raise ArchiveError("Destination parent must be an existing directory")
        destination = parent / destination.name
        cache_root = Path(cache_root).absolute()
        if not _check_path(cache_root, directory=True):
            raise ArchiveError("Dedicated cache root must already exist")
        cache_root = cache_root.resolve(strict=True)
    except OSError:
        raise ArchiveError("Dependency installation root unavailable") from None
    lock_root = parent / ".dependency-locks"
    if (cache_root == destination or destination in cache_root.parents
            or cache_root in destination.parents
            or cache_root == lock_root or lock_root in cache_root.parents
            or cache_root in lock_root.parents):
        raise ArchiveError("Cache root must be separate from destination and locks")
    with _destination_lock(destination):
        _check(install_progress)
        if os.path.lexists(destination):
            raise ArchiveError("Dependency destination already exists; not replaced")
        warnings = []
        def consume(archive):
            if retain_archive:
                from dependency_archives import retain_download
                retain_download(destination.parent, spec, archive,
                                progress=install_progress)
            return install(archive, destination, warnings)

        consumed = consume_verified(
            spec, cache_root / spec.source_id, consume,
            progress=download_progress, restart=restart)
        return CoordinatedInstall(consumed.result, consumed.cache_cleanup_pending,
                                  "staging" in warnings)
