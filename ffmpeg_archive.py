"""Standalone, hash-pinned Windows x64 FFmpeg ZIP installer.

No DLR startup, source selection, or automatic legacy approval here.
Only use an independently trusted expected archive SHA-256. A digest
does not establish licensing compliance or authenticate its own source.
"""
import argparse
import hashlib
import hmac
import http.client
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import Request, HTTPRedirectHandler, build_opener
import zipfile

from archive_extract import ArchiveError, ArchiveCancelled, extract_zip, _entry_parts
from dependency_install import (install_staged, publish_new, check_amd64_pe,
                                verify_file, install_cached)
import archive_7z
from dependency_sources import FFMPEG_SOURCES

CHUNK = 1024 * 1024
MAX_ARCHIVE = 512 * CHUNK
MAX_EXPANDED = 2048 * CHUNK
MAX_ENTRIES = 4096
# Allow slow but active transfers; retain a finite elapsed-time budget.
MAX_DOWNLOAD_SECONDS = 3600
SOCKET_TIMEOUT = 30
MAX_REDIRECTS = 4
ZIP_TYPES = {"application/zip", "application/x-zip-compressed",
             "application/octet-stream", "binary/octet-stream"}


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
            raise ArchiveCancelled("FFmpeg installation cancelled")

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


def _check(progress):
    if progress is not None:
        progress.check()


def _report(progress, phase, done=None, total=None, *, force=False):
    if progress is not None:
        progress.report(phase, done, total, force=force)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _expected_digest(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ArchiveError("A trusted 64-character SHA-256 is required")
    return value.lower()


def _https_url(url, allowed_hosts):
    try:
        if not isinstance(url, str) or any(
                c.isspace() or ord(c) < 32 or c == "\\" for c in url):
            raise ValueError
        parts = urlsplit(url)
        if (parts.scheme != "https" or parts.hostname not in allowed_hosts
                or parts.username is not None or parts.password is not None
                or parts.port not in (None, 443) or parts.fragment):
            raise ValueError
    except (TypeError, ValueError, AttributeError):
        raise ArchiveError("Unapproved HTTPS download destination") from None


def _copy_and_verify(reader, output, expected, *, length=None, deadline=None,
                     progress=None, phase="copying"):
    """Write exclusively into private staging; hash the exact staged bytes."""
    if length is not None and not 0 < length <= MAX_ARCHIVE:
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
            block = read(CHUNK)
            _check(progress)
            if deadline is not None and time.monotonic() >= deadline:
                raise ArchiveError("Archive download time limit exceeded")
            if not block:
                break
            total += len(block)
            if total > MAX_ARCHIVE or (length is not None and total > length):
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


def _download_verified(url, output, expected, allowed_hosts, *, progress=None):
    """Explicit HTTPS host allowlist for every hop; no implicit redirects."""
    if not allowed_hosts or isinstance(allowed_hosts, str):
        raise ArchiveError("An explicit download host allowlist is required")
    hosts = frozenset(allowed_hosts)
    opener = build_opener(_NoRedirect())
    deadline = time.monotonic() + MAX_DOWNLOAD_SECONDS
    for hop in range(MAX_REDIRECTS + 1):
        _check(progress)
        _report(progress, "connecting", force=True)
        _check(progress)
        _https_url(url, hosts)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ArchiveError("Archive download time limit exceeded")
        request = Request(url, headers={"Accept-Encoding": "identity",
                                       "User-Agent": "DLR-FFmpeg-Installer"})
        try:
            response = opener.open(request, timeout=min(SOCKET_TIMEOUT, remaining))
        except HTTPError as exc:
            with exc:
                _check(progress)
                if exc.code not in (301, 302, 303, 307, 308):
                    raise ArchiveError("Archive HTTP status: " + str(exc.code)) from None
                location = exc.headers.get("Location")
                if hop == MAX_REDIRECTS or not location:
                    raise ArchiveError("Archive redirect limit or missing destination") from None
                url = urljoin(url, location)
            continue
        except (URLError, OSError, ValueError, http.client.HTTPException):
            _check(progress)
            raise ArchiveError("Archive HTTPS request failed") from None

        with response:
            _check(progress)
            if response.status != 200:
                raise ArchiveError("Unexpected archive HTTP status")
            kind = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if kind and kind not in ZIP_TYPES:
                raise ArchiveError("Unexpected archive HTTP content type")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise ArchiveError("Unexpected archive HTTP content encoding")
            raw_length = response.headers.get("Content-Length")
            if raw_length is not None and not re.fullmatch(r"[0-9]{1,12}", raw_length):
                raise ArchiveError("Invalid archive Content-Length")
            length = int(raw_length) if raw_length is not None else None
            try:
                return _copy_and_verify(response, output, expected,
                                        length=length, deadline=deadline,
                                        progress=progress, phase="downloading")
            except (OSError, URLError, ValueError, http.client.HTTPException):
                _check(progress)
                raise ArchiveError("Archive transfer failed") from None
    raise ArchiveError("Archive redirect limit exceeded")


def _extract_verified(archive, root, *, progress=None):
    """Compatibility wrapper using the common ZIP extraction safeguards."""
    return extract_zip(archive, root, progress=progress,
                       max_entries=MAX_ENTRIES, max_expanded=MAX_EXPANDED,
                       chunk=CHUNK)


def _layout(root):
    """Support flat, single wrapper, or wrapper/bin layouts; keep all docs."""
    candidates = [p for p in root.rglob("*")
                  if p.is_file() and p.name.lower() == "ffmpeg.exe"]
    if len(candidates) != 1:
        raise ArchiveError("ZIP must contain exactly one ffmpeg.exe")
    children = list(root.iterdir())
    base = children[0] if len(children) == 1 and children[0].is_dir() else root
    executable = candidates[0]
    if executable.parent == base:
        pass
    elif executable.parent == base / "bin":
        bin_dir = executable.parent
        existing = {p.name.lower() for p in base.iterdir()}
        for item in bin_dir.iterdir():
            if not item.is_file() or item.name.lower() in existing:
                raise ArchiveError("Unsupported bin layout or root name collision")
        for item in list(bin_dir.iterdir()):
            item.rename(base / item.name)
        bin_dir.rmdir()
    else:
        raise ArchiveError("Unsupported FFmpeg ZIP directory layout")
    exe = base / "ffmpeg.exe"
    # On case-sensitive test hosts, require the conventional spelling.
    if not exe.is_file():
        raise ArchiveError("Missing conventional ffmpeg.exe filename")
    notices = [p for p in base.rglob("*") if p.is_file() and p.stat().st_size
               and re.fullmatch(r"(?:LICENSE|LICENCE|COPYING)(?:[._-].*)?",
                                p.name, re.I)]
    if not notices:
        raise ArchiveError("Archive lacks a non-empty licence document")
    return base


def _check_amd64_pe(path, *, dll=False):
    return check_amd64_pe(path, dll=dll)


def _check_binaries(base, *, progress=None):
    for path in base.rglob("*"):
        _check(progress)
        if path.is_file() and path.suffix.lower() in (".exe", ".dll"):
            _check_amd64_pe(path, dll=path.suffix.lower() == ".dll")


def _run_checks(base, *, progress=None):
    # Executing downloaded code is permitted only after trusted hash,
    # complete extraction, notice presence and architecture validation.
    exe = base / "ffmpeg.exe"
    def run(argument):
        _check(progress)
        if progress is not None:
            _report(progress, "validating_version" if argument == "-version"
                    else "validating_encoders")
            return _run_cancellable(exe, base, argument, progress)
        try:
            result = subprocess.run(
                [str(exe), "-hide_banner", argument], cwd=str(base),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", timeout=30, check=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise ArchiveError("FFmpeg runtime validation failed: " + argument) from None
        return result.stdout

    version = run("-version")
    if (not re.search(r"(?m)^ffmpeg version \S+", version)
            or not re.search(r"(?:^|\s)--enable-gpl(?:\s|$)", version)
            or re.search(r"(?:^|\s)--enable-nonfree(?:\s|$)", version)):
        raise ArchiveError("FFmpeg GPL build configuration validation failed")
    encoders = run("-encoders")
    if not re.search(r"(?m)^\s*V\S{5}\s+libx264\s", encoders):
        raise ArchiveError("Required libx264 encoder not available")
    return version.splitlines()[0]


def _run_cancellable(exe, base, argument, progress):
    """Poll only the child process created by this validation command."""
    _check(progress)
    try:
        with subprocess.Popen(
            [str(exe), "-hide_banner", argument], cwd=str(base),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, encoding="utf-8",
            errors="replace",
        ) as child:
            deadline = time.monotonic() + 30
            try:
                while True:
                    _check(progress)
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ArchiveError("FFmpeg runtime validation timed out")
                    try:
                        output, _ = child.communicate(timeout=min(0.25, remaining))
                    except subprocess.TimeoutExpired:
                        continue
                    _check(progress)
                    if child.returncode != 0:
                        raise ArchiveError("FFmpeg runtime validation failed: " + argument)
                    return output
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate()
    except (OSError, subprocess.SubprocessError):
        _check(progress)
        raise ArchiveError("FFmpeg runtime validation failed: " + argument) from None


def _publish(base, destination):
    return publish_new(base, destination)


_PINNED_FILES = {
    "ffmpeg.exe": (110590976, "ed8f66cb877087a96f5bbb40a2944f0e764f2ad8870d5cb647360d912e62bc07"),
    "ffplay.exe": (112080896, "b548206c6ecfef75675816c04eda3ca7414dea31ce02ddfc016fd804e0c6a897"),
    "ffprobe.exe": (110374912, "df0199f606faa88e9ad192732a7c3987acfb647663534c297772e17730611a08"),
    "LICENSE": (35147, "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"),
}


def _install(destination, expected_sha256, acquire, *, progress=None,
             archive_format="zip", extractor=None, pinned_version=None,
             cleanup_warnings=None):
    _check(progress)
    _report(progress, "preparing")
    expected = _expected_digest(expected_sha256)
    destination = Path(destination)
    if destination.name.lower() != "ffmpeg":
        raise ArchiveError("Destination directory must be named ffmpeg")
    if archive_format not in ("zip", "7z"):
        raise ArchiveError("Unsupported FFmpeg archive format")
    if archive_format == "7z" and (extractor is None or pinned_version != "9.1"
                                   or expected != archive_7z.ARCHIVE_SHA256):
        raise ArchiveError("Pinned 7z archive and extractor required")

    def extract(archive, unpacked):
        if archive_format == "7z":
            archive_7z.extract_7z(archive, unpacked, extractor=extractor,
                                  progress=progress)
        elif progress is None:
            _extract_verified(archive, unpacked)
        else:
            _extract_verified(archive, unpacked, progress=progress)

    def validate(unpacked):
        _report(progress, "validating_layout")
        base = _layout(unpacked)
        _check(progress)
        _report(progress, "validating_architecture")
        if progress is None:
            _check_binaries(base)
        else:
            _check_binaries(base, progress=progress)
        if pinned_version is not None:
            _report(progress, "validating_fingerprint")
            for name, (size, digest) in _PINNED_FILES.items():
                verify_file(base / name, size, digest, progress=progress)
        _check(progress)
        version = (_run_checks(base) if progress is None
                   else _run_checks(base, progress=progress))
        if pinned_version is not None and not re.match(
                r"^ffmpeg version " + re.escape(pinned_version) + r"(?:[-\s]|$)",
                version):
            raise ArchiveError("Pinned FFmpeg runtime version mismatch")
        return base, version

    try:
        return install_staged(
            destination, archive_name="verified." + archive_format,
            stage_prefix=".ffmpeg-stage-",
            acquire=lambda archive: acquire(archive, expected),
            extract=extract, validate=validate, publish=_publish,
            progress=progress, cleanup_warnings=cleanup_warnings)
    except ArchiveError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError, EOFError):
        raise ArchiveError("FFmpeg archive staging or extraction failed") from None


def _with_outcome(progress, operation):
    try:
        version = operation()
    except (ArchiveCancelled, KeyboardInterrupt):
        _report(progress, "cancelled", force=True)
        raise ArchiveCancelled("FFmpeg installation cancelled") from None
    except ArchiveError:
        _report(progress, "failed", force=True)
        raise
    _report(progress, "completed", force=True)
    return version


def install_from_archive(archive, expected_sha256, destination, *, progress=None):
    """Copy and verify an existing ZIP without changing the original."""
    archive = Path(archive)

    def acquire(output, expected):
        with archive.open("rb") as reader:
            _copy_and_verify(reader, output, expected,
                             length=os.fstat(reader.fileno()).st_size, progress=progress)

    return _with_outcome(progress, lambda: _install(
        destination, expected_sha256, acquire, progress=progress))


def install_pinned_archive(archive, source, destination, *, extractor=None,
                           progress=None, cleanup_warnings=None):
    """Install an approved catalogue asset, with explicit archive format.

    This local entry point does not own or delete the downloader cache.
    Copy and hash the exact bytes into private staging before extracting.
    """
    def operation():
        _check(progress)
        if source not in FFMPEG_SOURCES:
            raise ArchiveError("Unapproved pinned FFmpeg source")
        if source.archive_format == "7z" and extractor is None:
            raise ArchiveError("Pinned 7z extractor required")
        local = Path(archive)

        def acquire(output, expected):
            with local.open("rb") as reader:
                if os.fstat(reader.fileno()).st_size != source.download.size:
                    raise ArchiveError("Pinned FFmpeg archive size mismatch")
                _copy_and_verify(reader, output, expected,
                                 length=source.download.size, progress=progress)

        return _install(
            destination, source.download.sha256, acquire,
            archive_format=source.archive_format, extractor=extractor,
            pinned_version=source.version, progress=progress,
            cleanup_warnings=cleanup_warnings)

    return _with_outcome(progress, operation)


def install_pinned_dependency(source, cache_root, destination, *, extractor=None,
                              download_progress=None, install_progress=None,
                              restart=False):
    """Coordinate one explicit catalogue source; no automatic fallback.

    Download cancellation follows downloader policy. After acquisition,
    installation cancellation/failure retains the verified cache.
    """
    if source not in FFMPEG_SOURCES:
        raise ArchiveError("Unapproved pinned FFmpeg source")
    if Path(destination).name.lower() != "ffmpeg":
        raise ArchiveError("Destination directory must be named ffmpeg")
    if source.archive_format == "7z" and extractor is None:
        raise ArchiveError("Pinned 7z extractor required")
    if install_progress is None and download_progress is not None:
        install_progress = InstallProgress(
            cancel_event=download_progress.cancel_event)
    return install_cached(
        source.download, cache_root, destination,
        lambda archive, target, warnings: install_pinned_archive(
            archive, source, target, extractor=extractor,
            progress=install_progress, cleanup_warnings=warnings),
        download_progress=download_progress, install_progress=install_progress,
        restart=restart)


def install_from_https(url, expected_sha256, destination, *, allowed_hosts,
                       progress=None):
    """Download a pinned ZIP from explicitly trusted HTTPS hosts."""
    return _with_outcome(progress, lambda: _install(
        destination, expected_sha256,
        lambda output, expected: _download_verified(
            url, output, expected, allowed_hosts, progress=progress),
        progress=progress))


def console_progress(snapshot):
    phase = snapshot["phase"]
    done = snapshot["bytes_processed"]
    total = snapshot["bytes_total"]
    speed = snapshot["bytes_per_second"]
    elapsed = snapshot["elapsed_seconds"]
    message = f"FFmpeg {phase}: elapsed {elapsed:.1f}s"
    if snapshot.get("percent") is not None:
        message += f"; {snapshot['percent']}%"
    if done is not None:
        message += f"; {done / CHUNK:.2f} MiB"
        if total:
            message += f" / {total / CHUNK:.2f} MiB ({done / total:.1%})"
        if speed:
            message += f"; {speed / 1024:.1f} KiB/s"
            if total is not None and total >= done:
                message += f"; ETA {(total - done) / speed:.0f}s"
    print(message, flush=True)


if __name__ == "__main__":
    # Deliberately no network or default destination in this test CLI.
    parser = argparse.ArgumentParser(description="Install a trusted local FFmpeg ZIP into a new Windows test directory")
    parser.add_argument("--archive", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    import signal
    import threading
    cancel = threading.Event()
    # Do not inject KeyboardInterrupt into the final atomic directory move.
    previous_handler = signal.signal(signal.SIGINT, lambda *_: cancel.set())
    try:
        version = install_from_archive(args.archive, args.sha256, args.destination,
                                       progress=InstallProgress(console_progress, cancel))
        print("FFmpeg archive installation: PASS")
        print(version)
        print("Installed:", Path(args.destination).resolve())
    except ArchiveCancelled:
        print("FFmpeg archive installation: CANCELLED")
        raise SystemExit(130)
    except ArchiveError as exc:
        print("FFmpeg archive installation: FAIL:", exc)
        raise SystemExit(1)
    finally:
        signal.signal(signal.SIGINT, previous_handler)
