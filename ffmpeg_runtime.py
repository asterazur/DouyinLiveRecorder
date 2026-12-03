"""Validate the portable Windows FFmpeg/FFprobe pair without installing it.

Existing manual builds are compatibility-tested, not publisher-authenticated.
The pinned archive installer remains a separate, stricter trust boundary.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat

from archive_extract import ArchiveError, ArchiveCancelled, _check
from dependency_install import check_amd64_pe
from dependency_integrity import publication_pending
from dependency_process import run_owned_native
from node_archive import _probe_env


@dataclass(frozen=True)
class FFmpegRuntime:
    ffmpeg: Path
    ffprobe: Path
    version: str


@dataclass(frozen=True)
class FFmpegSelection:
    runtime: FFmpegRuntime | None
    local_status: str
    reason: str | None = None


def _plain_local(path, *, directory=False):
    info = path.lstat()
    return (not getattr(info, "st_file_attributes", 0) & 0x400
            and (stat.S_ISDIR(info.st_mode) if directory
                 else stat.S_ISREG(info.st_mode) and info.st_nlink == 1))


def _version(raw, name):
    text = raw.decode("utf-8", errors="replace")
    match = re.match(re.escape(name) + r" version (\S+)", text)
    if not match:
        raise ArchiveError(name + " version output invalid")
    return match[1]


def _probe(ffmpeg, ffprobe, progress=None):
    """Bounded, local-only checks including a small in-memory media roundtrip."""
    _check(progress)
    # Check both architectures before executing either file.
    check_amd64_pe(ffmpeg)
    check_amd64_pe(ffprobe)
    env = _probe_env()

    def run(exe, args, data=None):
        return run_owned_native(
            [str(exe), *args], exe.parent, progress,
            timeout=15, limit=1024 * 1024, env=env,
            label=exe.stem, input_data=data, allow_stderr=True)

    version = _version(run(ffmpeg, ["-version"]), "ffmpeg")
    if _version(run(ffprobe, ["-version"]), "ffprobe") != version:
        raise ArchiveError("FFmpeg and FFprobe versions differ")
    encoders = run(ffmpeg, ["-hide_banner", "-encoders"]).decode("utf-8", errors="replace")
    for kind, name in (("V", "libx264"), ("A", "aac"), ("A", "libmp3lame")):
        if not re.search(r"(?m)^\s*" + kind + r"\S{5}\s+" + name + r"(?:\s|$)", encoders):
            raise ArchiveError("Required FFmpeg encoder missing: " + name)
    # No disk output, network source, inherited PATH or external fixture.
    sample = run(ffmpeg, [
        "-hide_banner", "-loglevel", "error", "-nostdin",
        "-f", "lavfi", "-i", "color=c=black:s=64x64:r=10",
        "-f", "lavfi", "-i", "anullsrc=r=44100:cl=stereo",
        "-t", "0.5", "-c:v", "libx264", "-threads", "1",
        "-pix_fmt", "yuv420p", "-c:a", "aac", "-f", "mpegts", "pipe:1"])
    if not sample or len(sample) % 188 or sample[0] != 0x47:
        raise ArchiveError("FFmpeg test media is not MPEG-TS")
    raw = run(ffprobe, [
        "-v", "error", "-f", "mpegts", "-show_streams", "-count_packets",
        "-show_entries", "stream=codec_type,codec_name,width,height,nb_read_packets",
        "-of", "json", "-i", "pipe:0"], sample)
    try:
        streams = json.loads(raw.decode("utf-8"))["streams"]
        video = [s for s in streams if s["codec_type"] == "video"]
        audio = [s for s in streams if s["codec_type"] == "audio"]
        if (len(video) != 1 or len(audio) != 1
                or video[0]["codec_name"] != "h264"
                or video[0]["width"] != 64 or video[0]["height"] != 64
                or int(video[0]["nb_read_packets"]) < 1
                or audio[0]["codec_name"] != "aac"
                or int(audio[0]["nb_read_packets"]) < 1):
            raise ValueError
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise ArchiveError("FFprobe test media validation failed") from None
    _check(progress)
    return version


def select_ffmpeg(recorder_root, *, progress=None):
    """Only recorder_root/ffmpeg/{ffmpeg,ffprobe}.exe; never search PATH."""
    _check(progress)
    if os.name != "nt":
        raise ArchiveError("FFmpeg selection is supported only on Windows")
    try:
        root = Path(recorder_root).resolve(strict=True)
    except (OSError, ValueError, RuntimeError):
        raise ArchiveError("Recorder root unavailable") from None
    if not root.is_dir():
        raise ArchiveError("Recorder root unavailable")
    local = root / "ffmpeg"
    try:
        local.lstat()
    except FileNotFoundError:
        _check(progress)
        return FFmpegSelection(None, "missing")
    except OSError:
        _check(progress)
        return FFmpegSelection(None, "invalid", "Local FFmpeg directory unavailable")
    try:
        if publication_pending(local):
            raise ArchiveError("Incomplete dependency publication requires repair")
        if not _plain_local(local, directory=True):
            raise ArchiveError("Invalid local FFmpeg directory")
        paths = []
        for name in ("ffmpeg.exe", "ffprobe.exe"):
            candidate = local / name
            if not _plain_local(candidate):
                raise ArchiveError("Invalid local executable: " + name)
            resolved = candidate.resolve(strict=True)
            if resolved.parent != local or resolved.name.lower() != name:
                raise ArchiveError("Executable outside local FFmpeg directory")
            paths.append(resolved)
        version = _probe(*paths, progress)
        _check(progress)
        if publication_pending(local):
            raise ArchiveError("Incomplete dependency publication requires repair")
        return FFmpegSelection(FFmpegRuntime(*paths, version), "valid")
    except ArchiveCancelled:
        raise
    except ArchiveError as error:
        _check(progress)
        return FFmpegSelection(None, "invalid", str(error))
    except (OSError, ValueError, RuntimeError):
        _check(progress)
        return FFmpegSelection(None, "invalid", "Local FFmpeg pair unavailable")
