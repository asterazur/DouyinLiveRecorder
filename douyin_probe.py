"""Bounded stream inspection using an explicitly selected local FFprobe.

The caller supplies a previously validated runtime executable. No installer,
PATH lookup, HEAD request, recording, or implicit fallback is performed.
Probe results describe one transport URL, not every URL in its quality tier.
"""
from dataclasses import dataclass
from fractions import Fraction
import json
from pathlib import Path
from urllib.parse import urlsplit

from archive_extract import ArchiveCancelled, ArchiveError
from dependency_process import run_owned_native


class ProbeRuntimeError(RuntimeError):
    """Missing or unsuitable explicit runtime; not a stream quality failure."""


@dataclass(frozen=True)
class VideoInfo:
    width: int
    height: int
    codec: str | None = None
    fps: float | None = None
    bitrate: int | None = None
    profile: str | None = None
    pixel_format: str | None = None

    @property
    def resolution(self):
        return min(self.width, self.height)


@dataclass(frozen=True)
class ProbeResult:
    status: str
    video: VideoInfo | None = None

    @property
    def ok(self):
        return self.status == "ok" and self.video is not None


class _Cancellation:
    def __init__(self, event):
        self.event = event

    def check(self):
        if self.event is not None and self.event.is_set():
            raise ArchiveCancelled("Stream inspection cancelled")


def _positive_int(value):
    if isinstance(value, bool):
        return None
    try:
        n = int(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return n if n > 0 else None


def _safe_label(value):
    # Return only short, ordinary codec/profile/pixel-format names.
    if isinstance(value, str) and 0 < len(value) <= 64 and all(
            c.isascii() and (c.isalnum() or c in " _.-") for c in value):
        return value
    return None


def _fps(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        rate = float(Fraction(value))
        return rate if 0 < rate <= 1000 else None
    except (ValueError, ZeroDivisionError, OverflowError):
        return None


def parse_probe_output(output):
    """Parse only whitelisted metadata; never return raw stdout or stderr."""
    try:
        data = json.loads(output)
    except (ValueError, TypeError, UnicodeError):
        return ProbeResult("invalid_output")
    if not isinstance(data, dict) or not isinstance(data.get("streams"), list):
        return ProbeResult("invalid_output")
    videos = []
    video_seen = False
    for stream in data["streams"]:
        if not isinstance(stream, dict) or stream.get("codec_type") != "video":
            continue
        disposition = stream.get("disposition")
        if isinstance(disposition, dict) and disposition.get("attached_pic") == 1:
            continue
        video_seen = True
        w, h = _positive_int(stream.get("width")), _positive_int(stream.get("height"))
        if w is None or h is None:
            continue
        videos.append(VideoInfo(
            w, h, _safe_label(stream.get("codec_name")),
            _fps(stream.get("avg_frame_rate")), _positive_int(stream.get("bit_rate")),
            _safe_label(stream.get("profile")), _safe_label(stream.get("pix_fmt")),
        ))
    if not videos:
        return ProbeResult("unknown_dimensions" if video_seen else "no_video")
    # We cannot assert which of several differing video streams FFmpeg
    # will select unless the recorder explicitly maps its input stream.
    if len(videos) != 1:
        return ProbeResult("ambiguous_video")
    return ProbeResult("ok", videos[0])


def _explicit_executable(executable):
    path = Path(executable)
    if not path.is_absolute() or path.name.lower() not in ("ffprobe.exe", "ffprobe"):
        raise ProbeRuntimeError("Explicit absolute FFprobe path required")
    if not path.is_file():
        raise ProbeRuntimeError("Local FFprobe executable missing")
    return path


def _http_url(url, *, allow_credentials=False):
    if not isinstance(url, str):
        return False
    try:
        parsed = urlsplit(url)
        return bool(parsed.scheme in ("http", "https") and parsed.hostname
                    and (allow_credentials or (not parsed.username and not parsed.password))
                    and not any(ord(c) < 32 or ord(c) == 127 for c in url))
    except ValueError:
        return False


def inspect_stream(executable, url, *, cancel_event=None, timeout=15.0,
                   user_agent=None, http_proxy=None):
    """Inspect an HTTP(S) video candidate using a bounded owned subprocess.

    The native runner caps each output stream, checks cancellation, kills
    only its own child if necessary and reaps it. Network failures and
    timeouts are inconclusive candidate failures, not proof of unavailability.
    A successful probe is not a guarantee of continued recording.
    """
    cancellation = _Cancellation(cancel_event)
    cancellation.check()
    exe = _explicit_executable(executable)
    if not _http_url(url):
        return ProbeResult("invalid_url")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 1 <= timeout <= 30:
        raise ValueError("Probe timeout must be between 1 and 30 seconds")
    args = [
        str(exe), "-hide_banner", "-v", "error",
        "-protocol_whitelist", "http,https,tcp,tls,crypto,httpproxy",
        "-rw_timeout", str(int(min(timeout, 5) * 1000000)),
        "-analyzeduration", "5000000", "-probesize", "5000000",
    ]
    if user_agent is not None:
        if not isinstance(user_agent, str) or not user_agent or any(ord(c) < 32 or ord(c) == 127 for c in user_agent):
            raise ValueError("Invalid probe user agent")
        args.extend(["-user_agent", user_agent])
    if http_proxy is not None:
        if not _http_url(http_proxy, allow_credentials=True):
            raise ValueError("Invalid HTTP probe proxy")
        args.extend(["-http_proxy", http_proxy])
    args.extend([
        "-show_entries",
        "stream=codec_type,codec_name,profile,width,height,pix_fmt,avg_frame_rate,bit_rate:stream_disposition=attached_pic",
        "-of", "json", "-i", url,
    ])
    try:
        output = run_owned_native(
            args, exe.parent, cancellation, timeout=timeout,
            limit=256 * 1024, label="FFprobe stream inspection",
            allow_stderr=True,
        )
    except ArchiveCancelled:
        raise
    except ArchiveError:
        # Never pass subprocess arguments, signed URLs or server diagnostics
        # through to the recorder log.
        cancellation.check()
        return ProbeResult("probe_failed")
    cancellation.check()
    return parse_probe_output(output)
