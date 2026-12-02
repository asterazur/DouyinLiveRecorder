"""Connect Douyin room data to the verified Windows video selector."""
from dataclasses import replace
from urllib.parse import urlsplit

from douyin_quality import collect_variants, POLICIES, UP_THEN_DOWN
from douyin_probe import inspect_stream
from douyin_select import choose_stream


# Identical user agent for the preflight probe and the actual recording.
DOUYIN_USER_AGENT = (
    "Mozilla/5.0 (Linux; Android 11; SAMSUNG SM-G973U) AppleWebKit/537.36 ("
    "KHTML, like Gecko) SamsungBrowser/14.2 Chrome/87.0.4280.141 Mobile "
    "Safari/537.36"
)


def use_verified_douyin(os_type, save_type):
    return os_type == "nt" and str(save_type).upper() in ("TS", "MKV", "FLV", "MP4")


class RoomProbeCancellation:
    """Observe shutdown, disk-space stop and room disable without polling threads."""

    def __init__(self, is_cancelled):
        self._is_cancelled = is_cancelled

    def is_set(self):
        return bool(self._is_cancelled())


def normalize_policy(value):
    value = str(value).strip().lower()
    return value if value in POLICIES else UP_THEN_DOWN


def normalize_http_proxy(value):
    if not value:
        return None
    if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Invalid HTTP proxy")
    value = value.strip()
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        p = urlsplit(value)
        if p.scheme not in ("http", "https") or not p.hostname:
            raise ValueError
        # Access port to reject invalid syntax.
        _ = p.port
    except ValueError:
        raise ValueError("Invalid HTTP proxy") from None
    return value


def room_status(data):
    if not isinstance(data, dict):
        data = {}
    return {"anchor_name": data.get("anchor_name") or "",
            "is_live": data.get("status") == 2,
            "title": data.get("title") or ""}


def _https(url):
    # Explicit legacy user setting: change the scheme BEFORE verification,
    # leaving the remaining signed URL untouched. Never rewrite after probe.
    if url and url.startswith("http://"):
        return "https://" + url[len("http://"):]
    return url


def select_room_stream(data, executable, requested, policy, *, cancel_event=None,
                       http_proxy=None, force_https=False):
    variants = collect_variants(data.get("stream_url") if isinstance(data, dict) else None)
    if force_https:
        variants = tuple(replace(v, flv=_https(v.flv), hls=_https(v.hls)) for v in variants)

    def probe(url, *, timeout, cancel_event):
        return inspect_stream(executable, url, timeout=timeout,
                              cancel_event=cancel_event, user_agent=DOUYIN_USER_AGENT,
                              http_proxy=http_proxy)

    return choose_stream(variants, requested, normalize_policy(policy), probe,
                         cancel_event=cancel_event)


def selection_event_fields(requested, choice):
    """Optional recording_started metadata from the selected input preflight.

    This is not a measurement of the completed output file, and does not
    include any stream URL, room data, cookie, or proxy credentials.
    """
    v = choice.video
    return {
        "quality_requested": requested,
        "quality_actual_resolution": v.resolution,
        "quality_actual_width": v.width,
        "quality_actual_height": v.height,
        "quality_actual_fps": v.fps,
        "quality_actual_codec": v.codec,
        "quality_actual_bitrate": v.bitrate,
        "quality_transport": choice.transport,
        "quality_fallback_reason": choice.fallback_reason,
        "quality_verification": "ffprobe_preflight",
    }
