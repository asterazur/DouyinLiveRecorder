"""Douyin video candidate inventory and deterministic quality preference order.

No network, recorder startup, or subprocess side effects. Dimensions are
advertised until a caller replaces them with verified stream dimensions.
"""
from dataclasses import dataclass, field, replace
import json
import re
from urllib.parse import urlsplit


UP_THEN_DOWN = "up_then_down"
DOWN_THEN_UP = "down_then_up"
DOWN_ONLY = "down_only"
POLICIES = (UP_THEN_DOWN, DOWN_THEN_UP, DOWN_ONLY)
TARGETS = {"UHD": 1080, "HD": 720, "SD": 540, "LD": 360}
# SDK names are identifiers, NOT fixed resolutions.
_TIE_ORDER = {"origin": 0, "uhd": 1, "hd": 2, "sd": 3, "ld": 4, "md": 5}


def _mapping(value):
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return {}
    return value if isinstance(value, dict) else {}


def _positive_int(value):
    if isinstance(value, bool):
        return None
    try:
        n = int(value)
    except (ValueError, TypeError, OverflowError):
        return None
    return n if n > 0 else None


def _dimensions(value):
    if not isinstance(value, str):
        return None, None
    match = re.fullmatch(r"(\d{1,6})[xX](\d{1,6})", value.strip())
    if not match:
        return None, None
    w, h = map(int, match.groups())
    return (w, h) if w and h else (None, None)


def _url(value):
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = urlsplit(value)
        if parsed.scheme in ("https", "http") and parsed.hostname and not parsed.username and not parsed.password:
            return value
    except ValueError:
        pass
    return None


@dataclass(frozen=True)
class VideoVariant:
    identifier: str
    hls: str | None = field(default=None, repr=False)
    flv: str | None = field(default=None, repr=False)
    width: int | None = None
    height: int | None = None
    fps: int | None = None
    bitrate: int | None = None
    codec: str | None = None
    verified: bool = False

    @property
    def original(self):
        return self.identifier.lower() == "origin"

    @property
    def resolution(self):
        # Douyin offers portrait, landscape and non-16:9 video. The short
        # dimension defines our resolution target, not the height alone.
        w, h = _positive_int(self.width), _positive_int(self.height)
        return min(w, h) if w is not None and h is not None else None

    def with_verified_dimensions(self, width, height):
        w, h = _positive_int(width), _positive_int(height)
        if w is None or h is None:
            raise ValueError("Invalid verified video dimensions")
        return replace(self, width=w, height=h, verified=True)


def _sdk_variants(data):
    variants = []
    for key, entry in _mapping(data).items():
        if not isinstance(key, str):
            continue
        identifier = key.lower()
        if identifier in ("ao", "audio", "audio_only"):
            continue
        main = _mapping(_mapping(entry).get("main"))
        params = _mapping(main.get("sdk_params"))
        # Explicit zero video bitrate plus no dimensions is an audio-only
        # indicator. Missing bitrate by itself is not evidence of no video.
        w, h = _dimensions(params.get("resolution"))
        if params.get("vbitrate") in (0, "0") and w is None:
            continue
        hls, flv = _url(main.get("hls")), _url(main.get("flv"))
        if not hls and not flv:
            continue
        codec = params.get("VCodec")
        variants.append(VideoVariant(
            identifier, hls, flv, w, h,
            _positive_int(params.get("fps")),
            _positive_int(params.get("vbitrate")),
            codec.lower() if isinstance(codec, str) else None,
        ))
    return variants


def _sdk_data(container):
    return _mapping(_mapping(_mapping(container).get("stream_data")).get("data"))


def collect_variants(stream_url):
    """Use one SDK orientation; supplement core with unmatched legacy maps.

    Different pull_datas groups may describe different orientations, so
    never combine them or borrow codec metadata from the core for a pull.
    Preserve URL strings exactly (signed query parameters are opaque).
    """
    stream_url = _mapping(stream_url)
    pulls = _mapping(stream_url.get("pull_datas"))
    for pull in pulls.values():
        variants = _sdk_variants(_sdk_data(pull))
        if variants:
            return tuple(variants)
    core = _mapping(stream_url.get("live_core_sdk_data"))
    variants = _sdk_variants(_sdk_data(core.get("pull_data")))
    hls_map = _mapping(stream_url.get("hls_pull_url_map"))
    flv_map = _mapping(stream_url.get("flv_pull_url"))
    # Align transports by identifier, never by position.
    maps = {}
    for name, entries in (("hls", hls_map), ("flv", flv_map)):
        for key, value in entries.items():
            if isinstance(key, str) and key.lower() not in ("ao", "audio", "audio_only"):
                maps.setdefault(key.lower(), {})[name] = _url(value)
    known_hls = {v.hls for v in variants if v.hls}
    known_flv = {v.flv for v in variants if v.flv}
    for key, urls in maps.items():
        hls, flv = urls.get("hls"), urls.get("flv")
        # A map may simply alias an SDK candidate. Do not duplicate its
        # transport, and do not infer that FULL_HD1 is always original.
        hls = None if hls in known_hls else hls
        flv = None if flv in known_flv else flv
        if key == "origin" and any(v.original for v in variants):
            # SDK origin is authoritative; legacy generated URL may differ
            # only by a codec query parameter. Keep one original identity.
            continue
        if hls or flv:
            variants.append(VideoVariant(key, hls, flv))
            if hls:
                known_hls.add(hls)
            if flv:
                known_flv.add(flv)
    return tuple(variants)


@dataclass(frozen=True)
class SelectionPlan:
    ordered: tuple[VideoVariant, ...]
    unresolved: tuple[VideoVariant, ...]


def _tie(v):
    # Within one resolution, prefer designated origin, then known SDK tiers.
    # Bitrates are not comparable across codecs; no cross-codec ranking.
    return (_TIE_ORDER.get(v.identifier.lower(), 99), v.identifier.lower())


def plan_selection(variants, requested="OD", policy=UP_THEN_DOWN):
    """Return known-resolution order and unresolved candidates separately.

    Caller must resolve unknown dimensions before using a numerical target
    (especially DOWN_ONLY); do not infer them from the identifier. For an
    explicit OD/BD request, original is first even with unknown dimensions.
    If no original resolution can be established, OD has no numerical
    ceiling: fallback starts at the highest known resolution. The caller
    still needs to test transport accessibility and verify actual quality.
    """
    requested = str(requested).upper()
    if requested not in ("OD", "BD", *TARGETS):
        raise ValueError("Unknown Douyin quality preference")
    if policy not in POLICIES:
        raise ValueError("Unknown Douyin fallback policy")
    variants = tuple(v for v in variants if (v.hls or v.flv)
                     and v.identifier.lower() not in ("ao", "audio", "audio_only"))
    originals = sorted((v for v in variants if v.original), key=_tie)
    explicit_original = requested in ("OD", "BD")
    first = originals if explicit_original else []
    rest = [v for v in variants if not (explicit_original and v.original)]
    known = [v for v in rest if v.resolution is not None]
    unknown = tuple(sorted((v for v in rest if v.resolution is None), key=_tie))
    target = (next((v.resolution for v in originals if v.resolution is not None), None)
              if explicit_original else TARGETS[requested])
    if target is None:
        return SelectionPlan(tuple(first + sorted(known, key=lambda v: (-v.resolution, _tie(v)))), unknown)
    exact = sorted((v for v in known if v.resolution == target), key=_tie)
    higher = sorted((v for v in known if v.resolution > target), key=lambda v: (v.resolution, _tie(v)))
    lower = sorted((v for v in known if v.resolution < target), key=lambda v: (-v.resolution, _tie(v)))
    fallback = higher + lower if policy == UP_THEN_DOWN else lower + (higher if policy == DOWN_THEN_UP else [])
    return SelectionPlan(tuple(first + exact + fallback), unknown)
