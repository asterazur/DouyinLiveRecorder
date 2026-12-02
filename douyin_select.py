"""Transport-aware, bounded Douyin selection.

Pure orchestration: the caller injects an owned probe (url, timeout=...,
cancel_event=...) -> ProbeResult. The recorder must use the exact returned
URL and must not run a second positional selector or rewrite the URL.
"""
from dataclasses import dataclass, field, replace
import time

from archive_extract import ArchiveCancelled
from douyin_quality import (
    VideoVariant, plan_selection, TARGETS, UP_THEN_DOWN, POLICIES,
)
from douyin_probe import VideoInfo


@dataclass(frozen=True)
class VerifiedChoice:
    identifier: str
    transport: str
    url: str = field(repr=False)
    video: VideoInfo
    fallback_reason: str | None = None


@dataclass(frozen=True)
class SelectionOutcome:
    status: str
    choice: VerifiedChoice | None = None
    attempts: int = 0


def _check(event):
    if event is not None and event.is_set():
        raise ArchiveCancelled("Douyin stream selection cancelled")


def _transport(v):
    return "flv" if v.flv else "hls"


def _key(v):
    return (_transport(v), v.flv or v.hls)


def _hevc(codec):
    return isinstance(codec, str) and codec.lower() in ("h265", "hevc", "h.265")


def _endpoints(variants):
    # Split the transports: actual metadata belongs to the URL probed,
    # never automatically to its sibling transport. Prefer origin aliases.
    ordered = sorted(variants, key=lambda v: (not v.original, v.identifier.lower()))
    result, seen = [], set()
    for v in ordered:
        if v.identifier.lower() in ("ao", "audio", "audio_only"):
            continue
        for transport in ("flv", "hls"):
            url = getattr(v, transport)
            if not url or (transport == "flv" and _hevc(v.codec)):
                continue
            key = transport, url
            if key in seen:
                continue
            seen.add(key)
            result.append(replace(v, flv=url if transport == "flv" else None,
                                  hls=url if transport == "hls" else None))
    return result


def choose_stream(variants, requested, policy, probe, *, cancel_event=None,
                  max_probes=16, budget_seconds=90.0, clock=time.monotonic):
    """Select a verified candidate, or report a bounded unsuccessful search.

    Known dimensions are planning hints; the chosen transport is always
    inspected. Unknown dimensions are resolved before numerical ranking.
    Replan after a metadata mismatch. A failed probe is inconclusive, and
    a successful one is not proof of future sustained recordability.
    Cancellation is never interpreted as an unavailable quality.
    """
    requested = str(requested).upper()
    if requested not in ("OD", "BD", *TARGETS) or policy not in POLICIES:
        raise ValueError("Invalid Douyin selection preferences")
    if type(max_probes) is not int or not 1 <= max_probes <= 32:
        raise ValueError("Invalid Douyin probe limit")
    if isinstance(budget_seconds, bool) or not isinstance(budget_seconds, (int, float)) or not 1 <= budget_seconds <= 180:
        raise ValueError("Invalid Douyin probe budget")
    _check(cancel_event)
    deadline = clock() + budget_seconds
    endpoints = _endpoints(variants)
    attempted = set()
    verified = {}
    failed = set()
    explicit_original = requested in ("OD", "BD")

    def inspect(index):
        _check(cancel_event)
        v = endpoints[index]
        key = _key(v)
        if key in attempted:
            return
        remaining = deadline - clock()
        if len(attempted) >= max_probes or remaining < 1:
            return
        attempted.add(key)
        result = probe(key[1], timeout=min(15.0, remaining),
                       cancel_event=cancel_event)
        _check(cancel_event)
        if not result.ok:
            failed.add(key)
            return
        info = result.video
        # Preserve the existing HEVC/HLS preference, even when the SDK
        # did not identify HEVC correctly. Do not select an unprobed HLS.
        endpoints[index] = v.with_verified_dimensions(info.width, info.height)
        if key[0] == "flv" and _hevc(info.codec):
            failed.add(key)
            return
        verified[key] = info

    def choice(v):
        key = _key(v)
        info = verified[key]
        if explicit_original:
            reason = None if v.original else "original_unavailable"
        elif info.resolution == TARGETS[requested]:
            reason = None
        elif info.resolution > TARGETS[requested]:
            reason = "higher_quality"
        else:
            reason = "lower_quality"
        _check(cancel_event)
        return SelectionOutcome(
            "selected", VerifiedChoice(v.identifier, key[0], key[1], info, reason),
            len(attempted),
        )

    # An explicit request for original is special: try its own eligible
    # transports first, even if its numerical resolution is not known.
    if explicit_original:
        for i, v in enumerate(endpoints):
            if v.original:
                inspect(i)
                if _key(v) in verified:
                    return choice(endpoints[i])

    # Resolve missing dimensions, original first. Only inspect unknowns;
    # normal SDK metadata allows the common case to use one probe.
    for i, v in enumerate(endpoints):
        if v.resolution is None and _key(v) not in attempted:
            inspect(i)

    while True:
        _check(cancel_event)
        plan = plan_selection(endpoints, requested, policy)
        # Keep failed origins in the planning inventory, because their
        # advertised resolution can still define an explicit OD target.
        candidate = next((v for v in plan.ordered
                          if _key(v) not in failed
                          and (v.resolution is not None or _key(v) in verified)
                          and (_key(v) in verified or _key(v) not in attempted)), None)
        if candidate is None:
            break
        key = _key(candidate)
        if key in verified:
            return choice(candidate)
        if len(attempted) >= max_probes or deadline - clock() < 1:
            break
        index = next(i for i, v in enumerate(endpoints) if _key(v) == key)
        inspect(index)
        # Always replan, including when a verified resolution differs
        # from its advertised resolution and moves into another tier.

    # A probe budget may be exhausted while a usable verified alternative
    # already exists. Respect the policy and choose from verified ones,
    # never from unchecked candidates.
    plan = plan_selection(endpoints, requested, policy)
    for v in plan.ordered:
        if _key(v) in verified:
            return choice(v)
    _check(cancel_event)
    exhausted = len(attempted) >= max_probes or deadline - clock() < 1
    return SelectionOutcome("budget_exhausted" if exhausted else "no_candidate",
                            attempts=len(attempted))
