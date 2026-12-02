"""Synthetic tests of actual-quality fallback with an injected probe."""
import threading
import unittest

from archive_extract import ArchiveCancelled
from douyin_probe import ProbeResult, VideoInfo
from douyin_quality import VideoVariant, UP_THEN_DOWN, DOWN_THEN_UP, DOWN_ONLY
from douyin_select import choose_stream


def variant(name, resolution, *, flv=True, hls=True, codec="h264"):
    return VideoVariant(identifier=name,
                        flv=name + "-flv" if flv else None,
                        hls=name + "-hls" if hls else None,
                        width=resolution, height=resolution, codec=codec)


def ok(resolution, codec="h264"):
    return ProbeResult("ok", VideoInfo(resolution, resolution, codec, 30))


FAIL = ProbeResult("probe_failed")


class Probe:
    def __init__(self, results):
        self.results = results
        self.calls = []

    def __call__(self, url, *, timeout, cancel_event):
        self.calls.append(url)
        return self.results.get(url, FAIL)


class SelectorTests(unittest.TestCase):
    def setUp(self):
        self.v = [variant("origin", 1080), variant("hd", 720),
                  variant("sd", 720), variant("ld", 540), variant("md", 360)]

    def select(self, results, requested="HD", policy=UP_THEN_DOWN, **kw):
        probe = Probe(results)
        result = choose_stream(self.v, requested, policy, probe, **kw)
        return result, probe.calls

    def test_fixture_assigns_transport_fields_by_name(self):
        v = variant("hd", 720)
        self.assertEqual(v.flv, "hd-flv")
        self.assertEqual(v.hls, "hd-hls")
        self.assertIsNone(variant("hd", 720, flv=False).flv)
        self.assertIsNone(variant("hd", 720, hls=False).hls)

    def test_exact_quality_uses_one_probe(self):
        r, calls = self.select({"hd-flv": ok(720)})
        self.assertEqual(calls, ["hd-flv"])
        self.assertEqual(r.choice.video.resolution, 720)
        self.assertIsNone(r.choice.fallback_reason)

    def test_try_hls_before_other_quality(self):
        r, calls = self.select({"hd-hls": ok(720), "origin-flv": ok(1080)})
        self.assertEqual(calls, ["hd-flv", "hd-hls"])
        self.assertEqual(r.choice.transport, "hls")

    def test_same_tier_variant_before_upward(self):
        r, calls = self.select({"sd-flv": ok(720), "origin-flv": ok(1080)})
        self.assertEqual(calls, ["hd-flv", "hd-hls", "sd-flv"])
        self.assertIsNone(r.choice.fallback_reason)

    def test_upward_first(self):
        r, calls = self.select({"origin-flv": ok(1080), "ld-flv": ok(540)})
        self.assertEqual(calls, ["hd-flv", "hd-hls", "sd-flv", "sd-hls", "origin-flv"])
        self.assertEqual(r.choice.fallback_reason, "higher_quality")

    def test_downward_first(self):
        r, calls = self.select({"origin-flv": ok(1080), "ld-flv": ok(540)},
                               policy=DOWN_THEN_UP)
        self.assertEqual(calls[-1], "ld-flv")
        self.assertNotIn("origin-flv", calls)
        self.assertEqual(r.choice.fallback_reason, "lower_quality")

    def test_down_only_does_not_probe_known_higher(self):
        r, calls = self.select({"origin-flv": ok(1080)}, policy=DOWN_ONLY)
        self.assertEqual(r.status, "no_candidate")
        self.assertNotIn("origin-flv", calls)
        self.assertIsNone(r.choice)

    def test_down_only_rejects_misadvertised_higher(self):
        r, calls = self.select({"hd-flv": ok(1080), "ld-flv": ok(540)}, policy=DOWN_ONLY)
        self.assertEqual(r.choice.video.resolution, 540)
        self.assertEqual(calls.count("hd-flv"), 1)

    def test_replan_when_actual_resolution_is_lower(self):
        r, calls = self.select({"hd-flv": ok(540), "sd-flv": ok(720)})
        self.assertEqual(r.choice.identifier, "sd")
        self.assertEqual(calls, ["hd-flv", "hd-hls", "sd-flv"])

    def test_original_at_same_tier(self):
        self.v[0] = variant("origin", 720)
        r, calls = self.select({"origin-flv": ok(720)})
        self.assertEqual(calls, ["origin-flv"])
        self.assertIsNone(r.choice.fallback_reason)

    def test_unknown_original_resolved_before_numerical_selection(self):
        self.v[0] = variant("origin", None)
        r, calls = self.select({"origin-flv": ok(720), "origin-hls": ok(1080),
                                "hd-flv": ok(720)})
        self.assertEqual(calls, ["origin-flv", "origin-hls"])
        self.assertEqual(r.choice.transport, "flv")

    def test_explicit_original_not_overruled_by_resolution(self):
        self.v[0] = variant("origin", None)
        r, calls = self.select({"origin-flv": ok(360), "hd-flv": ok(720)}, "OD")
        self.assertEqual(calls, ["origin-flv"])
        self.assertEqual(r.choice.video.resolution, 360)
        self.assertIsNone(r.choice.fallback_reason)

    def test_original_unavailable_reason(self):
        r, calls = self.select({"hd-flv": ok(720)}, "OD")
        self.assertEqual(r.choice.fallback_reason, "original_unavailable")
        self.assertEqual(calls[:2], ["origin-flv", "origin-hls"])

    def test_hevc_flv_never_selected(self):
        r, calls = self.select({"hd-flv": ok(720, "hevc"), "hd-hls": ok(720, "hevc")})
        self.assertEqual(calls, ["hd-flv", "hd-hls"])
        self.assertEqual(r.choice.transport, "hls")
        self.v[1] = variant("hd", 720, codec="h265")
        r, calls = self.select({"hd-hls": ok(720, "hevc")})
        self.assertEqual(calls, ["hd-hls"])

    def test_audio_not_substituted(self):
        self.v = [variant("ao", 720), variant("hd", 720)]
        r, calls = self.select({"ao-flv": ok(720), "hd-flv": ProbeResult("no_video")})
        self.assertEqual(r.status, "no_candidate")
        self.assertEqual(calls, ["hd-flv", "hd-hls"])

    def test_duplicate_alias_probed_once(self):
        self.v = [variant("origin", 1080), VideoVariant("full_hd1", flv="origin-flv", width=1080, height=1080)]
        r, calls = self.select({}, "OD")
        self.assertEqual(calls, ["origin-flv", "origin-hls"])
        self.assertEqual(r.status, "no_candidate")

    def test_budget_can_use_already_verified_alternative(self):
        r, calls = self.select({"hd-flv": ok(540)}, max_probes=1)
        self.assertEqual(r.choice.video.resolution, 540)
        self.assertEqual(r.attempts, 1)

    def test_budget_does_not_use_unverified_candidate(self):
        r, calls = self.select({}, max_probes=1)
        self.assertEqual(r.status, "budget_exhausted")
        self.assertIsNone(r.choice)
        self.assertEqual(len(calls), 1)

    def test_total_budget_and_per_probe_deadline(self):
        now = [100.0]
        calls = []
        def probe(url, *, timeout, cancel_event):
            calls.append(timeout)
            now[0] += timeout
            return FAIL
        r = choose_stream(self.v, "HD", UP_THEN_DOWN, probe,
                          budget_seconds=20, clock=lambda: now[0])
        self.assertEqual(calls, [15.0, 5.0])
        self.assertEqual(r.status, "budget_exhausted")

    def test_cancellation_never_becomes_fallback(self):
        event = threading.Event()
        calls = []
        def probe(url, **kwargs):
            calls.append(url)
            event.set()
            return FAIL
        with self.assertRaises(ArchiveCancelled):
            choose_stream(self.v, "HD", UP_THEN_DOWN, probe, cancel_event=event)
        self.assertEqual(calls, ["hd-flv"])

    def test_pre_cancel(self):
        event = threading.Event()
        event.set()
        probe = Probe({})
        with self.assertRaises(ArchiveCancelled):
            choose_stream(self.v, "HD", UP_THEN_DOWN, probe, cancel_event=event)
        self.assertEqual(probe.calls, [])

    def test_selected_url_not_in_repr(self):
        self.v = [VideoVariant("hd", flv="https://example.invalid/x?signature=secret",
                               width=720, height=1280)]
        r, _ = self.select({"https://example.invalid/x?signature=secret": ok(720)})
        self.assertNotIn("secret", repr(r))


if __name__ == "__main__":
    unittest.main()
