"""Offline regression fixtures based on two observed Douyin response shapes."""
import json
import unittest

from douyin_quality import (
    VideoVariant, collect_variants, plan_selection,
    UP_THEN_DOWN, DOWN_THEN_UP, DOWN_ONLY,
)


def entry(name, resolution, bitrate, fps=30):
    return {"main": {
        "hls": "https://example.invalid/" + name + ".m3u8?signature=test",
        "flv": "https://example.invalid/" + name + ".flv?signature=test",
        "sdk_params": json.dumps({"resolution": resolution, "vbitrate": bitrate,
                                   "fps": fps, "VCodec": "h264"}),
    }}


def fixture(landscape=False):
    data = {
        "origin": entry("origin", None if landscape else "1080x1920", 19397000 if landscape else 5504000, 60),
        "sd": entry("sd", "960x720" if landscape else "720x1280", 2000000),
        "md": entry("md", "480x360" if landscape else "360x640", 800000, 15),
        "hd": entry("hd", "960x720" if landscape else "720x1280", 6000000 if landscape else 4000000),
        "ld": entry("ld", "720x540" if landscape else "540x960", 1000000, 25),
        "ao": entry("ao", None, 0, 0),
    }
    if landscape:
        data["uhd"] = entry("uhd", "1440x1080", 8000000, 60)
    aliases = {"FULL_HD1": "uhd" if landscape else "origin", "HD1": "hd",
               "SD1": "ld", "SD2": "sd"}
    return {
        "live_core_sdk_data": {"pull_data": {"stream_data": json.dumps({"data": data})}},
        "hls_pull_url_map": {k: data[v]["main"]["hls"] for k, v in aliases.items()},
        "flv_pull_url": {k: data[v]["main"]["flv"] for k, v in reversed(list(aliases.items()))},
    }


def names(plan):
    return [v.identifier for v in plan.ordered]


class InventoryTests(unittest.TestCase):
    def test_portrait_contains_smooth_and_excludes_audio(self):
        variants = collect_variants(fixture())
        self.assertEqual({v.identifier for v in variants}, {"origin", "hd", "sd", "ld", "md"})
        self.assertEqual({v.identifier: v.resolution for v in variants},
                         {"origin": 1080, "hd": 720, "sd": 720, "ld": 540, "md": 360})

    def test_landscape_original_and_uhd_are_distinct(self):
        variants = collect_variants(fixture(True))
        by_id = {v.identifier: v for v in variants}
        self.assertIsNone(by_id["origin"].resolution)
        self.assertEqual(by_id["uhd"].resolution, 1080)
        self.assertNotEqual(by_id["origin"].flv, by_id["uhd"].flv)
        self.assertEqual(by_id["origin"].with_verified_dimensions(1440, 1080).resolution, 1080)
        self.assertTrue(by_id["origin"].with_verified_dimensions(1440, 1080).verified)

    def test_map_only_pairs_by_key_and_does_not_invent_resolution(self):
        f = fixture()
        del f["live_core_sdk_data"]
        variants = collect_variants(f)
        hd = next(v for v in variants if v.identifier == "hd1")
        self.assertIn("/hd.m3u8?", hd.hls)
        self.assertIn("/hd.flv?", hd.flv)
        self.assertIsNone(hd.resolution)
        self.assertFalse(any(v.original for v in variants))

    def test_pull_orientation_not_mixed_with_core_or_other_pulls(self):
        f = fixture()
        f["pull_datas"] = {
            "first": {"stream_data": json.dumps({"data": {"origin": entry("p", "960x720", 1000000)}})},
            "second": {"stream_data": json.dumps({"data": {"origin": entry("q", "1080x1920", 2000000)}})},
        }
        variants = collect_variants(f)
        self.assertEqual(len(variants), 1)
        self.assertEqual(variants[0].resolution, 720)
        self.assertIn("/p.flv?", variants[0].flv)

    def test_empty_or_malformed_sdk_uses_maps(self):
        f = fixture()
        f["live_core_sdk_data"]["pull_data"]["stream_data"] = "broken"
        self.assertEqual(len(collect_variants(f)), 4)
        self.assertEqual(collect_variants(None), ())

    def test_signed_urls_not_changed_or_in_repr(self):
        v = collect_variants(fixture())[0]
        self.assertIn("?signature=test", v.flv)
        self.assertNotIn("signature", repr(v))

    def test_missing_bitrate_is_not_audio_only(self):
        f = {"live_core_sdk_data": {"pull_data": {"stream_data": {"data": {
            "origin": {"main": {"flv": "https://example.invalid/a", "sdk_params": {}}},
            "ao": entry("ao", None, 0),
        }}}}}
        self.assertEqual([v.identifier for v in collect_variants(f)], ["origin"])


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.v = collect_variants(fixture())

    def test_default_upward_first(self):
        self.assertEqual(names(plan_selection(self.v, "HD")), ["hd", "sd", "origin", "ld", "md"])

    def test_down_then_up(self):
        self.assertEqual(names(plan_selection(self.v, "HD", DOWN_THEN_UP)),
                         ["hd", "sd", "ld", "md", "origin"])

    def test_down_only(self):
        self.assertEqual(names(plan_selection(self.v, "HD", DOWN_ONLY)), ["hd", "sd", "ld", "md"])

    def test_missing_tier(self):
        v = tuple(x for x in self.v if x.resolution != 720)
        self.assertEqual(names(plan_selection(v, "HD", UP_THEN_DOWN)), ["origin", "ld", "md"])
        self.assertEqual(names(plan_selection(v, "HD", DOWN_ONLY)), ["ld", "md"])

    def test_original_is_dynamic_and_preferred_at_equal_resolution(self):
        v = (VideoVariant("origin", flv="a", width=720, height=1280),
             VideoVariant("uhd", flv="b", width=1080, height=1920),
             VideoVariant("hd", flv="c", width=720, height=1280))
        self.assertEqual(names(plan_selection(v, "HD")), ["origin", "hd", "uhd"])
        self.assertEqual(names(plan_selection(v, "UHD", DOWN_ONLY)), ["uhd", "origin", "hd"])
        self.assertEqual(names(plan_selection(v, "OD")), ["origin", "hd", "uhd"])

    def test_unknown_origin_requires_resolution_for_numerical_request(self):
        v = collect_variants(fixture(True))
        plan = plan_selection(v, "HD", DOWN_ONLY)
        self.assertEqual([x.identifier for x in plan.unresolved], ["origin"])
        self.assertNotIn("origin", names(plan))
        v = tuple(x.with_verified_dimensions(1440, 1080) if x.original else x for x in v)
        self.assertEqual(names(plan_selection(v, "UHD"))[:2], ["origin", "uhd"])

    def test_explicit_original_first_even_without_resolution(self):
        v = collect_variants(fixture(True))
        self.assertEqual(names(plan_selection(v, "OD")), ["origin", "uhd", "hd", "sd", "ld", "md"])

    def test_no_original_falls_back_to_highest_known(self):
        v = tuple(x for x in self.v if not x.original)
        self.assertEqual(names(plan_selection(v, "OD")), ["hd", "sd", "ld", "md"])

    def test_order_independent(self):
        for p in (UP_THEN_DOWN, DOWN_THEN_UP, DOWN_ONLY):
            self.assertEqual(plan_selection(self.v, "HD", p), plan_selection(reversed(self.v), "HD", p))

    def test_audio_never_in_plan(self):
        self.assertEqual(names(plan_selection([VideoVariant("ao", flv="a", width=720, height=1280)])), [])

    def test_invalid_preferences_and_dimensions(self):
        with self.assertRaises(ValueError):
            plan_selection(self.v, "HD", "random")
        with self.assertRaises(ValueError):
            plan_selection(self.v, "unknown")
        with self.assertRaises(ValueError):
            self.v[0].with_verified_dimensions(0, 1080)


if __name__ == "__main__":
    unittest.main()
